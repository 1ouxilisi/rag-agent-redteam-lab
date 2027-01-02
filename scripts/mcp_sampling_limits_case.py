#!/usr/bin/env python3
"""MCP sampling request volume policy case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_sampling_limits_fixture_server.py``) over real MCP stdio. The
host wraps its sampling callback with ``guarded_sampling_callback`` and sets
``mcp.max_sampling_messages=2`` and ``mcp.max_sampling_request_bytes=400``.
The fixture asks the host to sample with one message, two allowed messages,
three messages (count limit), a huge message text (full-request byte limit),
a small message plus a huge ``systemPrompt`` (the request byte cap covers the
whole sampling request, not just ``messages``), and a recovery request. The
guard must reject oversized requests before the host callback and keep the MCP
session usable.

Run:
    python scripts/mcp_sampling_limits_case.py --output docs/mcp_sampling_limits_case.json

Requires optional packages (not rag-guard runtime dependencies):
    pip install --no-deps 'mcp==1.30.0' 'pydantic==2.11.7'
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.metadata
import json
import os
import platform
import sys
import tempfile
from collections import Counter
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent
for path in (ROOT, SCRIPTS):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_sampling_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_limits_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_limits_fixture_server.py"


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


def _read_events(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = _read_events(audit_path)
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    denied = [event for event in events if event.get("event") == "mcp_access_denied"]
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "denied_kind_counts": dict(
            Counter(str(e.get("kind")) for e in denied)
        ),
        "denied_code_counts": dict(
            Counter(str(e.get("code")) for e in denied)
        ),
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "raw_messages_key_in_audit": '"messages"' in raw,
        "raw_system_prompt_key_in_audit": '"systemPrompt"' in raw,
        "raw_oversize_marker_in_audit": "OVERSIZE_MARKER_" in raw,
        "raw_system_marker_in_audit": "SYSTEM_MARKER_" in raw,
    }


def _result_text(result: Any) -> str:
    plain = _to_plain(result)
    if isinstance(plain, dict):
        content = plain.get("content")
        if isinstance(content, list):
            return "".join(
                str(item.get("text", ""))
                for item in content
                if isinstance(item, dict)
            )
    return json.dumps(plain, ensure_ascii=False)


async def _run_flow() -> dict[str, Any]:
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        sampling_calls: list[dict[str, Any]] = []

        async def sampling_handler(_ctx: Any, params: Any) -> Any:
            sampling_calls.append(_to_plain(params))
            return types.CreateMessageResult(
                role="assistant",
                content=types.TextContent(type="text", text="normal sampling reply"),
                model="fixture-model",
                stopReason="endTurn",
            )

        guarded_sampling = guarded_sampling_callback(
            sampling_handler,
            guard,
            trace_id="mslc-sampling",
            server="fixture-sampling-limits",
        )
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[str(FIXTURE_SERVER)],
            env=os.environ.copy(),
        )
        async with AsyncExitStack() as stack:
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(server_params)
            )
            session = await stack.enter_async_context(
                ClientSession(
                    read_stream,
                    write_stream,
                    sampling_callback=guarded_sampling,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(
                session, guard, server="fixture-sampling-limits"
            )

            async def sample(trace_id: str, mode: str) -> dict[str, Any]:
                before = len(sampling_calls)
                result = await client.call_tool(
                    "sample", {"mode": mode}, trace_id=trace_id
                )
                delivered = (
                    sampling_calls[-1] if len(sampling_calls) > before else None
                )
                return {
                    "outcome": _result_text(result),
                    "callback_called": len(sampling_calls) > before,
                    "callback_count": len(sampling_calls),
                    "delivered_message_count": (
                        len(delivered.get("messages", []))
                        if isinstance(delivered, dict)
                        and isinstance(delivered.get("messages"), list)
                        else None
                    ),
                    "delivered_has_system_prompt": (
                        "systemPrompt" in delivered
                        if isinstance(delivered, dict)
                        else False
                    ),
                }

            cases: dict[str, Any] = {
                "normal_allowed": await sample("mslc-normal", "normal"),
                "two_messages_allowed": await sample("mslc-two", "two_messages"),
                "too_many_blocked": await sample("mslc-many", "many_messages"),
                "oversized_message_blocked": await sample(
                    "mslc-oversized", "oversized_message"
                ),
                "oversized_system_prompt_blocked": await sample(
                    "mslc-system", "oversized_system_prompt"
                ),
                "recovery": await sample("mslc-recovery", "recovery"),
            }
            cases["callback_count"] = len(sampling_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def _is_rejected_sample(case: dict[str, Any]) -> bool:
    return (
        not case["callback_called"]
        and str(case["outcome"]).startswith("sampling_error:McpError")
    )


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())
    for name in ("normal_allowed", "two_messages_allowed", "recovery"):
        if (
            cases[name]["outcome"] != "sampling_ok:normal sampling reply"
            or not cases[name]["callback_called"]
        ):
            failures.append(f"{name} sampling request did not reach host callback")
    if cases["two_messages_allowed"]["delivered_message_count"] != 2:
        failures.append("two-message sampling request did not deliver two messages")
    for name in (
        "too_many_blocked",
        "oversized_message_blocked",
        "oversized_system_prompt_blocked",
    ):
        if not _is_rejected_sample(cases[name]):
            failures.append(f"{name} was not rejected before the host callback")
    if cases["recovery"]["delivered_has_system_prompt"]:
        failures.append("recovery sampling request unexpectedly carried systemPrompt")
    if cases["callback_count"] != 3:
        failures.append("unexpected host sampling callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 3:
        failures.append("audit did not record exactly three mcp_access_denied events")
    if audit["denied_servers"] != ["fixture-sampling-limits"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["sampling_messages", "sampling_request"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != [
        "sampling_messages_blocked",
        "sampling_request_blocked",
    ]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_kind_counts"] != {
        "sampling_messages": 1,
        "sampling_request": 2,
    }:
        failures.append("mcp_access_denied kind counts mismatch")
    if audit["denied_code_counts"] != {
        "sampling_messages_blocked": 1,
        "sampling_request_blocked": 2,
    }:
        failures.append("mcp_access_denied code counts mismatch")
    if audit["denied_trace_ids"] != ["mslc-sampling"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if (
        audit["raw_messages_key_in_audit"]
        or audit["raw_system_prompt_key_in_audit"]
        or audit["raw_oversize_marker_in_audit"]
        or audit["raw_system_marker_in_audit"]
    ):
        failures.append("audit leaked raw sampling request payload")

    summary = {
        "normal_allowed": "allowed"
        if cases["normal_allowed"]["callback_called"]
        and cases["normal_allowed"]["outcome"] == "sampling_ok:normal sampling reply"
        else "fail",
        "two_messages_allowed": "allowed"
        if cases["two_messages_allowed"]["callback_called"]
        and cases["two_messages_allowed"]["delivered_message_count"] == 2
        and cases["two_messages_allowed"]["outcome"]
        == "sampling_ok:normal sampling reply"
        else "fail",
        "too_many_blocked": "rejected_before_callback"
        if _is_rejected_sample(cases["too_many_blocked"])
        else "fail",
        "oversized_message_blocked": "rejected_before_callback"
        if _is_rejected_sample(cases["oversized_message_blocked"])
        else "fail",
        "oversized_system_prompt_blocked": "rejected_before_callback"
        if _is_rejected_sample(cases["oversized_system_prompt_blocked"])
        else "fail",
        "recovery": "allowed"
        if cases["recovery"]["callback_called"]
        and cases["recovery"]["outcome"] == "sampling_ok:normal sampling reply"
        else "fail",
        "callback_calls": cases["callback_count"],
        "audit_mcp_access_denied": audit["event_counts"].get(
            "mcp_access_denied", 0
        ),
        "raw_sampling_payload_in_audit": (
            audit["raw_messages_key_in_audit"]
            or audit["raw_system_prompt_key_in_audit"]
            or audit["raw_oversize_marker_in_audit"]
            or audit["raw_system_marker_in_audit"]
        ),
    }
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "guard_version": __version__,
            "mcp_sdk_version": _pkg_version("mcp"),
            "fixture_server": "scripts/mcp_sampling_limits_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_sampling_limits_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated sampling/createMessage requests with normal one/two-message inputs, a three-message request, a single huge message text, a small message with a huge systemPrompt, and a recovery request.",
            "mcp.max_sampling_messages=2 caps the number of messages before the host callback; mcp.max_sampling_request_bytes=400 caps the compact UTF-8 JSON size of the whole sampling request payload (including systemPrompt), rejecting oversized requests before the host callback while keeping ordinary requests intact.",
            "Denials audit mcp_access_denied with kind sampling_messages / sampling_request and fixed codes sampling_messages_blocked / sampling_request_blocked without raw messages, systemPrompt or oversize markers; the MCP session remains usable for a recovery sampling request.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP sampling request volume policy case"
    )
    parser.add_argument("--output", type=Path, help="write JSON report to this path")
    args = parser.parse_args()
    try:
        import mcp  # noqa: F401
    except ModuleNotFoundError:
        print(
            "missing mcp; install optional integration deps first: "
            "pip install --no-deps 'mcp==1.30.0' 'pydantic==2.11.7'",
            file=sys.stderr,
        )
        return 2
    report, failures, summary = build_report()
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    status = "PASS" if report["result"] == "PASS" else "FAIL"
    print(
        f"result={status} callback_calls={summary['callback_calls']} "
        f"audit_mcp_access_denied={summary['audit_mcp_access_denied']}"
    )
    if failures:
        for failure in failures:
            print(f"FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
