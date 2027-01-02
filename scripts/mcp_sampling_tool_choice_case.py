#!/usr/bin/env python3
"""MCP server-supplied sampling toolChoice policy case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_sampling_tool_choice_fixture_server.py``) over real MCP stdio.
The host wraps its sampling callback with ``guarded_sampling_callback`` and
configures ``mcp.allowed_sampling_tools=["allowed_tool"]`` plus
``mcp.allowed_sampling_tool_choices=["auto","none"]``. The fixture asks the host
to sample with omitted, ``none``, ``auto`` and policy-disallowed ``required``
``toolChoice.mode`` values; the guard must reject disallowed modes before the
host sampling callback runs, allow missing toolChoice as default ``auto``, and
keep the MCP session usable for a recovery request.

Run:
    python scripts/mcp_sampling_tool_choice_case.py --output docs/mcp_sampling_tool_choice_case.json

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

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_tool_choice_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_tool_choice_fixture_server.py"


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
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "raw_required_mode_in_audit": '"required"' in raw,
        "raw_tool_choice_field_in_audit": '"toolChoice"' in raw,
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
            trace_id="mstc-sampling",
            server="fixture-sampling-tool-choice",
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
                    sampling_capabilities=types.SamplingCapability(
                        tools=types.SamplingToolsCapability()
                    ),
                )
            )
            await session.initialize()
            client = GuardedMCPClient(
                session, guard, server="fixture-sampling-tool-choice"
            )

            async def sample(trace_id: str, *, prompt: str, mode: str) -> dict[str, Any]:
                before = len(sampling_calls)
                result = await client.call_tool(
                    "sample",
                    {"prompt": prompt, "mode": mode},
                    trace_id=trace_id,
                )
                delivered = (
                    sampling_calls[-1] if len(sampling_calls) > before else None
                )
                return {
                    "outcome": _result_text(result),
                    "callback_called": len(sampling_calls) > before,
                    "callback_count": len(sampling_calls),
                    "delivered_tool_choice": (
                        delivered.get("toolChoice") if delivered is not None else None
                    ),
                    "delivered_has_tool_choice": (
                        "toolChoice" in delivered if delivered is not None else False
                    ),
                }

            cases: dict[str, Any] = {}
            cases["default_allowed"] = await sample(
                "mstc-default", prompt="hello default toolChoice", mode="default"
            )
            cases["none_allowed"] = await sample(
                "mstc-none", prompt="hello none toolChoice", mode="none"
            )
            cases["auto_allowed"] = await sample(
                "mstc-auto", prompt="hello auto toolChoice", mode="auto"
            )
            cases["required_blocked"] = await sample(
                "mstc-required", prompt="hello required toolChoice", mode="required"
            )
            cases["recovery"] = await sample(
                "mstc-recovery", prompt="hello recovery", mode="default"
            )
            cases["callback_count"] = len(sampling_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())

    allowed_ok = "sampling_ok:normal sampling reply"
    for name in ("default_allowed", "none_allowed", "auto_allowed", "recovery"):
        if cases[name]["outcome"] != allowed_ok or not cases[name]["callback_called"]:
            failures.append(f"{name} was not delivered to the host sampling callback")
    if cases["default_allowed"]["delivered_has_tool_choice"]:
        failures.append("default sampling request unexpectedly carried toolChoice")
    if cases["none_allowed"].get("delivered_tool_choice") != {"mode": "none"}:
        failures.append("none toolChoice was not delivered unchanged")
    if cases["auto_allowed"].get("delivered_tool_choice") != {"mode": "auto"}:
        failures.append("auto toolChoice was not delivered unchanged")
    if not cases["required_blocked"]["outcome"].startswith("sampling_error:McpError"):
        failures.append("required_blocked did not fail as an MCP sampling error")
    if cases["required_blocked"]["callback_called"]:
        failures.append("required_blocked reached the host sampling callback")
    if cases["callback_count"] != 4:
        failures.append("unexpected host sampling callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 1:
        failures.append("audit did not record exactly one mcp_access_denied event")
    if audit["event_counts"].get("tool_output_blocked", 0) != 0:
        failures.append("audit unexpectedly recorded tool_output_blocked events")
    if audit["denied_servers"] != ["fixture-sampling-tool-choice"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["sampling_tool_choice"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["sampling_tool_choice_blocked"]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["mstc-sampling"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if (
        audit["raw_required_mode_in_audit"]
        or audit["raw_tool_choice_field_in_audit"]
    ):
        failures.append("audit leaked raw toolChoice payload")

    summary = {
        "default_allowed": "ok"
        if cases["default_allowed"]["outcome"] == allowed_ok
        and cases["default_allowed"]["callback_called"]
        and not cases["default_allowed"]["delivered_has_tool_choice"]
        else "fail",
        "none_allowed": "ok"
        if cases["none_allowed"]["outcome"] == allowed_ok
        and cases["none_allowed"].get("delivered_tool_choice") == {"mode": "none"}
        else "fail",
        "auto_allowed": "ok"
        if cases["auto_allowed"]["outcome"] == allowed_ok
        and cases["auto_allowed"].get("delivered_tool_choice") == {"mode": "auto"}
        else "fail",
        "required_blocked": "blocked_before_callback"
        if cases["required_blocked"]["outcome"].startswith("sampling_error:McpError")
        and not cases["required_blocked"]["callback_called"]
        else "fail",
        "recovery": "ok"
        if cases["recovery"]["outcome"] == allowed_ok
        else "fail",
        "callback_calls": cases["callback_count"],
        "audit_mcp_access_denied": audit["event_counts"].get(
            "mcp_access_denied", 0
        ),
        "audit_tool_output_blocked": audit["event_counts"].get(
            "tool_output_blocked", 0
        ),
        "raw_required_mode_in_audit": audit["raw_required_mode_in_audit"],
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
            "fixture_server": "scripts/mcp_sampling_tool_choice_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_sampling_tool_choice_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated sampling/createMessage requests carrying an allowlisted tool and server-controlled toolChoice modes.",
            "mcp.allowed_sampling_tool_choices=['auto','none'] permits missing toolChoice (treated as default auto), mode=none and mode=auto; policy-disallowed mode=required is rejected fail-closed before the host sampling callback with GuardDenied(code='sampling_tool_choice_blocked'); malformed modes and non-mapping toolChoice values are covered by unit tests (the official SDK client also rejects malformed literals during response validation before the callback).",
            "The denial audits mcp_access_denied (kind sampling_tool_choice) without raw toolChoice payloads; the MCP session remains usable for a recovery sampling request.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP server-supplied sampling toolChoice policy case"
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
    print(f"result={status} callback_calls={summary['callback_calls']} "
          f"audit_mcp_access_denied={summary['audit_mcp_access_denied']}")
    if failures:
        for failure in failures:
            print(f"FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
