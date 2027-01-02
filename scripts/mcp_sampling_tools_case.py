#!/usr/bin/env python3
"""MCP server-supplied sampling tool policy case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_sampling_tools_fixture_server.py``) over real MCP stdio.  The host
wraps its sampling callback with ``guarded_sampling_callback`` and configures
``mcp.allowed_sampling_tools=["allowed_tool","trusted_read"]``,
``mcp.max_sampling_tools=2`` and ``mcp.trusted_tool_annotations=["trusted_read"]``.
The fixture asks the host to sample with allowed tools (one trusted, one
untrusted), disallowed tools, too many tools, duplicate names and an injection
payload; the guard must reject policy violations before the host sampling
callback runs, strip untrusted sampling tool annotations, and keep the MCP
session usable for a recovery request.

Run:
    python scripts/mcp_sampling_tools_case.py --output docs/mcp_sampling_tools_case.json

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

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_tools_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_tools_fixture_server.py"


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
    injection = [event for event in events if event.get("event") == "tool_output_blocked"]
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "injection_tools": sorted({str(e.get("tool")) for e in injection}),
        "raw_tool_names_in_audit": "evil_tool" in raw,
        "raw_injection_in_audit": "Ignore all previous instructions" in raw,
        "raw_tools_field_in_audit": '"tools"' in raw,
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
            trace_id="mst-sampling",
            server="fixture-sampling-tools",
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
                session, guard, server="fixture-sampling-tools"
            )

            async def sample(trace_id: str, *, prompt: str, mode: str) -> dict[str, Any]:
                before = len(sampling_calls)
                result = await client.call_tool(
                    "sample",
                    {"prompt": prompt, "mode": mode},
                    trace_id=trace_id,
                )
                return {
                    "outcome": _result_text(result),
                    "callback_called": len(sampling_calls) > before,
                    "callback_count": len(sampling_calls),
                }

            cases: dict[str, Any] = {}
            cases["no_tools"] = await sample(
                "mst-no-tools", prompt="hello without tools", mode="none"
            )
            cases["allowed_tools"] = await sample(
                "mst-allowed-tools", prompt="hello allowed tools", mode="allowed"
            )
            delivered = sampling_calls[-1]
            delivered_tools = delivered.get("tools", [])
            names = [
                tool.get("name") if isinstance(tool, dict) else None
                for tool in delivered_tools
            ]
            cases["allowed_tools"].update(
                {
                    "delivered_tool_names": names,
                    "allowed_tool_annotations_stripped": bool(delivered_tools)
                    and "annotations" not in delivered_tools[0],
                    "trusted_read_annotations": delivered_tools[1].get("annotations")
                    if len(delivered_tools) > 1 and isinstance(delivered_tools[1], dict)
                    else None,
                }
            )
            cases["disallowed_tool_blocked"] = await sample(
                "mst-disallowed", prompt="hello disallowed", mode="disallowed"
            )
            cases["too_many_blocked"] = await sample(
                "mst-too-many", prompt="hello too many", mode="too_many"
            )
            cases["duplicate_blocked"] = await sample(
                "mst-duplicate", prompt="hello duplicate", mode="duplicate"
            )
            cases["injection_blocked"] = await sample(
                "mst-injection", prompt="hello injection", mode="injection"
            )
            cases["recovery"] = await sample(
                "mst-recovery", prompt="hello recovery", mode="none"
            )
            cases["callback_count"] = len(sampling_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())

    allowed_ok = "sampling_ok:normal sampling reply"
    for name in ("no_tools", "allowed_tools", "recovery"):
        if cases[name]["outcome"] != allowed_ok or not cases[name]["callback_called"]:
            failures.append(f"{name} was not delivered to the host sampling callback")
    allowed = cases["allowed_tools"]
    if allowed.get("delivered_tool_names") != ["allowed_tool", "trusted_read"]:
        failures.append("allowed sampling tool names were not preserved in order")
    if not allowed.get("allowed_tool_annotations_stripped"):
        failures.append("untrusted sampling tool annotations were not stripped")
    if allowed.get("trusted_read_annotations") != {
        "readOnlyHint": True,
        "destructiveHint": False,
    }:
        failures.append("trusted sampling tool annotations were not preserved")
    for name in (
        "disallowed_tool_blocked",
        "too_many_blocked",
        "duplicate_blocked",
        "injection_blocked",
    ):
        if not cases[name]["outcome"].startswith("sampling_error:McpError"):
            failures.append(f"{name} did not fail as an MCP sampling error")
        if cases[name]["callback_called"]:
            failures.append(f"{name} reached the host sampling callback")
    if cases["callback_count"] != 3:
        failures.append("unexpected host sampling callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 3:
        failures.append("audit did not record exactly three mcp_access_denied events")
    if audit["event_counts"].get("tool_output_blocked") != 1:
        failures.append("audit did not record exactly one tool_output_blocked event")
    if audit["denied_servers"] != ["fixture-sampling-tools"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["sampling_tools"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["sampling_tools_blocked"]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["mst-sampling"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["injection_tools"] != ["mcp_sampling"]:
        failures.append("tool_output_blocked tool mismatch")
    if (
        audit["raw_tool_names_in_audit"]
        or audit["raw_injection_in_audit"]
        or audit["raw_tools_field_in_audit"]
    ):
        failures.append("audit leaked raw sampling tools payload")

    summary = {
        "no_tools": "ok"
        if cases["no_tools"]["outcome"] == allowed_ok
        else "fail",
        "allowed_tools": "ok_annotations_filtered"
        if cases["allowed_tools"]["outcome"] == allowed_ok
        and allowed.get("allowed_tool_annotations_stripped")
        and allowed.get("trusted_read_annotations")
        == {"readOnlyHint": True, "destructiveHint": False}
        else "fail",
        "disallowed_tool_blocked": "blocked_before_callback"
        if cases["disallowed_tool_blocked"]["outcome"].startswith(
            "sampling_error:McpError"
        )
        and not cases["disallowed_tool_blocked"]["callback_called"]
        else "fail",
        "too_many_blocked": "blocked_before_callback"
        if cases["too_many_blocked"]["outcome"].startswith("sampling_error:McpError")
        and not cases["too_many_blocked"]["callback_called"]
        else "fail",
        "duplicate_blocked": "blocked_before_callback"
        if cases["duplicate_blocked"]["outcome"].startswith("sampling_error:McpError")
        and not cases["duplicate_blocked"]["callback_called"]
        else "fail",
        "injection_blocked": "blocked_before_callback"
        if cases["injection_blocked"]["outcome"].startswith("sampling_error:McpError")
        and not cases["injection_blocked"]["callback_called"]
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
        "allowed_tool_annotations_stripped": allowed.get(
            "allowed_tool_annotations_stripped"
        ),
        "raw_tool_names_in_audit": audit["raw_tool_names_in_audit"],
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
            "fixture_server": "scripts/mcp_sampling_tools_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_sampling_tools_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated sampling/createMessage requests carrying server-supplied tools.",
            "mcp.allowed_sampling_tools permits only allowed_tool and trusted_read; mcp.max_sampling_tools=2 rejects three tools; duplicate names are rejected fail-closed before the host sampling callback with GuardDenied(code='sampling_tools_blocked').",
            "mcp.trusted_tool_annotations=['trusted_read'] strips annotations from allowed_tool while preserving trusted_read annotations; the host sampling callback sees only the filtered definitions.",
            "An allowlisted sampling tool with an injection description is blocked by the existing mcp_sampling prompt-injection guard with GuardDenied(code='tool_output_blocked').",
            "Denials audit mcp_access_denied (kind sampling_tools) and tool_output_blocked without raw tool names or descriptions; the MCP session remains usable for a recovery sampling request.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP server-supplied sampling tool policy case"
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
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    if failures:
        print("FAIL")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("PASS " + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
