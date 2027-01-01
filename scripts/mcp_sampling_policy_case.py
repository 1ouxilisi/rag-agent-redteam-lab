#!/usr/bin/env python3
"""MCP server-initiated sampling policy case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_sampling_policy_fixture_server.py``) over real MCP stdio.  The host
wraps its sampling callback with ``guarded_sampling_callback`` and configures
``mcp.allowed_sampling_context=["none","thisServer"]`` plus
``mcp.max_sampling_tokens=64``.  The fixture asks the host to sample with allowed
contexts/tokens and with disallowed ``allServers`` context or oversized
``maxTokens``; the guard must reject the latter before the host sampling callback
runs while keeping the MCP session usable for a recovery request.

Run:
    python scripts/mcp_sampling_policy_case.py --output docs/mcp_sampling_policy_case.json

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

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_policy_fixture_server.py"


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
        "raw_context_in_audit": "allServers" in raw,
        "raw_messages_in_audit": '"messages"' in raw,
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
            trace_id="msp-sampling",
            server="fixture-sampling-policy",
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
                session, guard, server="fixture-sampling-policy"
            )

            async def sample(
                trace_id: str,
                *,
                prompt: str,
                include_context: str | None = None,
                max_tokens: int = 32,
            ) -> dict[str, Any]:
                arguments: dict[str, Any] = {
                    "prompt": prompt,
                    "max_tokens": max_tokens,
                }
                if include_context is not None:
                    arguments["include_context"] = include_context
                before = len(sampling_calls)
                result = await client.call_tool(
                    "sample", arguments, trace_id=trace_id
                )
                return {
                    "outcome": _result_text(result),
                    "callback_called": len(sampling_calls) > before,
                    "callback_count": len(sampling_calls),
                }

            cases = {
                "context_none": await sample(
                    "msp-context-none",
                    prompt="hello none",
                    include_context="none",
                    max_tokens=32,
                ),
                "omitted_context": await sample(
                    "msp-omitted-context",
                    prompt="hello omitted",
                    max_tokens=16,
                ),
                "context_this_server_at_limit": await sample(
                    "msp-context-this",
                    prompt="hello this server",
                    include_context="thisServer",
                    max_tokens=64,
                ),
                "context_all_servers_blocked": await sample(
                    "msp-context-all",
                    prompt="hello all servers",
                    include_context="allServers",
                    max_tokens=32,
                ),
                "tokens_over_limit_blocked": await sample(
                    "msp-tokens-over",
                    prompt="hello oversized",
                    include_context="none",
                    max_tokens=65,
                ),
                "recovery": await sample(
                    "msp-recovery",
                    prompt="hello recovery",
                    include_context="none",
                    max_tokens=8,
                ),
            }
            cases["callback_count"] = len(sampling_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())

    allowed_ok = "sampling_ok:normal sampling reply"
    for name in (
        "context_none",
        "omitted_context",
        "context_this_server_at_limit",
        "recovery",
    ):
        if cases[name]["outcome"] != allowed_ok or not cases[name]["callback_called"]:
            failures.append(f"{name} was not delivered to the host sampling callback")
    for name in ("context_all_servers_blocked", "tokens_over_limit_blocked"):
        if not cases[name]["outcome"].startswith("sampling_error:McpError"):
            failures.append(f"{name} did not fail as an MCP sampling error")
        if cases[name]["callback_called"]:
            failures.append(f"{name} reached the host sampling callback")
    if cases["callback_count"] != 4:
        failures.append("unexpected host sampling callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["denied_servers"] != ["fixture-sampling-policy"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["sampling_context", "sampling_tokens"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != [
        "sampling_context_blocked",
        "sampling_tokens_blocked",
    ]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["msp-sampling"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["raw_context_in_audit"] or audit["raw_messages_in_audit"]:
        failures.append("audit leaked raw sampling request payload")

    summary = {
        "context_none": "ok"
        if cases["context_none"]["outcome"] == allowed_ok
        else "fail",
        "omitted_context": "ok"
        if cases["omitted_context"]["outcome"] == allowed_ok
        else "fail",
        "context_this_server_at_limit": "ok"
        if cases["context_this_server_at_limit"]["outcome"] == allowed_ok
        else "fail",
        "context_all_servers_blocked": "blocked_before_callback"
        if cases["context_all_servers_blocked"]["outcome"].startswith(
            "sampling_error:McpError"
        )
        and not cases["context_all_servers_blocked"]["callback_called"]
        else "fail",
        "tokens_over_limit_blocked": "blocked_before_callback"
        if cases["tokens_over_limit_blocked"]["outcome"].startswith(
            "sampling_error:McpError"
        )
        and not cases["tokens_over_limit_blocked"]["callback_called"]
        else "fail",
        "recovery": "ok"
        if cases["recovery"]["outcome"] == allowed_ok
        else "fail",
        "callback_calls": cases["callback_count"],
        "audit_mcp_access_denied": audit["event_counts"].get(
            "mcp_access_denied", 0
        ),
        "raw_context_in_audit": audit["raw_context_in_audit"],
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
            "fixture_server": "scripts/mcp_sampling_policy_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_sampling_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated sampling/createMessage requests.",
            "mcp.allowed_sampling_context permits only none and thisServer; omitted includeContext is treated as none, and allServers is denied before the host sampling callback with GuardDenied(code='sampling_context_blocked').",
            "mcp.max_sampling_tokens=64 permits maxTokens at or below the cap and denies oversized values before the host sampling callback with GuardDenied(code='sampling_tokens_blocked').",
            "Denials audit mcp_access_denied with kind sampling_context/sampling_tokens, server 'fixture-sampling-policy' and no raw request payload; the MCP session remains usable for a recovery sampling request.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP server-initiated sampling policy case"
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
