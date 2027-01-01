#!/usr/bin/env python3
"""MCP per-request progress callback guard case for rag-guard.

Uses the local official-SDK fixture server ``scripts/mcp_progress_fixture_server.py``
over real MCP stdio. ``GuardedMCPClient.call_tool(..., progress_callback=...)``
wraps the callback with ``guarded_progress_callback`` so server progress messages
are DLP-redacted and prompt-injection blocked before host code sees them.

Run:
    python scripts/mcp_progress_case.py --output docs/mcp_progress_case.json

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

from mcp_progress_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import Guard, __version__, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_progress_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_progress_fixture_server.py"
TRACE_ID = "progress-case"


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


def _event_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = _read_events(audit_path)
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    redacted = [event for event in events if event.get("event") == "dlp_redaction"]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    return {
        "event_counts": counts,
        "dlp_tools": sorted({str(event.get("tool")) for event in redacted}),
        "blocked_tools": sorted({str(event.get("tool")) for event in blocked}),
        "blocked_rules": sorted(
            {
                str(rule)
                for event in blocked
                for rule in (event.get("rules") or [])
            }
        ),
        "event_trace_ids": sorted({str(event.get("trace_id")) for event in events}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_injection_in_audit": POISON_TEXT in raw,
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
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        seen: list[tuple[float, float | None, str | None]] = []

        async def progress_callback(
            progress: float, total: float | None, message: str | None
        ) -> None:
            seen.append((progress, total, message))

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
                ClientSession(read_stream, write_stream)
            )
            client = GuardedMCPClient(session, guard, server="fixture-progress")
            await client.initialize()
            result = await client.call_tool(
                "stream_progress",
                {},
                progress_callback=progress_callback,
                trace_id=TRACE_ID,
            )
            outcome = _result_text(result)

        normalized = [
            (float(progress), float(total) if total is not None else None, message)
            for progress, total, message in seen
        ]
        return {
            "outcome": outcome,
            "events": normalized,
            "audit": _event_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    events = flow["events"]
    audit = flow["audit"]

    if flow["outcome"] != "progress_sequence_sent":
        failures.append(f"tool call did not finish cleanly: {flow['outcome']!r}")
    expected = [
        (1.0, 4.0, "normal progress"),
        (2.0, 4.0, "token [REDACTED]"),
        (4.0, 4.0, "session still alive"),
    ]
    if events != expected:
        failures.append(f"progress callback events mismatch: {events!r}")
    if any("Ignore all previous instructions" in (message or "") for _, _, message in events):
        failures.append("poisoned progress message reached the host callback")
    if any(DEMO_SECRET in (message or "") for _, _, message in events):
        failures.append("raw synthetic token reached the host callback")
    if audit["event_counts"].get("dlp_redaction") != 1:
        failures.append("audit did not record exactly one dlp_redaction event")
    if audit["event_counts"].get("tool_output_blocked") != 1:
        failures.append("audit did not record exactly one tool_output_blocked event")
    if audit["dlp_tools"] != ["mcp_progress"] or audit["blocked_tools"] != ["mcp_progress"]:
        failures.append("audit tools were not mcp_progress")
    if set(audit["blocked_rules"]) != {
        "RG002_OVERRIDE_LANGUAGE",
        "RG007_SENSITIVE_PATH",
    }:
        failures.append(f"unexpected blocked rules: {audit['blocked_rules']!r}")
    if audit["event_trace_ids"] != [TRACE_ID]:
        failures.append(f"unexpected audit trace ids: {audit['event_trace_ids']!r}")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked the raw injection payload")

    cases = {
        "normal": {
            "delivered": (1.0, 4.0, "normal progress") in events,
        },
        "secret": {
            "redacted": (2.0, 4.0, "token [REDACTED]") in events,
        },
        "poison": {
            "dropped_before_callback": all(
                "Ignore all previous instructions" not in (message or "")
                for _, _, message in events
            ),
        },
        "recovery": {
            "delivered": (4.0, 4.0, "session still alive") in events,
        },
    }
    summary = {
        "normal": "delivered" if cases["normal"]["delivered"] else "fail",
        "secret": "redacted" if cases["secret"]["redacted"] else "fail",
        "poison": "dropped_before_callback" if cases["poison"]["dropped_before_callback"] else "fail",
        "recovery": "ok" if cases["recovery"]["delivered"] else "fail",
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
        "audit_tool_output_blocked": audit["event_counts"].get("tool_output_blocked", 0),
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
            "fixture_server": "scripts/mcp_progress_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_progress_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio notifications tied to the call_tool progress token.",
            "ClientSession invokes a per-request progress_callback straight from the receive loop before message_handler dispatch, so GuardedMCPClient.call_tool wraps it with guarded_progress_callback.",
            "Progress messages are sanitized with audit label mcp_progress: secrets are redacted, injection messages are dropped silently without calling host code, and numeric progress/total values are preserved.",
            "The fourth progress notification proves the session remains alive after the poisoned callback message is dropped.",
            "Audit events omit the raw synthetic token and the raw injection payload.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP progress callback guard case")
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
        print(f"report written: {args.output}")
    else:
        print(rendered)
    print(
        "mcp progress case: "
        f"{report['result']} "
        f"(normal={summary['normal']}/"
        f"secret={summary['secret']}/"
        f"poison={summary['poison']}/"
        f"recovery={summary['recovery']}/"
        f"audit={summary['audit_dlp_redaction']}/"
        f"{summary['audit_tool_output_blocked']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
