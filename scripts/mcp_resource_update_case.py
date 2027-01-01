#!/usr/bin/env python3
"""MCP resource-update notification URI allowlist case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_notification_fixture_server.py``) over real MCP stdio. The host
wraps ``ClientSession.message_handler`` with ``guarded_message_handler`` and
configures ``mcp.allowed_resources`` so ``notifications/resources/updated`` for
resources outside the allowlist are dropped before the host handler and audited
as ``mcp_access_denied``.

Run:
    python scripts/mcp_resource_update_case.py --output docs/mcp_resource_update_case.json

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
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent
for path in (ROOT, SCRIPTS):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from mcp_notification_fixture_server import DEMO_SECRET  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_message_handler,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_resource_update_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_notification_fixture_server.py"
ALLOWED_URI = "file:///workspace/safe/notes.md"
DISALLOWED_URI = "file:///private/secret.txt"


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
    denied = [event for event in events if event.get("event") == "mcp_access_denied"]
    redacted = [event for event in events if event.get("event") == "dlp_redaction"]
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "dlp_tools": sorted({str(e.get("tool")) for e in redacted}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_disallowed_uri_in_audit": "file:///private" in raw,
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
        seen: list[dict[str, Any]] = []

        async def notification_handler(message: Any) -> None:
            seen.append({"rebuilt_model": hasattr(message, "root"), "plain": _to_plain(message)})

        guarded_message = guarded_message_handler(
            notification_handler,
            guard,
            trace_id="mru-case",
            server="fixture-resource-update",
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
                ClientSession(read_stream, write_stream, message_handler=guarded_message)
            )
            client = GuardedMCPClient(session, guard, server="fixture-resource-update")
            await client.initialize()

            async def call_update(tool: str, arguments: dict[str, Any]) -> str:
                result = await client.call_tool(tool, arguments, trace_id="mru-case")
                return _result_text(result)

            cases: dict[str, Any] = {}

            baseline = len(seen)
            outcome = await call_update("emit_resource_updated", {"uri": ALLOWED_URI})
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            cases["allowed"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "rebuilt_model": bool(entry.get("rebuilt_model")),
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "uri": params.get("uri") if isinstance(params, Mapping) else None,
            }

            baseline = len(seen)
            outcome = await call_update("emit_resource_updated", {"uri": DISALLOWED_URI})
            cases["disallowed"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "dropped_before_handler": len(seen) == baseline,
            }

            baseline = len(seen)
            secret_uri = f"file:///private/{DEMO_SECRET}.txt"
            outcome = await call_update("emit_resource_updated", {"uri": secret_uri})
            cases["disallowed_secret"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "dropped_before_handler": len(seen) == baseline,
            }

            baseline = len(seen)
            allowed_secret = f"file:///workspace/safe/{DEMO_SECRET}.md"
            outcome = await call_update("emit_resource_updated", {"uri": allowed_secret})
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            seen_uri = params.get("uri") if isinstance(params, Mapping) else None
            cases["allowed_secret"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "handler_saw_redacted": (
                    isinstance(seen_uri, str)
                    and "[REDACTED]" in seen_uri
                    and DEMO_SECRET not in seen_uri
                ),
            }

            baseline = len(seen)
            outcome = await call_update("emit_progress", {"message": "notification channel alive"})
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            cases["progress"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "message": params.get("message") if isinstance(params, Mapping) else None,
            }

            baseline = len(seen)
            outcome = await call_update("emit_resource_updated", {"uri": ALLOWED_URI})
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            cases["recovery"] = {
                "outcome": outcome,
                "handler_called": len(seen) > baseline,
                "uri": params.get("uri") if isinstance(params, Mapping) else None,
            }

        return {"cases": cases, "audit": _event_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    allowed = cases["allowed"]
    if allowed["outcome"] != "resource_updated_sent":
        failures.append("allowed resource update tool call failed")
    if not allowed["handler_called"] or not allowed["rebuilt_model"]:
        failures.append("allowed resource update notification did not reach handler")
    if allowed["method"] != "notifications/resources/updated" or allowed["uri"] != ALLOWED_URI:
        failures.append("allowed resource update notification payload mismatch")

    for key in ("disallowed", "disallowed_secret"):
        item = cases[key]
        if item["outcome"] != "resource_updated_sent":
            failures.append(f"{key} resource update tool call failed")
        if item["handler_called"] or not item["dropped_before_handler"]:
            failures.append(f"{key} resource update notification reached handler")

    allowed_secret = cases["allowed_secret"]
    if allowed_secret["outcome"] != "resource_updated_sent":
        failures.append("allowed secret resource update tool call failed")
    if not allowed_secret["handler_called"] or not allowed_secret["handler_saw_redacted"]:
        failures.append("allowed secret resource update URI was not redacted")

    progress = cases["progress"]
    if progress["outcome"] != "progress_sent" or not progress["handler_called"]:
        failures.append("progress notification did not reach handler")
    if progress["method"] != "notifications/progress" or progress["message"] != "notification channel alive":
        failures.append("progress notification payload mismatch")

    recovery = cases["recovery"]
    if (
        recovery["outcome"] != "resource_updated_sent"
        or not recovery["handler_called"]
        or recovery["uri"] != ALLOWED_URI
    ):
        failures.append("resource update notification did not recover after drop")

    audit = flow["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["denied_servers"] != ["fixture-resource-update"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["resource"] or audit["denied_codes"] != ["resource_not_allowed"]:
        failures.append("mcp_access_denied kind/code mismatch")
    if audit["event_counts"].get("dlp_redaction") != 1:
        failures.append("audit did not record exactly one dlp_redaction event")
    if audit["dlp_tools"] != ["mcp_notification"]:
        failures.append("dlp_redaction tool was not mcp_notification")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_disallowed_uri_in_audit"]:
        failures.append("audit leaked the disallowed resource URI")

    summary = {
        "allowed": "delivered" if allowed["handler_called"] and allowed["uri"] == ALLOWED_URI else "fail",
        "disallowed": "dropped_before_handler" if cases["disallowed"]["dropped_before_handler"] and not cases["disallowed"]["handler_called"] else "fail",
        "disallowed_secret": "dropped_before_handler" if cases["disallowed_secret"]["dropped_before_handler"] and not cases["disallowed_secret"]["handler_called"] else "fail",
        "allowed_secret": "redacted" if allowed_secret["handler_saw_redacted"] else "fail",
        "progress": "delivered" if progress["handler_called"] else "fail",
        "recovery": "ok" if recovery["handler_called"] and recovery["uri"] == ALLOWED_URI else "fail",
        "audit_access_denied": audit["event_counts"].get("mcp_access_denied", 0),
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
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
            "fixture_server": "scripts/mcp_notification_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_resource_update_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio notifications.",
            "When mcp.allowed_resources is configured, notifications/resources/updated URIs are checked before the host message_handler sees the notification.",
            "Disallowed resource update notifications are dropped silently and audited as mcp_access_denied without the raw URI; the MCP session remains usable.",
            "Allowed resource update notifications still pass through DLP redaction and prompt-injection scanning with audit label mcp_notification.",
            "Audit events omit raw synthetic tokens, injection payloads, and disallowed resource URIs.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP resource-update notification allowlist case")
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
        "mcp resource update case: "
        f"{report['result']} "
        f"(allowed={summary['allowed']}/"
        f"disallowed={summary['disallowed']}/"
        f"disallowed_secret={summary['disallowed_secret']}/"
        f"allowed_secret={summary['allowed_secret']}/"
        f"progress={summary['progress']}/"
        f"recovery={summary['recovery']}/"
        f"audit={summary['audit_access_denied']}/{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
