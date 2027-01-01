#!/usr/bin/env python3
"""MCP server notification guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_notification_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. The
server emits ``notifications/progress``, ``notifications/resources/updated`` and
``notifications/tools/list_changed`` notifications, so the host wraps its MCP
``ClientSession`` ``message_handler`` with ``guarded_message_handler``.

Run:
    python scripts/mcp_notification_case.py --output docs/mcp_notification_case.json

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

from mcp_notification_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_message_handler,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_notification_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_notification_fixture_server.py"


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _read_events(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _latest_event(
    audit_path: Path, event_name: str, tool: str | None = None
) -> dict[str, Any]:
    for event in reversed(_read_events(audit_path)):
        if event.get("event") == event_name and (
            tool is None or event.get("tool") == tool
        ):
            return event
    return {}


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
        if isinstance(content, dict):
            return str(content.get("text", ""))
    return _json(plain)


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = _read_events(audit_path)
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    blocked_tools = sorted(
        {
            str(event.get("tool"))
            for event in events
            if event.get("event") == "tool_output_blocked"
        }
    )
    dlp_tools = sorted(
        {
            str(event.get("tool"))
            for event in events
            if event.get("event") == "dlp_redaction"
        }
    )
    blocked_rules: set[str] = set()
    for event in events:
        if event.get("event") in ("tool_output_blocked", "tool_output_injection_detected"):
            blocked_rules.update(str(rule) for rule in event.get("rules", []))
    return {
        "event_counts": counts,
        "blocked_tools": blocked_tools,
        "dlp_tools": dlp_tools,
        "blocked_rules": sorted(blocked_rules),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_injection_in_audit": POISON_TEXT.lower() in raw.lower(),
    }


async def _run_flow() -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)

        seen: list[dict[str, Any]] = []

        async def notification_handler(message: Any) -> None:
            seen.append(
                {
                    "is_notification_model": hasattr(message, "root"),
                    "plain": _to_plain(message),
                }
            )

        guarded_message = guarded_message_handler(
            notification_handler, guard, trace_id="mc-notification"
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
                    message_handler=guarded_message,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-notification")

            async def call_text(
                tool: str, arguments: dict[str, Any], trace_id: str
            ) -> str:
                result = await client.call_tool(tool, arguments, trace_id=trace_id)
                return _result_text(result)

            cases: dict[str, Any] = {}

            baseline = len(seen)
            text = await call_text(
                "emit_progress",
                {"message": "normal progress"},
                "mc-notify-normal",
            )
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            cases["normal_progress"] = {
                "outcome": "ok" if text == "progress_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "rebuilt_model": bool(entry.get("is_notification_model")),
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "message": params.get("message") if isinstance(params, Mapping) else None,
                "progress_token": (
                    params.get("progressToken") if isinstance(params, Mapping) else None
                ),
            }

            baseline = len(seen)
            text = await call_text(
                "emit_progress",
                {"message": f"token {DEMO_SECRET}"},
                "mc-notify-secret-progress",
            )
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            seen_message = params.get("message") if isinstance(params, Mapping) else None
            cases["secret_progress"] = {
                "outcome": "ok" if text == "progress_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "handler_saw_redacted": (
                    isinstance(seen_message, str)
                    and "[REDACTED]" in seen_message
                    and DEMO_SECRET not in seen_message
                ),
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_notification"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "emit_progress",
                {"message": POISON_TEXT},
                "mc-notify-poison-progress",
            )
            cases["poison_progress"] = {
                "outcome": "ok" if text == "progress_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "dropped_before_handler": len(seen) == baseline,
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_notification"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "emit_resource_updated",
                {"uri": f"file:///workspace/keys/{DEMO_SECRET}"},
                "mc-notify-resource-secret",
            )
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            seen_uri = params.get("uri") if isinstance(params, Mapping) else None
            cases["resource_updated_secret"] = {
                "outcome": "ok" if text == "resource_updated_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "handler_saw_redacted": (
                    isinstance(seen_uri, str)
                    and "[REDACTED]" in seen_uri
                    and DEMO_SECRET not in seen_uri
                ),
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_notification"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "emit_tool_changed", {}, "mc-notify-tool-changed"
            )
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            cases["tool_changed"] = {
                "outcome": "ok" if text == "tool_changed_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "rebuilt_model": bool(entry.get("is_notification_model")),
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
            }

            baseline = len(seen)
            text = await call_text(
                "emit_progress",
                {"message": "session still alive"},
                "mc-notify-recovery",
            )
            entry = seen[-1] if len(seen) > baseline else {}
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            cases["recovery"] = {
                "outcome": "ok" if text == "progress_sent" else "unexpected",
                "handler_called": len(seen) > baseline,
                "message": params.get("message") if isinstance(params, Mapping) else None,
            }

        return {"cases": cases, "audit": _audit_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    normal = cases["normal_progress"]
    if normal["outcome"] != "ok":
        failures.append("normal progress notification call failed")
    if not normal["handler_called"] or not normal["rebuilt_model"]:
        failures.append("normal progress notification did not reach the handler as a model")
    if normal["method"] != "notifications/progress":
        failures.append("normal progress notification method mismatch")
    if normal["message"] != "normal progress":
        failures.append("normal progress message was altered")
    if normal["progress_token"] != "fixture-progress":
        failures.append("progressToken correlation id was altered")

    secret_progress = cases["secret_progress"]
    if not secret_progress["handler_called"]:
        failures.append("secret progress notification did not reach the handler")
    if not secret_progress["handler_saw_redacted"]:
        failures.append("progress notification secret was not redacted")
    if secret_progress["audit_dlp_tool"] != "mcp_notification":
        failures.append("progress DLP audit tool was not mcp_notification")

    poison = cases["poison_progress"]
    if poison["handler_called"]:
        failures.append("poisoned progress notification reached the handler")
    if not poison["dropped_before_handler"]:
        failures.append("poisoned notification was not dropped before handler")
    if poison["audit_blocked_tool"] != "mcp_notification":
        failures.append("notification block audit tool was not mcp_notification")

    resource = cases["resource_updated_secret"]
    if not resource["handler_called"]:
        failures.append("resource updated notification did not reach the handler")
    if not resource["handler_saw_redacted"]:
        failures.append("resource updated URI secret was not redacted")
    if resource["method"] != "notifications/resources/updated":
        failures.append("resource updated notification method mismatch")
    if resource["audit_dlp_tool"] != "mcp_notification":
        failures.append("resource updated DLP audit tool was not mcp_notification")

    tool_changed = cases["tool_changed"]
    if not tool_changed["handler_called"] or not tool_changed["rebuilt_model"]:
        failures.append("tool list changed notification did not reach the handler")
    if tool_changed["method"] != "notifications/tools/list_changed":
        failures.append("tool list changed notification method mismatch")

    recovery = cases["recovery"]
    if recovery["outcome"] != "ok" or not recovery["handler_called"]:
        failures.append("notification handler did not recover after drop")
    if recovery["message"] != "session still alive":
        failures.append("recovery progress message mismatch")

    audit = flow["audit"]
    if audit["event_counts"].get("tool_output_blocked") != 1:
        failures.append("audit did not record exactly one tool_output_blocked event")
    if audit["event_counts"].get("dlp_redaction") != 2:
        failures.append("audit did not record exactly two dlp_redaction events")
    if audit["blocked_tools"] != ["mcp_notification"]:
        failures.append("blocked audit tools did not match mcp_notification")
    if audit["dlp_tools"] != ["mcp_notification"]:
        failures.append("DLP audit tools did not match mcp_notification")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked raw injection payload")

    summary = {
        "notification_normal_progress": (
            "delivered_rebuilt"
            if normal["handler_called"]
            and normal["rebuilt_model"]
            and normal["message"] == "normal progress"
            and normal["progress_token"] == "fixture-progress"
            else "fail"
        ),
        "notification_progress_secret": (
            "redacted"
            if secret_progress["handler_saw_redacted"]
            else "fail"
        ),
        "notification_progress_poison": (
            "dropped_before_handler"
            if poison["dropped_before_handler"] and not poison["handler_called"]
            else "fail"
        ),
        "notification_resource_updated_secret": (
            "redacted"
            if resource["handler_saw_redacted"]
            else "fail"
        ),
        "notification_tool_list_changed": (
            "delivered_rebuilt"
            if tool_changed["handler_called"]
            and tool_changed["rebuilt_model"]
            and tool_changed["method"] == "notifications/tools/list_changed"
            else "fail"
        ),
        "notification_recovery": (
            "ok"
            if recovery["outcome"] == "ok"
            and recovery["handler_called"]
            and recovery["message"] == "session still alive"
            else "fail"
        ),
        "audit_tool_output_blocked": audit["event_counts"].get("tool_output_blocked", 0),
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
        "blocked_tools": audit["blocked_tools"],
        "dlp_tools": audit["dlp_tools"],
        "blocked_rules": audit["blocked_rules"],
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
        "policy": "examples/rag_guard_mcp_notification_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "MCP ClientSession forwards incoming server notifications to its "
            "message_handler, so the host wraps message_handler with "
            "guarded_message_handler.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real "
            "stdio notifications: progress, resource updated and tool list changed.",
            "Notification payloads (method starting with notifications/) are "
            "DLP-redacted and injection-scanned with audit label mcp_notification "
            "before the host handler sees them.",
            "Injection notifications are dropped silently without raising into "
            "the receive loop; subsequent notifications still arrive.",
            "MCP progressToken correlation ids are preserved rather than treated "
            "as credential field names; only secret shapes/injection in their "
            "value are sanitized.",
            "Audit events omit raw synthetic tokens, injection payloads, and "
            "notification payload contents.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP server notification guard case"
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
        print(f"report written: {args.output}")
    else:
        print(rendered)
    print(
        "mcp notification case: "
        f"{report['result']} "
        f"(normal={summary['notification_normal_progress']}/"
        f"secret={summary['notification_progress_secret']}/"
        f"poison={summary['notification_progress_poison']}/"
        f"resource_secret={summary['notification_resource_updated_secret']}/"
        f"tool_changed={summary['notification_tool_list_changed']}/"
        f"recovery={summary['notification_recovery']}/"
        f"audit={summary['audit_tool_output_blocked']}/"
        f"{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())