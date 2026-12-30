#!/usr/bin/env python3
"""MCP resource subscription guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_subscription_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. The
host wraps ``ClientSession.message_handler`` with ``guarded_message_handler`` and
calls ``GuardedMCPClient.subscribe_resource`` / ``unsubscribe_resource`` to verify
that ``mcp.allowed_resources`` gates subscription lifecycle requests before
server I/O while resource-updated notifications still reach the guarded handler.

Run:
    python scripts/mcp_subscription_case.py --output docs/mcp_subscription_case.json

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

from mcp_subscription_fixture_server import (  # noqa: E402
    ALLOWED_RESOURCE,
    DENIED_RESOURCE,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    guarded_message_handler,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_subscription_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_subscription_fixture_server.py"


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
    return json.dumps(plain, ensure_ascii=False)


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = _read_events(audit_path)
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    denied = [event for event in events if event.get("event") == "mcp_access_denied"]
    return {
        "event_counts": counts,
        "mcp_access_denied": len(denied),
        "denied_codes": sorted({str(event.get("code")) for event in denied}),
        "denied_kinds": sorted({str(event.get("kind")) for event in denied}),
        "denied_servers": sorted({str(event.get("server")) for event in denied}),
        "raw_denied_resource_in_audit": DENIED_RESOURCE in raw,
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
            notification_handler, guard, trace_id="mc-subscription"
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
            client = GuardedMCPClient(session, guard, server="fixture-subscription")

            async def subscription_state(trace_id: str) -> dict[str, Any]:
                result = await client.call_tool(
                    "subscription_state", {}, trace_id=trace_id
                )
                return json.loads(_result_text(result))

            async def wait_notification(before: int) -> dict[str, Any]:
                for _ in range(100):
                    if len(seen) > before:
                        return seen[before]
                    await asyncio.sleep(0.01)
                return {}

            cases: dict[str, Any] = {}
            baseline_state = await subscription_state("mc-sub-baseline")
            cases["baseline_state"] = baseline_state

            before_seen = len(seen)
            allowed_result = await client.subscribe_resource(
                ALLOWED_RESOURCE, trace_id="mc-sub-allowed"
            )
            entry = await wait_notification(before_seen)
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            state_after_allowed = await subscription_state("mc-sub-state-allowed")
            cases["allowed_subscribe"] = {
                "result": allowed_result,
                "handler_called": len(seen) > before_seen,
                "rebuilt_model": bool(entry.get("is_notification_model")),
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "uri": params.get("uri") if isinstance(params, Mapping) else None,
                "state": state_after_allowed,
            }

            before_seen = len(seen)
            denied_code = None
            try:
                await client.subscribe_resource(
                    DENIED_RESOURCE, trace_id="mc-sub-denied"
                )
            except GuardDenied as exc:
                denied_code = exc.decision.code
            state_after_denied_subscribe = await subscription_state(
                "mc-sub-state-denied"
            )
            denied_event = _latest_event(audit_path, "mcp_access_denied")
            cases["denied_subscribe"] = {
                "code": denied_code,
                "handler_called": len(seen) > before_seen,
                "state": state_after_denied_subscribe,
                "audit_server": denied_event.get("server"),
                "audit_kind": denied_event.get("kind"),
                "audit_code": denied_event.get("code"),
            }

            denied_unsub_code = None
            try:
                await client.unsubscribe_resource(
                    DENIED_RESOURCE, trace_id="mc-sub-unsub-denied"
                )
            except GuardDenied as exc:
                denied_unsub_code = exc.decision.code
            state_after_denied_unsubscribe = await subscription_state(
                "mc-sub-state-unsub-denied"
            )
            cases["denied_unsubscribe"] = {
                "code": denied_unsub_code,
                "state": state_after_denied_unsubscribe,
            }

            unsub_result = await client.unsubscribe_resource(
                ALLOWED_RESOURCE, trace_id="mc-sub-unsub-allowed"
            )
            state_after_unsubscribe = await subscription_state("mc-sub-state-unsub")
            cases["allowed_unsubscribe"] = {
                "result": unsub_result,
                "state": state_after_unsubscribe,
            }

            before_seen = len(seen)
            recovery_result = await client.subscribe_resource(
                ALLOWED_RESOURCE, trace_id="mc-sub-recovery"
            )
            entry = await wait_notification(before_seen)
            plain = entry.get("plain", {})
            params = plain.get("params", {}) if isinstance(plain, Mapping) else {}
            state_after_recovery = await subscription_state("mc-sub-state-recovery")
            cases["recovery_subscribe"] = {
                "result": recovery_result,
                "handler_called": len(seen) > before_seen,
                "method": plain.get("method") if isinstance(plain, Mapping) else None,
                "uri": params.get("uri") if isinstance(params, Mapping) else None,
                "state": state_after_recovery,
            }

        return {
            "cases": cases,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    baseline = cases["baseline_state"]
    if baseline != {"active": [], "subscribe_calls": 0, "unsubscribe_calls": 0}:
        failures.append("fixture baseline subscription state mismatch")

    allowed = cases["allowed_subscribe"]
    allowed_state = allowed["state"]
    if allowed["result"] != {}:
        failures.append("allowed subscribe result was not an empty mapping")
    if not allowed["handler_called"] or not allowed["rebuilt_model"]:
        failures.append("resource updated notification did not reach the handler")
    if allowed["method"] != "notifications/resources/updated":
        failures.append("resource updated notification method mismatch")
    if allowed["uri"] != ALLOWED_RESOURCE:
        failures.append("resource updated notification URI mismatch")
    if allowed_state.get("active") != [ALLOWED_RESOURCE]:
        failures.append("allowed subscribe did not reach the server")
    if allowed_state.get("subscribe_calls") != 1:
        failures.append("server subscribe call count mismatch after allowed subscribe")

    denied = cases["denied_subscribe"]
    denied_state = denied["state"]
    if denied["code"] != "resource_not_allowed":
        failures.append("denied subscribe did not raise resource_not_allowed")
    if denied["handler_called"]:
        failures.append("denied subscribe still produced a notification")
    if denied_state.get("subscribe_calls") != 1:
        failures.append("denied subscribe reached server I/O")
    if denied_state.get("active") != [ALLOWED_RESOURCE]:
        failures.append("denied subscribe changed server active subscriptions")
    if denied["audit_server"] != "fixture-subscription":
        failures.append("denied subscribe audit server mismatch")
    if denied["audit_kind"] != "resource":
        failures.append("denied subscribe audit kind mismatch")
    if denied["audit_code"] != "resource_not_allowed":
        failures.append("denied subscribe audit code mismatch")

    denied_unsub = cases["denied_unsubscribe"]
    denied_unsub_state = denied_unsub["state"]
    if denied_unsub["code"] != "resource_not_allowed":
        failures.append("denied unsubscribe did not raise resource_not_allowed")
    if denied_unsub_state.get("unsubscribe_calls") != 0:
        failures.append("denied unsubscribe reached server I/O")
    if denied_unsub_state.get("active") != [ALLOWED_RESOURCE]:
        failures.append("denied unsubscribe changed server active subscriptions")

    unsub = cases["allowed_unsubscribe"]
    unsub_state = unsub["state"]
    if unsub["result"] != {}:
        failures.append("allowed unsubscribe result was not an empty mapping")
    if unsub_state.get("active") != []:
        failures.append("allowed unsubscribe did not remove active subscription")
    if unsub_state.get("unsubscribe_calls") != 1:
        failures.append("server unsubscribe call count mismatch")
    if unsub_state.get("subscribe_calls") != 1:
        failures.append("allowed unsubscribe changed subscribe call count")

    recovery = cases["recovery_subscribe"]
    recovery_state = recovery["state"]
    if not recovery["handler_called"]:
        failures.append("recovery subscribe notification did not reach handler")
    if recovery["method"] != "notifications/resources/updated":
        failures.append("recovery notification method mismatch")
    if recovery["uri"] != ALLOWED_RESOURCE:
        failures.append("recovery notification URI mismatch")
    if recovery_state.get("active") != [ALLOWED_RESOURCE]:
        failures.append("recovery subscribe did not restore server subscription")
    if recovery_state.get("subscribe_calls") != 2:
        failures.append("server subscribe count mismatch after recovery")

    audit = flow["audit"]
    if audit["mcp_access_denied"] != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["denied_codes"] != ["resource_not_allowed"]:
        failures.append("denied audit codes did not match resource_not_allowed")
    if audit["denied_kinds"] != ["resource"]:
        failures.append("denied audit kinds did not match resource")
    if audit["denied_servers"] != ["fixture-subscription"]:
        failures.append("denied audit servers did not match fixture-subscription")
    if audit["raw_denied_resource_in_audit"]:
        failures.append("audit leaked the denied resource URI")

    summary = {
        "subscription_allowed": (
            "active_notification_delivered"
            if allowed["handler_called"]
            and allowed["rebuilt_model"]
            and allowed_state.get("active") == [ALLOWED_RESOURCE]
            else "fail"
        ),
        "subscription_denied": (
            "blocked_before_server_io"
            if denied["code"] == "resource_not_allowed"
            and denied_state.get("subscribe_calls") == 1
            and not denied["handler_called"]
            else "fail"
        ),
        "subscription_unsubscribe_denied": (
            "blocked_before_server_io"
            if denied_unsub["code"] == "resource_not_allowed"
            and denied_unsub_state.get("unsubscribe_calls") == 0
            else "fail"
        ),
        "subscription_unsubscribe_allowed": (
            "unsubscribed"
            if unsub["result"] == {} and unsub_state.get("active") == []
            else "fail"
        ),
        "subscription_recovery": (
            "ok"
            if recovery["handler_called"]
            and recovery["uri"] == ALLOWED_RESOURCE
            and recovery_state.get("active") == [ALLOWED_RESOURCE]
            else "fail"
        ),
        "audit_mcp_access_denied": audit["mcp_access_denied"],
        "denied_codes": audit["denied_codes"],
        "server_subscribe_calls": recovery_state.get("subscribe_calls", 0),
        "server_unsubscribe_calls": unsub_state.get("unsubscribe_calls", 0),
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
            "fixture_server": "scripts/mcp_subscription_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_subscription_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "MCP resources/subscribe and resources/unsubscribe are now exposed "
            "through GuardedMCPClient, which enforces mcp.allowed_resources "
            "before any server I/O.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real "
            "stdio resources/list, subscribe, unsubscribe and resource-updated "
            "notifications.",
            "Denied subscribe/unsubscribe requests raise GuardDenied with code "
            "resource_not_allowed and write mcp_access_denied without logging "
            "the raw target URI or reaching the server.",
            "Resource-updated notifications still pass through "
            "guarded_message_handler and preserve the URI for allowed resources.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP resource subscription guard case"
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
        "mcp subscription case: "
        f"{report['result']} "
        f"(allowed={summary['subscription_allowed']}/"
        f"denied={summary['subscription_denied']}/"
        f"unsub_denied={summary['subscription_unsubscribe_denied']}/"
        f"unsub={summary['subscription_unsubscribe_allowed']}/"
        f"recovery={summary['subscription_recovery']}/"
        f"audit={summary['audit_mcp_access_denied']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())