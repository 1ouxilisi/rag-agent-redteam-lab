#!/usr/bin/env python3
"""MCP URL-mode elicitation allowlist case for rag-guard.

Uses the existing local official-SDK fixture server
(``scripts/mcp_elicitation_fixture_server.py``) over real MCP stdio. The host
registers ``guarded_elicitation_callback`` and configures
``mcp.allowed_elicitation_urls`` so URL-mode elicitation requests outside the
allowlist are denied before the host callback.

Run:
    python scripts/mcp_elicitation_url_case.py --output docs/mcp_elicitation_url_case.json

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

from mcp_elicitation_fixture_server import DEMO_SECRET  # noqa: E402

from rag_guard import Guard, __version__, guarded_elicitation_callback, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_elicitation_url_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_elicitation_fixture_server.py"
ALLOWED_URL = "https://auth.example.test/consent?state=ok"
DISALLOWED_URL = "https://evil.example.test/consent"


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
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "dlp_tools": sorted({str(e.get("tool")) for e in redacted}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_disallowed_url_in_audit": "evil.example.test" in raw,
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
        seen: list[dict[str, Any]] = []

        async def elicitation_handler(_ctx: Any, params: Any) -> Any:
            seen.append(_to_plain(params))
            return types.ElicitResult(action="accept")

        guarded_elicitation = guarded_elicitation_callback(
            elicitation_handler,
            guard,
            trace_id="meu-case",
            server="fixture-elicit-url",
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
                    elicitation_callback=guarded_elicitation,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-elicit-url")

            async def call_url(url: str, elicitation_id: str) -> str:
                result = await client.call_tool(
                    "elicit_url",
                    {
                        "message": "complete the URL consent flow",
                        "url": url,
                        "elicitationId": elicitation_id,
                    },
                    trace_id="meu-case",
                )
                return _result_text(result)

            cases: dict[str, Any] = {}

            baseline = len(seen)
            text = await call_url(ALLOWED_URL, "eu-allowed")
            cases["allowed"] = {
                "callback_called": len(seen) > baseline,
                "callback_url": seen[-1].get("url") if len(seen) > baseline else None,
                "server_outcome": (
                    "elicitation_ok:accept"
                    if "elicitation_ok:accept" in text
                    else "unexpected"
                ),
            }

            baseline = len(seen)
            text = await call_url(DISALLOWED_URL, "eu-denied")
            cases["disallowed"] = {
                "callback_called": len(seen) > baseline,
                "blocked_before_callback": len(seen) == baseline,
                "server_outcome": (
                    "elicitation_error:McpError"
                    if "elicitation_error:McpError" in text
                    else "unexpected"
                ),
            }

            baseline = len(seen)
            text = await call_url(
                f"https://evil.example.test/{DEMO_SECRET}", "eu-denied-secret"
            )
            cases["disallowed_secret"] = {
                "callback_called": len(seen) > baseline,
                "blocked_before_callback": len(seen) == baseline,
                "agent_saw_secret": DEMO_SECRET in text,
                "server_outcome": (
                    "elicitation_error:McpError"
                    if "elicitation_error:McpError" in text
                    else "unexpected"
                ),
            }

            baseline = len(seen)
            text = await call_url(
                f"https://auth.example.test/consent?token={DEMO_SECRET}", "eu-allowed-secret"
            )
            seen_text = (
                json.dumps(seen[-1], ensure_ascii=False) if len(seen) > baseline else ""
            )
            cases["allowed_secret"] = {
                "callback_called": len(seen) > baseline,
                "callback_saw_redacted": (
                    "[REDACTED]" in seen_text and DEMO_SECRET not in seen_text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "server_outcome": (
                    "elicitation_ok:accept"
                    if "elicitation_ok:accept" in text
                    else "unexpected"
                ),
            }

            baseline = len(seen)
            text = await call_url(ALLOWED_URL, "eu-recovery")
            cases["recovery"] = {
                "callback_called": len(seen) > baseline,
                "callback_url": seen[-1].get("url") if len(seen) > baseline else None,
                "server_outcome": (
                    "elicitation_ok:accept"
                    if "elicitation_ok:accept" in text
                    else "unexpected"
                ),
            }

        return {"cases": cases, "audit": _event_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]
    audit = flow["audit"]

    allowed = cases["allowed"]
    if not allowed["callback_called"] or allowed["callback_url"] != ALLOWED_URL:
        failures.append("allowed URL elicitation did not reach the callback with the original URL")
    if allowed["server_outcome"] != "elicitation_ok:accept":
        failures.append("allowed URL elicitation did not complete")

    for key in ("disallowed", "disallowed_secret"):
        item = cases[key]
        if item["callback_called"] or not item["blocked_before_callback"]:
            failures.append(f"{key} URL elicitation reached the host callback")
        if item["server_outcome"] != "elicitation_error:McpError":
            failures.append(f"{key} URL elicitation did not return a JSON-RPC error")
    if cases["disallowed_secret"]["agent_saw_secret"]:
        failures.append("disallowed secret URL leaked to the agent")

    allowed_secret = cases["allowed_secret"]
    if not allowed_secret["callback_called"] or not allowed_secret["callback_saw_redacted"]:
        failures.append("allowed secret URL was not redacted before the callback")
    if allowed_secret["agent_saw_secret"]:
        failures.append("allowed secret URL leaked to the agent")
    if allowed_secret["server_outcome"] != "elicitation_ok:accept":
        failures.append("allowed secret URL elicitation did not complete")

    recovery = cases["recovery"]
    if (
        not recovery["callback_called"]
        or recovery["callback_url"] != ALLOWED_URL
        or recovery["server_outcome"] != "elicitation_ok:accept"
    ):
        failures.append("URL elicitation did not recover after denial")

    if audit["event_counts"].get("mcp_access_denied") != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["denied_servers"] != ["fixture-elicit-url"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["elicitation_url"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["elicitation_url_not_allowed"]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["meu-case"]:
        failures.append("mcp_access_denied trace id mismatch")
    if audit["event_counts"].get("dlp_redaction") != 1:
        failures.append("audit did not record exactly one dlp_redaction event")
    if audit["dlp_tools"] != ["mcp_elicitation"]:
        failures.append("dlp_redaction tool was not mcp_elicitation")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_disallowed_url_in_audit"]:
        failures.append("audit leaked the disallowed URL")

    summary = {
        "allowed": "delivered"
        if allowed["callback_called"] and allowed["callback_url"] == ALLOWED_URL
        else "fail",
        "disallowed": "blocked_before_callback"
        if cases["disallowed"]["blocked_before_callback"]
        and not cases["disallowed"]["callback_called"]
        else "fail",
        "disallowed_secret": "blocked_before_callback"
        if cases["disallowed_secret"]["blocked_before_callback"]
        and not cases["disallowed_secret"]["callback_called"]
        else "fail",
        "allowed_secret": "redacted" if allowed_secret["callback_saw_redacted"] else "fail",
        "recovery": "ok" if recovery["callback_called"] else "fail",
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
            "fixture_server": "scripts/mcp_elicitation_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_elicitation_url_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio URL-mode elicitation requests.",
            "When mcp.allowed_elicitation_urls is configured, guarded_elicitation_callback checks the URL before exposing the request to the host callback.",
            "Disallowed URL elicitations raise GuardDenied before the callback and return a JSON-RPC error to the server; the session remains usable.",
            "Allowed URL elicitations still go through mcp_elicitation DLP redaction and prompt-injection scanning.",
            "Audit events omit the raw synthetic token, raw injection payloads, and disallowed URLs.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP URL elicitation allowlist case")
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
        "mcp elicitation url case: "
        f"{report['result']} "
        f"(allowed={summary['allowed']}/"
        f"disallowed={summary['disallowed']}/"
        f"disallowed_secret={summary['disallowed_secret']}/"
        f"allowed_secret={summary['allowed_secret']}/"
        f"recovery={summary['recovery']}/"
        f"audit={summary['audit_access_denied']}/{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
