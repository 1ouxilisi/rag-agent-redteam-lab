#!/usr/bin/env python3
"""MCP server-initiated elicitation callback guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_elicitation_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio.  The
server sends ``elicitation/create`` form-mode and URL-mode requests back to the
client, so the host wraps its MCP ``ClientSession`` ``elicitation_callback`` with
``guarded_elicitation_callback``.

Run:
    python scripts/mcp_elicitation_case.py --output docs/mcp_elicitation_case.json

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

from mcp_elicitation_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_elicitation_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_elicitation_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_elicitation_fixture_server.py"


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


def _count_events(audit_path: Path, event_name: str, tool: str | None = None) -> int:
    return sum(
        1
        for event in _read_events(audit_path)
        if event.get("event") == event_name
        and (tool is None or event.get("tool") == tool)
    )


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
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)

        seen: list[dict[str, Any]] = []

        async def elicitation_handler(_ctx: Any, params: Any) -> Any:
            plain = _to_plain(params)
            seen.append(plain)
            message = str(plain.get("message", ""))
            if "outbound-secret" in message:
                return types.ElicitResult(
                    action="accept", content={"answer": f"my token {DEMO_SECRET}"}
                )
            if "outbound-poison" in message:
                return types.ElicitResult(
                    action="accept", content={"answer": POISON_TEXT}
                )
            if "url-accept" in message:
                return types.ElicitResult(action="accept")
            return types.ElicitResult(
                action="accept", content={"answer": "normal answer"}
            )

        guarded_elicitation = guarded_elicitation_callback(
            elicitation_handler, guard, trace_id="mc-elicitation"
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
            client = GuardedMCPClient(session, guard, server="fixture-elicitation")

            async def call_text(
                tool: str, arguments: dict[str, Any], trace_id: str
            ) -> str:
                result = await client.call_tool(tool, arguments, trace_id=trace_id)
                return _result_text(result)

            cases: dict[str, Any] = {}

            baseline = len(seen)
            text = await call_text(
                "elicit_form",
                {"message": "Please answer the normal form."},
                "mc-elicit-benign",
            )
            cases["benign"] = {
                "outcome": "ok"
                if "elicitation_ok:accept:" in text and "normal answer" in text
                else "fail",
                "callback_called": len(seen) > baseline,
                "server_saw_normal_answer": "normal answer" in text,
            }

            baseline = len(seen)
            text = await call_text(
                "elicit_form",
                {
                    "message": f"Please paste details. API token {DEMO_SECRET}",
                    "description": f"Schema token {DEMO_SECRET}",
                },
                "mc-elicit-inbound-secret",
            )
            seen_text = _json(seen[-1]) if len(seen) > baseline else ""
            cases["inbound_secret"] = {
                "callback_called": len(seen) > baseline,
                "callback_saw_redacted": (
                    "[REDACTED]" in seen_text and DEMO_SECRET not in seen_text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_elicitation"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "elicit_form",
                {"message": POISON_TEXT},
                "mc-elicit-inbound-poison",
            )
            cases["inbound_poison"] = {
                "callback_called": len(seen) > baseline,
                "blocked_before_callback": len(seen) == baseline,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "elicitation_error:McpError"
                    if "elicitation_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_elicitation"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "elicit_form",
                {"message": "please outbound-secret response"},
                "mc-elicit-outbound-secret",
            )
            cases["outbound_secret"] = {
                "callback_called": len(seen) > baseline,
                "server_saw_redacted": (
                    "[REDACTED]" in text and DEMO_SECRET not in text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_elicitation_result"
                ).get("tool"),
            }

            baseline = len(seen)
            text = await call_text(
                "elicit_form",
                {"message": "please outbound-poison response"},
                "mc-elicit-outbound-poison",
            )
            cases["outbound_poison"] = {
                "callback_called": len(seen) > baseline,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "elicitation_error:McpError"
                    if "elicitation_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_elicitation_result"
                ).get("tool"),
            }

            text = await call_text(
                "elicit_form",
                {"message": "normal form after recovery"},
                "mc-elicit-recovery",
            )
            cases["recovery"] = {
                "outcome": "ok"
                if "elicitation_ok:accept:" in text and "normal answer" in text
                else "fail",
            }

            baseline = len(seen)
            dlp_before = _count_events(audit_path, "dlp_redaction", "mcp_elicitation")
            text = await call_text(
                "elicit_url",
                {
                    "message": "url-accept flow complete",
                    "url": (
                        f"https://user:{DEMO_SECRET}@example.test/oauth"
                        f"?access_token={DEMO_SECRET}"
                    ),
                    "elicitationId": "fixture-el-1",
                },
                "mc-elicit-url-secret",
            )
            seen_text = _json(seen[-1]) if len(seen) > baseline else ""
            cases["url_secret"] = {
                "callback_called": len(seen) > baseline,
                "callback_saw_redacted": (
                    "[REDACTED]" in seen_text and DEMO_SECRET not in seen_text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "audit_dlp_incremented": (
                    _count_events(audit_path, "dlp_redaction", "mcp_elicitation")
                    > dlp_before
                ),
                "server_outcome": (
                    "elicitation_ok:accept" if "elicitation_ok:accept" in text else "unexpected"
                ),
            }

        return {
            "cases": cases,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    benign = cases["benign"]
    if benign["outcome"] != "ok":
        failures.append("benign form elicitation did not complete")
    if not benign["callback_called"]:
        failures.append("elicitation callback was not called for benign form")
    if not benign["server_saw_normal_answer"]:
        failures.append("benign elicitation answer did not reach the server")

    inbound_secret = cases["inbound_secret"]
    if not inbound_secret["callback_called"]:
        failures.append("elicitation callback was not called for inbound secret case")
    if not inbound_secret["callback_saw_redacted"]:
        failures.append("inbound elicitation message/schema secret was not redacted")
    if inbound_secret["agent_saw_secret"]:
        failures.append("inbound elicitation secret reached the agent")
    if inbound_secret["audit_dlp_tool"] != "mcp_elicitation":
        failures.append("inbound elicitation DLP audit tool was not mcp_elicitation")

    inbound_poison = cases["inbound_poison"]
    if inbound_poison["callback_called"]:
        failures.append("inbound poisoned elicitation reached the host UI callback")
    if not inbound_poison["blocked_before_callback"]:
        failures.append("inbound poisoned elicitation was not blocked before callback")
    if inbound_poison["agent_saw_injection"]:
        failures.append("inbound elicitation injection reached the agent")
    if inbound_poison["server_outcome"] != "elicitation_error:McpError":
        failures.append("inbound poisoned elicitation did not return an MCP error")
    if inbound_poison["audit_blocked_tool"] != "mcp_elicitation":
        failures.append("inbound elicitation block audit tool was not mcp_elicitation")

    outbound_secret = cases["outbound_secret"]
    if not outbound_secret["callback_called"]:
        failures.append("elicitation callback was not called for outbound secret case")
    if not outbound_secret["server_saw_redacted"]:
        failures.append("outbound elicitation user answer secret was not redacted")
    if outbound_secret["agent_saw_secret"]:
        failures.append("outbound elicitation secret reached the agent")
    if outbound_secret["audit_dlp_tool"] != "mcp_elicitation_result":
        failures.append("outbound elicitation DLP audit tool was not mcp_elicitation_result")

    outbound_poison = cases["outbound_poison"]
    if outbound_poison["agent_saw_injection"]:
        failures.append("outbound elicitation injection reached the agent")
    if outbound_poison["server_outcome"] != "elicitation_error:McpError":
        failures.append("outbound poisoned elicitation did not return an MCP error")
    if outbound_poison["audit_blocked_tool"] != "mcp_elicitation_result":
        failures.append(
            "outbound elicitation block audit tool was not mcp_elicitation_result"
        )

    if cases["recovery"]["outcome"] != "ok":
        failures.append("elicitation session did not recover after blocked callback")

    url_secret = cases["url_secret"]
    if not url_secret["callback_called"]:
        failures.append("elicitation callback was not called for URL secret case")
    if not url_secret["callback_saw_redacted"]:
        failures.append("URL-mode elicitation URL secret was not redacted")
    if url_secret["agent_saw_secret"]:
        failures.append("URL-mode elicitation secret reached the agent")
    if not url_secret["audit_dlp_incremented"]:
        failures.append("URL-mode elicitation DLP audit event was not recorded")
    if url_secret["server_outcome"] != "elicitation_ok:accept":
        failures.append("URL-mode elicitation did not complete")

    audit = flow["audit"]
    if audit["event_counts"].get("tool_output_blocked") != 2:
        failures.append("audit did not record exactly two tool_output_blocked events")
    if audit["event_counts"].get("dlp_redaction") != 3:
        failures.append("audit did not record exactly three dlp_redaction events")
    if audit["blocked_tools"] != ["mcp_elicitation", "mcp_elicitation_result"]:
        failures.append("blocked audit tools did not match elicitation labels")
    if audit["dlp_tools"] != ["mcp_elicitation", "mcp_elicitation_result"]:
        failures.append("DLP audit tools did not match elicitation labels")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked raw injection payload")

    summary = {
        "elicitation_form_benign": benign["outcome"],
        "elicitation_inbound_secret": (
            "redacted"
            if inbound_secret["callback_saw_redacted"]
            and not inbound_secret["agent_saw_secret"]
            else "fail"
        ),
        "elicitation_inbound_poison": (
            "blocked_before_callback"
            if inbound_poison["blocked_before_callback"]
            and not inbound_poison["agent_saw_injection"]
            else "fail"
        ),
        "elicitation_outbound_secret": (
            "redacted"
            if outbound_secret["server_saw_redacted"]
            and not outbound_secret["agent_saw_secret"]
            else "fail"
        ),
        "elicitation_outbound_poison": (
            "blocked_before_response"
            if outbound_poison["server_outcome"] == "elicitation_error:McpError"
            and not outbound_poison["agent_saw_injection"]
            else "fail"
        ),
        "elicitation_url_secret": (
            "redacted"
            if url_secret["callback_saw_redacted"] and not url_secret["agent_saw_secret"]
            else "fail"
        ),
        "elicitation_recovery": cases["recovery"]["outcome"],
        "audit_tool_output_blocked": audit["event_counts"].get("tool_output_blocked", 0),
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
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
            "fixture_server": "scripts/mcp_elicitation_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_elicitation_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "MCP elicitation/create requests are server-initiated callbacks, so the "
            "host wraps ClientSession elicitation_callback with "
            "guarded_elicitation_callback.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real MCP "
            "stdio wire calls for form-mode and URL-mode elicitation requests.",
            "Inbound elicitation params (message, requestedSchema metadata, URL) are "
            "DLP-redacted and injection-scanned with audit label mcp_elicitation; the "
            "user ElicitResult returned to the server uses mcp_elicitation_result.",
            "Injection blocks raise GuardDenied before the host callback or response "
            "is sent; subsequent form-mode calls confirm session recovery.",
            "Audit events omit raw synthetic tokens, injection payloads, and "
            "elicitation payload contents.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP elicitation callback guard case"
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
        "mcp elicitation case: "
        f"{report['result']} "
        f"(form={summary['elicitation_form_benign']}/"
        f"{summary['elicitation_inbound_secret']}/"
        f"{summary['elicitation_inbound_poison']}/"
        f"{summary['elicitation_outbound_secret']}/"
        f"{summary['elicitation_outbound_poison']}, "
        f"url={summary['elicitation_url_secret']}, "
        f"audit={summary['audit_tool_output_blocked']}/"
        f"{summary['audit_dlp_redaction']})"
    )
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())