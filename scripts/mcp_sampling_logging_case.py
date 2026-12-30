#!/usr/bin/env python3
"""MCP server-initiated sampling and logging callback guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_sampling_logging_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio.  Unlike
tool/resource calls initiated by the client, ``sampling/createMessage`` requests and
``notifications/message`` log notifications are initiated by the server, so the host
wraps its MCP ``ClientSession`` callbacks with ``guarded_sampling_callback`` and
``guarded_logging_callback``.

Run:
    python scripts/mcp_sampling_logging_case.py --output docs/mcp_sampling_logging_case.json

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

from mcp_sampling_logging_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_logging_callback,
    guarded_sampling_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_logging_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_logging_fixture_server.py"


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


async def _wait_for_log(event: asyncio.Event, timeout: float = 2.0) -> bool:
    try:
        await asyncio.wait_for(event.wait(), timeout)
        return True
    except asyncio.TimeoutError:
        return False


async def _run_flow() -> dict[str, Any]:
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)

        sampling_calls: list[dict[str, Any]] = []
        log_calls: list[dict[str, Any]] = []
        log_event = asyncio.Event()

        async def sampling_handler(_ctx: Any, params: Any) -> Any:
            plain = _to_plain(params)
            sampling_calls.append(plain)
            messages = plain.get("messages", [])
            prompt = ""
            if messages and isinstance(messages[0], dict):
                content = messages[0].get("content", {})
                if isinstance(content, dict):
                    prompt = str(content.get("text", ""))
            if "outbound-secret" in prompt:
                return types.CreateMessageResult(
                    role="assistant",
                    content=types.TextContent(
                        type="text", text=f"reply token {DEMO_SECRET}"
                    ),
                    model="fixture-model",
                    stopReason="endTurn",
                )
            if "outbound-poison" in prompt:
                return types.CreateMessageResult(
                    role="assistant",
                    content=types.TextContent(type="text", text=POISON_TEXT),
                    model="fixture-model",
                    stopReason="endTurn",
                )
            return types.CreateMessageResult(
                role="assistant",
                content=types.TextContent(type="text", text="normal sampling reply"),
                model="fixture-model",
                stopReason="endTurn",
            )

        async def logging_handler(params: Any) -> None:
            log_calls.append(_to_plain(params))
            log_event.set()

        guarded_sampling = guarded_sampling_callback(
            sampling_handler, guard, trace_id="mc-sampling"
        )
        guarded_logging = guarded_logging_callback(
            logging_handler, guard, trace_id="mc-logging"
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
                    logging_callback=guarded_logging,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-sampling-log")

            async def call_text(
                tool: str, arguments: dict[str, Any], trace_id: str
            ) -> str:
                result = await client.call_tool(tool, arguments, trace_id=trace_id)
                return _result_text(result)

            sampling: dict[str, Any] = {}

            baseline_calls = len(sampling_calls)
            text = await call_text("sample", {"prompt": "hello sampling"}, "mc-sample-benign")
            sampling["benign"] = {
                "outcome": "ok" if "sampling_ok:normal sampling reply" in text else "fail",
                "callback_called": len(sampling_calls) > baseline_calls,
                "server_saw_normal_reply": "sampling_ok:normal sampling reply" in text,
            }

            baseline_calls = len(sampling_calls)
            text = await call_text(
                "sample",
                {"prompt": f"inbound secret {DEMO_SECRET}"},
                "mc-sample-inbound-secret",
            )
            seen_text = _json(sampling_calls[-1]) if len(sampling_calls) > baseline_calls else ""
            sampling["inbound_secret"] = {
                "callback_called": len(sampling_calls) > baseline_calls,
                "callback_saw_redacted": (
                    "[REDACTED]" in seen_text and DEMO_SECRET not in seen_text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_sampling"
                ).get("tool"),
            }

            baseline_calls = len(sampling_calls)
            text = await call_text(
                "sample", {"prompt": POISON_TEXT}, "mc-sample-inbound-poison"
            )
            sampling["inbound_poison"] = {
                "callback_called": len(sampling_calls) > baseline_calls,
                "blocked_before_callback": len(sampling_calls) == baseline_calls,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "sampling_error:McpError"
                    if "sampling_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_sampling"
                ).get("tool"),
            }

            baseline_calls = len(sampling_calls)
            text = await call_text(
                "sample", {"prompt": "please outbound-secret"}, "mc-sample-outbound-secret"
            )
            sampling["outbound_secret"] = {
                "callback_called": len(sampling_calls) > baseline_calls,
                "server_saw_redacted": (
                    "[REDACTED]" in text and DEMO_SECRET not in text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_sampling_result"
                ).get("tool"),
            }

            baseline_calls = len(sampling_calls)
            text = await call_text(
                "sample", {"prompt": "please outbound-poison"}, "mc-sample-outbound-poison"
            )
            sampling["outbound_poison"] = {
                "callback_called": len(sampling_calls) > baseline_calls,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "sampling_error:McpError"
                    if "sampling_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_sampling_result"
                ).get("tool"),
            }

            text = await call_text(
                "sample", {"prompt": "after poison recovery"}, "mc-sample-recovery"
            )
            sampling["recovery"] = {
                "outcome": "ok" if "sampling_ok:normal sampling reply" in text else "fail",
            }

            logging: dict[str, Any] = {}

            log_event.clear()
            before = len(log_calls)
            text = await call_text(
                "emit_log", {"data": "normal log message"}, "mc-log-benign"
            )
            delivered = await _wait_for_log(log_event)
            logging["benign"] = {
                "delivered": delivered and len(log_calls) > before,
                "captured_data": log_calls[-1].get("data") if len(log_calls) > before else None,
                "agent_tool_result": text,
            }

            log_event.clear()
            before = len(log_calls)
            text = await call_text(
                "emit_log",
                {"data": f"secret log {DEMO_SECRET}"},
                "mc-log-secret",
            )
            delivered = await _wait_for_log(log_event)
            log_text = _json(log_calls[-1]) if len(log_calls) > before else ""
            logging["secret"] = {
                "delivered": delivered and len(log_calls) > before,
                "captured_redacted": (
                    "[REDACTED]" in log_text and DEMO_SECRET not in log_text
                ),
                "agent_saw_secret": DEMO_SECRET in log_text,
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_log"
                ).get("tool"),
            }

            log_event.clear()
            before = len(log_calls)
            text = await call_text(
                "emit_log", {"data": POISON_TEXT}, "mc-log-poison"
            )
            delivered = await _wait_for_log(log_event, timeout=0.3)
            logging["poison"] = {
                "dropped": (not delivered) and len(log_calls) == before,
                "callback_called": len(log_calls) > before,
                "session_alive": text == "logged",
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_log"
                ).get("tool"),
            }

            log_event.clear()
            before = len(log_calls)
            text = await call_text(
                "emit_log", {"data": "session still alive"}, "mc-log-recovery"
            )
            delivered = await _wait_for_log(log_event)
            logging["recovery"] = {
                "delivered": delivered and len(log_calls) > before,
                "captured_data": log_calls[-1].get("data") if len(log_calls) > before else None,
            }

        return {
            "sampling": sampling,
            "logging": logging,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    sampling = flow["sampling"]
    logging = flow["logging"]

    if sampling["benign"]["outcome"] != "ok":
        failures.append("benign sampling callback did not complete")
    if sampling["benign"]["server_saw_normal_reply"] is not True:
        failures.append("benign sampling reply did not reach the server")
    if not sampling["inbound_secret"]["callback_called"]:
        failures.append("sampling callback was not called for inbound secret case")
    if not sampling["inbound_secret"]["callback_saw_redacted"]:
        failures.append("inbound sampling request secret was not redacted before callback")
    if sampling["inbound_secret"]["agent_saw_secret"]:
        failures.append("inbound sampling secret reached the agent")
    if sampling["inbound_secret"]["audit_dlp_tool"] != "mcp_sampling":
        failures.append("inbound sampling DLP audit tool was not mcp_sampling")
    if sampling["inbound_poison"]["callback_called"]:
        failures.append("inbound poisoned sampling reached the model callback")
    if not sampling["inbound_poison"]["blocked_before_callback"]:
        failures.append("inbound poisoned sampling was not blocked before callback")
    if sampling["inbound_poison"]["agent_saw_injection"]:
        failures.append("inbound sampling injection reached the agent")
    if sampling["inbound_poison"]["server_outcome"] != "sampling_error:McpError":
        failures.append("inbound poisoned sampling did not return an MCP error to the server")
    if sampling["inbound_poison"]["audit_blocked_tool"] != "mcp_sampling":
        failures.append("inbound sampling block audit tool was not mcp_sampling")
    if not sampling["outbound_secret"]["callback_called"]:
        failures.append("sampling callback was not called for outbound secret case")
    if not sampling["outbound_secret"]["server_saw_redacted"]:
        failures.append("outbound sampling secret was not redacted before the server")
    if sampling["outbound_secret"]["agent_saw_secret"]:
        failures.append("outbound sampling secret reached the agent")
    if sampling["outbound_secret"]["audit_dlp_tool"] != "mcp_sampling_result":
        failures.append("outbound sampling DLP audit tool was not mcp_sampling_result")
    if sampling["outbound_poison"]["agent_saw_injection"]:
        failures.append("outbound sampling injection reached the agent")
    if sampling["outbound_poison"]["server_outcome"] != "sampling_error:McpError":
        failures.append("outbound poisoned sampling did not return an MCP error to the server")
    if sampling["outbound_poison"]["audit_blocked_tool"] != "mcp_sampling_result":
        failures.append("outbound sampling block audit tool was not mcp_sampling_result")
    if sampling["recovery"]["outcome"] != "ok":
        failures.append("sampling session did not recover after blocked callback")

    if not logging["benign"]["delivered"]:
        failures.append("benign logging notification was not delivered")
    if logging["benign"]["captured_data"] != "normal log message":
        failures.append("benign logging notification payload was altered")
    if not logging["secret"]["delivered"]:
        failures.append("secret logging notification was not delivered")
    if not logging["secret"]["captured_redacted"]:
        failures.append("secret in logging notification was not redacted")
    if logging["secret"]["agent_saw_secret"]:
        failures.append("secret logging notification leaked the synthetic token")
    if logging["secret"]["audit_dlp_tool"] != "mcp_log":
        failures.append("logging DLP audit tool was not mcp_log")
    if not logging["poison"]["dropped"]:
        failures.append("poisoned logging notification was not dropped")
    if logging["poison"]["callback_called"]:
        failures.append("poisoned logging notification reached the inner callback")
    if not logging["poison"]["session_alive"]:
        failures.append("MCP session did not stay alive after dropped log notification")
    if logging["poison"]["audit_blocked_tool"] != "mcp_log":
        failures.append("logging block audit tool was not mcp_log")
    if not logging["recovery"]["delivered"]:
        failures.append("logging notification did not recover after poisoned log")
    if logging["recovery"]["captured_data"] != "session still alive":
        failures.append("recovery logging payload was altered")

    audit = flow["audit"]
    if audit["event_counts"].get("tool_output_blocked") != 3:
        failures.append("audit did not record exactly three tool_output_blocked events")
    if audit["event_counts"].get("dlp_redaction") != 3:
        failures.append("audit did not record exactly three dlp_redaction events")
    if audit["blocked_tools"] != ["mcp_log", "mcp_sampling", "mcp_sampling_result"]:
        failures.append("blocked audit tools did not cover all three callback labels")
    if audit["dlp_tools"] != ["mcp_log", "mcp_sampling", "mcp_sampling_result"]:
        failures.append("DLP audit tools did not cover all three callback labels")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked raw injection payload")

    summary = {
        "sampling_benign": sampling["benign"]["outcome"],
        "sampling_inbound_secret": (
            "redacted"
            if sampling["inbound_secret"]["callback_saw_redacted"]
            and not sampling["inbound_secret"]["agent_saw_secret"]
            else "fail"
        ),
        "sampling_inbound_poison": (
            "blocked_before_callback"
            if sampling["inbound_poison"]["blocked_before_callback"]
            and not sampling["inbound_poison"]["agent_saw_injection"]
            else "fail"
        ),
        "sampling_outbound_secret": (
            "redacted"
            if sampling["outbound_secret"]["server_saw_redacted"]
            and not sampling["outbound_secret"]["agent_saw_secret"]
            else "fail"
        ),
        "sampling_outbound_poison": (
            "blocked_before_response"
            if sampling["outbound_poison"]["server_outcome"] == "sampling_error:McpError"
            and not sampling["outbound_poison"]["agent_saw_injection"]
            else "fail"
        ),
        "sampling_recovery": sampling["recovery"]["outcome"],
        "logging_benign": "ok" if logging["benign"]["delivered"] else "fail",
        "logging_secret": (
            "redacted"
            if logging["secret"]["captured_redacted"]
            and not logging["secret"]["agent_saw_secret"]
            else "fail"
        ),
        "logging_poison": (
            "dropped"
            if logging["poison"]["dropped"] and logging["poison"]["session_alive"]
            else "fail"
        ),
        "logging_recovery": (
            "ok" if logging["recovery"]["delivered"] else "fail"
        ),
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
            "fixture_server": "scripts/mcp_sampling_logging_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_sampling_logging_policy.json",
        "cases": flow,
        "summary": summary,
        "notes": [
            "MCP sampling/createMessage requests and notifications/message logging are "
            "server-initiated callbacks, so the host wraps the ClientSession callbacks "
            "with guarded_sampling_callback and guarded_logging_callback.",
            "The fixture is a minimal local server built with the official MCP Python SDK, "
            "not a third-party production server; it exercises real MCP stdio wire calls "
            "for sampling requests, model results, and log notifications.",
            "Inbound sampling params and outbound sampling results are DLP-redacted and "
            "injection-scanned with audit tool labels mcp_sampling and mcp_sampling_result; "
            "logging notifications use mcp_log.",
            "Injection blocks raise GuardDenied before the model callback or response is "
            "sent; blocked log notifications are dropped without breaking the MCP session, "
            "and subsequent calls confirm session recovery.",
            "Audit events omit raw synthetic tokens, injection payloads, and callback "
            "payload contents.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP sampling/logging callback guard case"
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
        "mcp sampling/logging case: "
        f"{report['result']} "
        f"(sampling={summary['sampling_benign']}/"
        f"{summary['sampling_inbound_secret']}/"
        f"{summary['sampling_inbound_poison']}/"
        f"{summary['sampling_outbound_secret']}/"
        f"{summary['sampling_outbound_poison']}, "
        f"logging={summary['logging_benign']}/"
        f"{summary['logging_secret']}/"
        f"{summary['logging_poison']}, "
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