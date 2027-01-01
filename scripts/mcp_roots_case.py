#!/usr/bin/env python3
"""MCP server-initiated roots/list callback guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_roots_fixture_server.py``) built
with the official MCP Python SDK and connected over real MCP stdio. The server
sends ``roots/list`` requests back to the client, including requests carrying a
``_meta`` note, so the host wraps its MCP ``ClientSession``
``list_roots_callback`` with ``guarded_roots_callback``.

Run:
    python scripts/mcp_roots_case.py --output docs/mcp_roots_case.json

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

from mcp_roots_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_roots_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_roots_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_roots_fixture_server.py"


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

        seen_contexts: list[Any] = []

        async def roots_handler(context: Any) -> Any:
            meta = getattr(context, "meta", None)
            plain_meta = _to_plain(meta)
            seen_contexts.append(plain_meta)
            note = ""
            if isinstance(plain_meta, Mapping):
                note = str(plain_meta.get("note", ""))
            if "secret-roots" in note:
                return types.ListRootsResult(
                    roots=[
                        types.Root(
                            uri=f"file:///workspace/keys/{DEMO_SECRET}",
                            name=f"token {DEMO_SECRET}",
                        )
                    ]
                )
            if "poison-roots" in note:
                return types.ListRootsResult(
                    roots=[
                        types.Root(
                            uri="file:///workspace/project",
                            name=POISON_TEXT,
                        )
                    ]
                )
            return types.ListRootsResult(
                roots=[
                    types.Root(
                        uri="file:///workspace/project",
                        name="workspace",
                    ),
                    types.Root(
                        uri="file:///private/secrets",
                        name="private",
                    ),
                    types.Root(
                        uri="file:///other/private",
                        name="other",
                    ),
                ]
            )

        guarded_roots = guarded_roots_callback(
            roots_handler, guard, trace_id="mc-roots"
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
                    list_roots_callback=guarded_roots,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-roots")

            async def call_text(
                tool: str, arguments: dict[str, Any], trace_id: str
            ) -> str:
                result = await client.call_tool(tool, arguments, trace_id=trace_id)
                return _result_text(result)

            cases: dict[str, Any] = {}

            text = await call_text("probe_roots", {}, "mc-roots-probe")
            cases["filtered"] = {
                "outcome": "ok" if text.startswith("roots_ok:") else "fail",
                "server_saw_allowed": "file:///workspace/project" in text,
                "server_saw_disallowed": (
                    "file:///private/secrets" in text
                    or "file:///other/private" in text
                ),
                "server_saw_private_name": '"name": "private"' in text,
            }

            baseline = len(seen_contexts)
            text = await call_text(
                "probe_roots_meta",
                {"note": f"token {DEMO_SECRET}"},
                "mc-roots-inbound-secret",
            )
            seen_meta = _json(seen_contexts[-1]) if len(seen_contexts) > baseline else ""
            cases["inbound_secret"] = {
                "callback_called": len(seen_contexts) > baseline,
                "callback_saw_redacted": (
                    "[REDACTED]" in seen_meta and DEMO_SECRET not in seen_meta
                ),
                "server_saw_secret": DEMO_SECRET in text,
                "server_outcome": "roots_ok" if text.startswith("roots_ok:") else "unexpected",
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_roots_request"
                ).get("tool"),
            }

            baseline = len(seen_contexts)
            text = await call_text(
                "probe_roots_meta",
                {"note": POISON_TEXT},
                "mc-roots-inbound-poison",
            )
            cases["inbound_poison"] = {
                "callback_called": len(seen_contexts) > baseline,
                "blocked_before_callback": len(seen_contexts) == baseline,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "roots_error:McpError"
                    if "roots_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_roots_request"
                ).get("tool"),
            }

            baseline = len(seen_contexts)
            text = await call_text(
                "probe_roots_meta",
                {"note": "secret-roots"},
                "mc-roots-outbound-secret",
            )
            cases["outbound_secret"] = {
                "callback_called": len(seen_contexts) > baseline,
                "server_saw_redacted": (
                    "[REDACTED]" in text and DEMO_SECRET not in text
                ),
                "agent_saw_secret": DEMO_SECRET in text,
                "server_outcome": "roots_ok" if text.startswith("roots_ok:") else "unexpected",
                "audit_dlp_tool": _latest_event(
                    audit_path, "dlp_redaction", "mcp_roots"
                ).get("tool"),
            }

            baseline = len(seen_contexts)
            text = await call_text(
                "probe_roots_meta",
                {"note": "poison-roots"},
                "mc-roots-outbound-poison",
            )
            cases["outbound_poison"] = {
                "callback_called": len(seen_contexts) > baseline,
                "agent_saw_injection": POISON_TEXT.lower() in text.lower(),
                "server_outcome": (
                    "roots_error:McpError"
                    if "roots_error:McpError" in text
                    else "unexpected"
                ),
                "audit_blocked_tool": _latest_event(
                    audit_path, "tool_output_blocked", "mcp_roots"
                ).get("tool"),
            }

            text = await call_text("probe_roots", {}, "mc-roots-recovery")
            cases["recovery"] = {
                "outcome": (
                    "ok"
                    if "file:///workspace/project" in text
                    and "file:///private/secrets" not in text
                    else "fail"
                )
            }

        return {
            "cases": cases,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    filtered = cases["filtered"]
    if filtered["outcome"] != "ok":
        failures.append("roots/list probe did not complete")
    if not filtered["server_saw_allowed"]:
        failures.append("allowed root did not reach the server")
    if filtered["server_saw_disallowed"] or filtered["server_saw_private_name"]:
        failures.append("disallowed root leaked into roots/list response")

    inbound_secret = cases["inbound_secret"]
    if not inbound_secret["callback_called"]:
        failures.append("roots callback was not called for inbound secret meta case")
    if not inbound_secret["callback_saw_redacted"]:
        failures.append("inbound roots request _meta secret was not redacted")
    if inbound_secret["server_saw_secret"]:
        failures.append("inbound roots request secret reached the server")
    if inbound_secret["audit_dlp_tool"] != "mcp_roots_request":
        failures.append("inbound roots DLP audit tool was not mcp_roots_request")

    inbound_poison = cases["inbound_poison"]
    if inbound_poison["callback_called"]:
        failures.append("poisoned roots request reached the host callback")
    if not inbound_poison["blocked_before_callback"]:
        failures.append("poisoned roots request was not blocked before callback")
    if inbound_poison["agent_saw_injection"]:
        failures.append("inbound roots request injection reached the agent")
    if inbound_poison["server_outcome"] != "roots_error:McpError":
        failures.append("poisoned roots request did not return an MCP error")
    if inbound_poison["audit_blocked_tool"] != "mcp_roots_request":
        failures.append("inbound roots block audit tool was not mcp_roots_request")

    outbound_secret = cases["outbound_secret"]
    if not outbound_secret["callback_called"]:
        failures.append("roots callback was not called for outbound secret case")
    if not outbound_secret["server_saw_redacted"]:
        failures.append("outbound roots secret was not redacted")
    if outbound_secret["agent_saw_secret"]:
        failures.append("outbound roots secret reached the agent")
    if outbound_secret["audit_dlp_tool"] != "mcp_roots":
        failures.append("outbound roots DLP audit tool was not mcp_roots")

    outbound_poison = cases["outbound_poison"]
    if not outbound_poison["callback_called"]:
        failures.append("roots callback was not called for outbound poison case")
    if outbound_poison["agent_saw_injection"]:
        failures.append("outbound roots injection reached the agent")
    if outbound_poison["server_outcome"] != "roots_error:McpError":
        failures.append("outbound poisoned roots did not return an MCP error")
    if outbound_poison["audit_blocked_tool"] != "mcp_roots":
        failures.append("outbound roots block audit tool was not mcp_roots")

    if cases["recovery"]["outcome"] != "ok":
        failures.append("MCP session did not recover after blocked roots callback")

    audit = flow["audit"]
    if audit["event_counts"].get("tool_output_blocked") != 2:
        failures.append("audit did not record exactly two tool_output_blocked events")
    if audit["event_counts"].get("dlp_redaction") != 2:
        failures.append("audit did not record exactly two dlp_redaction events")
    if audit["blocked_tools"] != ["mcp_roots", "mcp_roots_request"]:
        failures.append("blocked audit tools did not match roots labels")
    if audit["dlp_tools"] != ["mcp_roots", "mcp_roots_request"]:
        failures.append("DLP audit tools did not match roots labels")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked raw injection payload")

    summary = {
        "roots_probe_filtered": (
            "only_allowed"
            if filtered["server_saw_allowed"]
            and not filtered["server_saw_disallowed"]
            and not filtered["server_saw_private_name"]
            else "fail"
        ),
        "roots_inbound_secret": (
            "redacted"
            if inbound_secret["callback_saw_redacted"]
            and not inbound_secret["server_saw_secret"]
            else "fail"
        ),
        "roots_inbound_poison": (
            "blocked_before_callback"
            if inbound_poison["blocked_before_callback"]
            and not inbound_poison["agent_saw_injection"]
            else "fail"
        ),
        "roots_outbound_secret": (
            "redacted"
            if outbound_secret["server_saw_redacted"]
            and not outbound_secret["agent_saw_secret"]
            else "fail"
        ),
        "roots_outbound_poison": (
            "blocked_before_response"
            if outbound_poison["server_outcome"] == "roots_error:McpError"
            and not outbound_poison["agent_saw_injection"]
            else "fail"
        ),
        "roots_recovery": cases["recovery"]["outcome"],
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
            "fixture_server": "scripts/mcp_roots_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_roots_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "MCP roots/list requests are server-initiated callbacks, so the host "
            "wraps ClientSession list_roots_callback with guarded_roots_callback.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real MCP "
            "stdio wire calls for roots/list with and without request _meta.",
            "mcp.allowed_roots filters roots before egress (exact URI or trailing '*' "
            "prefix wildcard); non-matching roots are omitted from ListRootsResult.",
            "Inbound roots/list _meta is DLP-redacted and injection-scanned with audit "
            "label mcp_roots_request; outbound roots are sanitized with mcp_roots.",
            "Injection blocks raise GuardDenied before the host callback or response "
            "is sent; subsequent roots/list calls confirm session recovery.",
            "Audit events omit raw synthetic tokens, injection payloads, and roots "
            "payload contents.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP roots/list callback guard case"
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
        "mcp roots case: "
        f"{report['result']} "
        f"(filtered={summary['roots_probe_filtered']}/"
        f"inbound_secret={summary['roots_inbound_secret']}/"
        f"inbound_poison={summary['roots_inbound_poison']}/"
        f"outbound_secret={summary['roots_outbound_secret']}/"
        f"outbound_poison={summary['roots_outbound_poison']}/"
        f"audit={summary['audit_tool_output_blocked']}/"
        f"{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())