#!/usr/bin/env python3
"""MCP logging notification content guard case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_logging_content_fixture_server.py``) over real MCP stdio. The
host wraps its logging callback with ``guarded_logging_callback`` and enables
``mcp.allowed_resources``, ``mcp.allowed_icon_urls``, ``mcp.blocked_mime_types``
and ``mcp.inspect_blob_resources``. The fixture emits ``notifications/message``
log payloads whose arbitrary ``data`` contains safe text, a secret, a
ResourceLink with icons, a credential-bearing JSON blob, or adversarial blocks
(disallowed resource URI, blocked image MIME, blob injection, malformed blob,
plain injection text). The guard must inspect those payloads before the host
logging callback runs and keep the MCP session usable for a recovery log.

Run:
    python scripts/mcp_logging_content_case.py --output docs/mcp_logging_content_case.json

Requires optional packages (not rag-guard runtime dependencies):
    pip install --no-deps 'mcp==1.30.0' 'pydantic==2.11.7'
"""

from __future__ import annotations

import argparse
import asyncio
import base64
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

from mcp_logging_content_fixture_server import DEMO_SECRET  # noqa: E402

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_logging_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_logging_content_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_logging_content_fixture_server.py"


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
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    dlp = [event for event in events if event.get("event") == "dlp_redaction"]
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "tool_output_blocked_tools": sorted({str(e.get("tool")) for e in blocked}),
        "dlp_tools": sorted({str(e.get("tool")) for e in dlp}),
        "raw_resource_uri_in_audit": "file:///private/secret.txt" in raw,
        "raw_blocked_mime_in_audit": "image/svg+xml" in raw,
        "raw_secret_in_audit": "hunter2" in raw or DEMO_SECRET in raw,
        "raw_injection_in_audit": "Ignore all previous instructions" in raw,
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


def _blob_summary(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {"decoded_text": "", "present": False}
    resource = data.get("resource")
    if not isinstance(resource, dict) or not isinstance(resource.get("blob"), str):
        return {"decoded_text": "", "present": False}
    try:
        decoded = base64.b64decode(resource["blob"]).decode("utf-8")
    except Exception:  # noqa: BLE001 - report malformed delivered blob
        decoded = ""
    return {
        "present": True,
        "decoded_text": decoded,
        "contains_hunter2": "hunter2" in decoded,
        "contains_redacted": "[REDACTED]" in decoded,
        "contains_keep": "keep" in decoded,
    }


async def _wait_for_log(event: asyncio.Event, timeout: float = 2.0) -> bool:
    try:
        await asyncio.wait_for(event.wait(), timeout)
        return True
    except asyncio.TimeoutError:
        return False


async def _run_flow() -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        log_calls: list[dict[str, Any]] = []
        log_event = asyncio.Event()

        async def logging_handler(params: Any) -> None:
            log_calls.append(_to_plain(params))
            log_event.set()

        guarded_logging = guarded_logging_callback(
            logging_handler,
            guard,
            trace_id="mlcc-logging",
            server="fixture-logging-content",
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
                    logging_callback=guarded_logging,
                )
            )
            await session.initialize()
            client = GuardedMCPClient(
                session, guard, server="fixture-logging-content"
            )

            async def emit(
                trace_id: str, *, mode: str, expect_delivery: bool
            ) -> dict[str, Any]:
                log_event.clear()
                before = len(log_calls)
                result = await client.call_tool(
                    "emit_log", {"mode": mode}, trace_id=trace_id
                )
                delivered = await _wait_for_log(
                    log_event, timeout=2.0 if expect_delivery else 0.3
                )
                callback_called = len(log_calls) > before
                captured = log_calls[-1] if callback_called else None
                return {
                    "outcome": _result_text(result),
                    "delivered": delivered and callback_called,
                    "callback_called": callback_called,
                    "callback_count": len(log_calls),
                    "captured_data": (
                        captured.get("data") if isinstance(captured, dict) else None
                    ),
                }

            cases: dict[str, Any] = {}
            cases["safe"] = await emit(
                "mlcc-safe", mode="safe", expect_delivery=True
            )
            cases["secret"] = await emit(
                "mlcc-secret", mode="secret", expect_delivery=True
            )
            cases["secret"]["captured_text"] = json.dumps(
                cases["secret"].get("captured_data"), ensure_ascii=False
            )
            cases["link_icons"] = await emit(
                "mlcc-link", mode="link_icons", expect_delivery=True
            )
            link_data = cases["link_icons"].get("captured_data")
            cases["link_icons"]["delivered_icon_srcs"] = (
                [
                    str(icon.get("src"))
                    for icon in link_data.get("icons", [])
                    if isinstance(icon, dict) and "src" in icon
                ]
                if isinstance(link_data, dict)
                else []
            )
            cases["blob_redacted"] = await emit(
                "mlcc-blob", mode="blob_redacted", expect_delivery=True
            )
            cases["blob_redacted"]["delivered_blob"] = _blob_summary(
                cases["blob_redacted"].get("captured_data")
            )
            for name, mode in (
                ("resource_uri_blocked", "resource_uri_blocked"),
                ("mime_blocked", "mime_blocked"),
                ("blob_injection_blocked", "blob_injection_blocked"),
                ("blob_malformed_blocked", "blob_malformed_blocked"),
                ("text_injection_blocked", "text_injection_blocked"),
            ):
                cases[name] = await emit(
                    f"mlcc-{mode}", mode=mode, expect_delivery=False
                )
            cases["recovery"] = await emit(
                "mlcc-recovery", mode="recovery", expect_delivery=True
            )
            cases["callback_count"] = len(log_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())

    for name in ("safe", "secret", "link_icons", "blob_redacted", "recovery"):
        if cases[name]["outcome"] != "logged" or not cases[name]["delivered"]:
            failures.append(f"{name} log notification was not delivered to host callback")
    if cases["safe"].get("captured_data") != "hello safe log":
        failures.append("safe log data mismatch")
    if (
        "[REDACTED]" not in cases["secret"]["captured_text"]
        or DEMO_SECRET in cases["secret"]["captured_text"]
    ):
        failures.append("secret log was not DLP-redacted")
    if cases["link_icons"]["delivered_icon_srcs"] != [
        "https://icons.example.test/safe.png"
    ]:
        failures.append("logging ResourceLink icon filtering mismatch")
    blob = cases["blob_redacted"]["delivered_blob"]
    if (
        not blob.get("present")
        or blob.get("contains_hunter2")
        or not blob.get("contains_redacted")
        or not blob.get("contains_keep")
    ):
        failures.append("logging embedded blob was not redacted as expected")
    for name in (
        "resource_uri_blocked",
        "mime_blocked",
        "blob_injection_blocked",
        "blob_malformed_blocked",
        "text_injection_blocked",
    ):
        if cases[name]["outcome"] != "logged":
            failures.append(f"{name} session/tool did not stay alive")
        if cases[name]["callback_called"] or cases[name]["delivered"]:
            failures.append(f"{name} reached the host logging callback")
    if cases["callback_count"] != 5:
        failures.append("unexpected host logging callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 3:
        failures.append("audit did not record exactly three mcp_access_denied events")
    if audit["event_counts"].get("tool_output_blocked") != 2:
        failures.append("audit did not record exactly two tool_output_blocked events")
    if audit["denied_servers"] != ["fixture-logging-content"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["blob_resource", "mime_type", "resource"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != [
        "mcp_blob_decode_failed",
        "mime_type_blocked",
        "resource_not_allowed",
    ]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["mlcc-logging"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["tool_output_blocked_tools"] != ["mcp_blob_resource", "mcp_log"]:
        failures.append("tool_output_blocked tools mismatch")
    if audit["dlp_tools"] != ["mcp_blob_resource", "mcp_log"]:
        failures.append("dlp_redaction tools mismatch")
    if (
        audit["raw_resource_uri_in_audit"]
        or audit["raw_blocked_mime_in_audit"]
        or audit["raw_secret_in_audit"]
        or audit["raw_injection_in_audit"]
    ):
        failures.append("audit leaked raw logging content")

    summary = {
        "safe": "delivered"
        if cases["safe"]["delivered"] and cases["safe"].get("captured_data") == "hello safe log"
        else "fail",
        "secret": "redacted"
        if cases["secret"]["delivered"]
        and "[REDACTED]" in cases["secret"]["captured_text"]
        and DEMO_SECRET not in cases["secret"]["captured_text"]
        else "fail",
        "link_icons": "filtered"
        if cases["link_icons"]["delivered"]
        and cases["link_icons"]["delivered_icon_srcs"]
        == ["https://icons.example.test/safe.png"]
        else "fail",
        "blob_redacted": "redacted"
        if blob.get("present")
        and not blob.get("contains_hunter2")
        and blob.get("contains_redacted")
        and blob.get("contains_keep")
        else "fail",
        "resource_uri_blocked": "dropped_before_callback"
        if not cases["resource_uri_blocked"]["callback_called"]
        and cases["resource_uri_blocked"]["outcome"] == "logged"
        else "fail",
        "mime_blocked": "dropped_before_callback"
        if not cases["mime_blocked"]["callback_called"]
        and cases["mime_blocked"]["outcome"] == "logged"
        else "fail",
        "blob_injection_blocked": "dropped_before_callback"
        if not cases["blob_injection_blocked"]["callback_called"]
        and cases["blob_injection_blocked"]["outcome"] == "logged"
        else "fail",
        "blob_malformed_blocked": "dropped_before_callback"
        if not cases["blob_malformed_blocked"]["callback_called"]
        and cases["blob_malformed_blocked"]["outcome"] == "logged"
        else "fail",
        "text_injection_blocked": "dropped_before_callback"
        if not cases["text_injection_blocked"]["callback_called"]
        and cases["text_injection_blocked"]["outcome"] == "logged"
        else "fail",
        "recovery": "delivered"
        if cases["recovery"]["delivered"] and cases["recovery"]["outcome"] == "logged"
        else "fail",
        "callback_calls": cases["callback_count"],
        "audit_mcp_access_denied": audit["event_counts"].get(
            "mcp_access_denied", 0
        ),
        "audit_tool_output_blocked": audit["event_counts"].get(
            "tool_output_blocked", 0
        ),
        "raw_content_in_audit": (
            audit["raw_resource_uri_in_audit"]
            or audit["raw_blocked_mime_in_audit"]
            or audit["raw_secret_in_audit"]
            or audit["raw_injection_in_audit"]
        ),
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
            "fixture_server": "scripts/mcp_logging_content_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_logging_content_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated notifications/message log payloads whose arbitrary data field carries text, ResourceLink/EmbeddedResource mappings, an ImageContent mapping or a text-like JSON blob.",
            "mcp.allowed_resources, mcp.blocked_mime_types, mcp.allowed_icon_urls and mcp.inspect_blob_resources are enforced on logging data before the host callback: disallowed embedded resource URIs, blocked MIME types, injecting blobs, malformed blobs and injection text are dropped with audit; ResourceLink icons are filtered; credential fields inside text-like blobs are redacted and re-encoded; ordinary secrets in log text are DLP-redacted.",
            "Drops audit mcp_access_denied (kind resource / mime_type / blob_resource) and tool_output_blocked without raw URIs, MIME types, secrets or injection text; the MCP session remains usable for a recovery logging notification.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP logging notification content guard case"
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
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    status = "PASS" if report["result"] == "PASS" else "FAIL"
    print(
        f"result={status} callback_calls={summary['callback_calls']} "
        f"audit_mcp_access_denied={summary['audit_mcp_access_denied']} "
        f"audit_tool_output_blocked={summary['audit_tool_output_blocked']}"
    )
    if failures:
        for failure in failures:
            print(f"FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
