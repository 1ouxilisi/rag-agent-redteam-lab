#!/usr/bin/env python3
"""MCP sampling message content guard case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_sampling_content_fixture_server.py``) over real MCP stdio. The
host wraps its sampling callback with ``guarded_sampling_callback`` and enables
``mcp.allowed_resources``, ``mcp.allowed_icon_urls``, ``mcp.blocked_mime_types``
and ``mcp.inspect_blob_resources``. The fixture asks the host to sample with a
``tool_result`` content block carrying safe nested blocks, a disallowed resource
URI, a blocked image MIME type, a text-like blob containing a credential field
and a blob containing a prompt injection payload. The guard must inspect those
sampling message blocks before the host callback runs and keep the MCP session
usable for a recovery request.

Run:
    python scripts/mcp_sampling_content_case.py --output docs/mcp_sampling_content_case.json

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

from rag_guard import (  # noqa: E402
    Guard,
    __version__,
    guarded_sampling_callback,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_sampling_content_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_sampling_content_fixture_server.py"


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
    injection = [
        event for event in events if event.get("event") == "tool_output_blocked"
    ]
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "tool_output_blocked_tools": sorted(
            {str(e.get("tool")) for e in injection}
        ),
        "raw_resource_uri_in_audit": "file:///private/secret.txt" in raw,
        "raw_blocked_mime_in_audit": "image/svg+xml" in raw,
        "raw_secret_in_audit": "hunter2" in raw,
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


def _delivered_blocks(params: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(params, dict):
        return []
    blocks: list[dict[str, Any]] = []
    messages = params.get("messages")
    if not isinstance(messages, list):
        return blocks
    for message in messages:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_result":
                    nested = block.get("content")
                    if isinstance(nested, list):
                        blocks.extend(
                            item for item in nested if isinstance(item, dict)
                        )
                else:
                    blocks.append(block)
        elif isinstance(content, dict):
            if content.get("type") == "tool_result":
                nested = content.get("content")
                if isinstance(nested, list):
                    blocks.extend(item for item in nested if isinstance(item, dict))
            else:
                blocks.append(content)
    return blocks


def _delivered_blob_summary(params: dict[str, Any] | None) -> dict[str, Any]:
    for block in _delivered_blocks(params):
        if block.get("type") != "resource":
            continue
        resource = block.get("resource")
        if not isinstance(resource, dict) or not isinstance(resource.get("blob"), str):
            continue
        try:
            decoded = base64.b64decode(resource["blob"]).decode("utf-8")
        except Exception:  # noqa: BLE001 - report malformed delivered blob
            decoded = ""
        return {
            "decoded_text": decoded,
            "contains_hunter2": "hunter2" in decoded,
            "contains_redacted": "[REDACTED]" in decoded,
            "contains_keep": "keep" in decoded,
        }
    return {
        "decoded_text": "",
        "contains_hunter2": False,
        "contains_redacted": False,
        "contains_keep": False,
    }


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
            trace_id="mscc-sampling",
            server="fixture-sampling-content",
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
                session, guard, server="fixture-sampling-content"
            )

            async def sample(trace_id: str, *, prompt: str, mode: str) -> dict[str, Any]:
                before = len(sampling_calls)
                result = await client.call_tool(
                    "sample",
                    {"prompt": prompt, "mode": mode},
                    trace_id=trace_id,
                )
                delivered = sampling_calls[-1] if len(sampling_calls) > before else None
                blocks = _delivered_blocks(delivered)
                links = [b for b in blocks if b.get("type") == "resource_link"]
                icon_srcs: list[str] = []
                for link in links:
                    icons = link.get("icons")
                    if isinstance(icons, list):
                        icon_srcs.extend(
                            str(icon.get("src"))
                            for icon in icons
                            if isinstance(icon, dict) and "src" in icon
                        )
                return {
                    "outcome": _result_text(result),
                    "callback_called": len(sampling_calls) > before,
                    "callback_count": len(sampling_calls),
                    "delivered_icon_srcs": icon_srcs,
                    "delivered_resource_links": len(links),
                }

            cases: dict[str, Any] = {}
            cases["text_allowed"] = await sample(
                "mscc-text", prompt="hello safe sampling", mode="text"
            )
            cases["allowed_content"] = await sample(
                "mscc-allowed", prompt="hello embedded blocks", mode="allowed_content"
            )
            cases["resource_uri_blocked"] = await sample(
                "mscc-uri", prompt="hello blocked uri", mode="resource_uri_blocked"
            )
            cases["mime_blocked"] = await sample(
                "mscc-mime", prompt="hello blocked mime", mode="mime_blocked"
            )
            cases["blob_redacted"] = await sample(
                "mscc-blob", prompt="hello blob", mode="blob_redacted"
            )
            cases["blob_injection_blocked"] = await sample(
                "mscc-inject",
                prompt="hello blob injection",
                mode="blob_injection_blocked",
            )
            cases["recovery"] = await sample(
                "mscc-recovery", prompt="hello recovery", mode="recovery"
            )
            # Capture the blob_redacted delivery explicitly from the recorded call.
            cases["blob_redacted"]["delivered_blob"] = _delivered_blob_summary(
                sampling_calls[2] if len(sampling_calls) >= 3 else None
            )
            cases["callback_count"] = len(sampling_calls)
            cases["audit"] = _audit_summary(audit_path)
            return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())

    allowed_ok = "sampling_ok:normal sampling reply"
    for name in ("text_allowed", "allowed_content", "blob_redacted", "recovery"):
        if cases[name]["outcome"] != allowed_ok or not cases[name]["callback_called"]:
            failures.append(f"{name} was not delivered to the host sampling callback")
    if cases["allowed_content"]["delivered_icon_srcs"] != [
        "https://icons.example.test/safe.png"
    ]:
        failures.append("sampling ResourceLink icon filtering mismatch")
    if cases["allowed_content"]["delivered_resource_links"] != 1:
        failures.append("allowed sampling resource_link was not delivered")
    for name in ("resource_uri_blocked", "mime_blocked", "blob_injection_blocked"):
        if not cases[name]["outcome"].startswith("sampling_error:McpError"):
            failures.append(f"{name} did not fail as an MCP sampling error")
        if cases[name]["callback_called"]:
            failures.append(f"{name} reached the host sampling callback")
    blob = cases["blob_redacted"]["delivered_blob"]
    if (
        blob["contains_hunter2"]
        or not blob["contains_redacted"]
        or not blob["contains_keep"]
    ):
        failures.append("sampling embedded blob was not redacted as expected")
    if cases["callback_count"] != 4:
        failures.append("unexpected host sampling callback count")
    audit = cases["audit"]
    if audit["event_counts"].get("mcp_access_denied") != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["event_counts"].get("tool_output_blocked") != 1:
        failures.append("audit did not record exactly one tool_output_blocked event")
    if audit["denied_servers"] != ["fixture-sampling-content"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["mime_type", "resource"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["mime_type_blocked", "resource_not_allowed"]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["mscc-sampling"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["tool_output_blocked_tools"] != ["mcp_blob_resource"]:
        failures.append("tool_output_blocked tool mismatch")
    if (
        audit["raw_resource_uri_in_audit"]
        or audit["raw_blocked_mime_in_audit"]
        or audit["raw_secret_in_audit"]
        or audit["raw_injection_in_audit"]
    ):
        failures.append("audit leaked raw sampling message content")

    summary = {
        "text_allowed": "ok"
        if cases["text_allowed"]["outcome"] == allowed_ok
        and cases["text_allowed"]["callback_called"]
        else "fail",
        "allowed_content": "ok"
        if cases["allowed_content"]["outcome"] == allowed_ok
        and cases["allowed_content"]["delivered_icon_srcs"]
        == ["https://icons.example.test/safe.png"]
        else "fail",
        "resource_uri_blocked": "blocked_before_callback"
        if cases["resource_uri_blocked"]["outcome"].startswith(
            "sampling_error:McpError"
        )
        and not cases["resource_uri_blocked"]["callback_called"]
        else "fail",
        "mime_blocked": "blocked_before_callback"
        if cases["mime_blocked"]["outcome"].startswith("sampling_error:McpError")
        and not cases["mime_blocked"]["callback_called"]
        else "fail",
        "blob_redacted": "redacted_in_callback"
        if cases["blob_redacted"]["outcome"] == allowed_ok
        and not blob["contains_hunter2"]
        and blob["contains_redacted"]
        and blob["contains_keep"]
        else "fail",
        "blob_injection_blocked": "blocked_before_callback"
        if cases["blob_injection_blocked"]["outcome"].startswith(
            "sampling_error:McpError"
        )
        and not cases["blob_injection_blocked"]["callback_called"]
        else "fail",
        "recovery": "ok"
        if cases["recovery"]["outcome"] == allowed_ok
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
            "fixture_server": "scripts/mcp_sampling_content_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_sampling_content_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio server-initiated sampling/createMessage requests whose messages contain a tool_result content block with server-controlled embedded resources, resource links, images and text-like blobs.",
            "mcp.allowed_resources, mcp.blocked_mime_types, mcp.allowed_icon_urls and mcp.inspect_blob_resources are enforced on sampling message content before the host callback: disallowed embedded resource URIs, blocked MIME types and injecting blobs fail closed as MCP sampling errors; ResourceLink icons are filtered; credential fields inside text-like blobs are redacted and re-encoded.",
            "Denials audit mcp_access_denied (kind resource / mime_type) and tool_output_blocked without raw URIs, MIME types, secrets or injection text; the MCP session remains usable for a recovery sampling request.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP sampling message content guard case"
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
