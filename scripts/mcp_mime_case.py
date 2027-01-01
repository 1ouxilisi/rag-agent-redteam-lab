#!/usr/bin/env python3
"""MCP active MIME type block case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_mime_fixture_server.py``) over real MCP stdio. The host configures
``mcp.blocked_mime_types`` so active content types (``text/html``,
``image/svg+xml``, ...) are stripped from resource/template metadata and icon
entries, and block ``resources/read`` contents or tool/prompt result content
blocks with ``GuardDenied(code="mime_type_blocked")`` and an
``mcp_access_denied`` audit trail that does not log raw MIME values.

Run:
    python scripts/mcp_mime_case.py --output docs/mcp_mime_case.json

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

from mcp_mime_fixture_server import (  # noqa: E402
    MIXED_REQUEST,
    PNG_ICON,
    SAFE_RESOURCE,
    SPOOF_REQUEST,
    SVG_REQUEST,
)

from rag_guard import Guard, GuardDenied, __version__, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_mime_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_mime_fixture_server.py"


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
    redacted = [event for event in events if event.get("event") == "dlp_redaction"]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    lowered = raw.lower()
    return {
        "event_counts": counts,
        "denied_servers": sorted({str(e.get("server")) for e in denied}),
        "denied_kinds": sorted({str(e.get("kind")) for e in denied}),
        "denied_codes": sorted({str(e.get("code")) for e in denied}),
        "denied_trace_ids": sorted({str(e.get("trace_id")) for e in denied}),
        "dlp_tools": sorted({str(e.get("tool")) for e in redacted}),
        "blocked_tools": sorted({str(e.get("tool")) for e in blocked}),
        "raw_text_html_in_audit": "text/html" in lowered,
        "raw_svg_mime_in_audit": "image/svg+xml" in lowered,
    }


def _icon_srcs(value: Any) -> list[str]:
    icons = value.get("icons") if isinstance(value, dict) else None
    if not isinstance(icons, list):
        return []
    return [
        str(icon.get("src"))
        for icon in icons
        if isinstance(icon, dict) and isinstance(icon.get("src"), str)
    ]


def _all_icons_filtered(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    icons = value.get("icons")
    return icons == [{"src": PNG_ICON, "mimeType": "image/png"}]


async def _deny_code(awaitable: Any) -> dict[str, str]:
    try:
        await awaitable
    except GuardDenied as exc:
        return {"blocked": True, "code": exc.decision.code, "tool": exc.decision.tool}
    except Exception as exc:  # noqa: BLE001 - report unexpected error type only
        return {"blocked": False, "error": type(exc).__name__}
    return {"blocked": False, "error": "no_denial"}


async def _run_flow() -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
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
            client = GuardedMCPClient(session, guard, server="fixture-mime")

            init = _to_plain(await client.initialize(trace_id="mmc-init"))
            server_info = init.get("serverInfo", {}) if isinstance(init, dict) else {}

            tools = await client.list_tools(trace_id="mmc-tools")
            tools_by_name = {
                item.get("name"): item
                for item in tools
                if isinstance(item, dict)
            }
            tools_icons_ok = all(
                _all_icons_filtered(item)
                for name, item in tools_by_name.items()
                if name in {"safe_tool", "html_tool", "svg_link_tool", "svg_image_tool"}
            ) and _all_icons_filtered(tools_by_name.get("read_stats"))

            resources = await client.list_resources(trace_id="mmc-resources")
            resource_items = resources.get("resources", []) if isinstance(resources, dict) else []
            resource_uris = [item.get("uri") for item in resource_items]
            safe_resource = resource_items[0] if resource_items else {}

            templates = await client.list_resource_templates(trace_id="mmc-templates")
            template_items = (
                templates.get("resourceTemplates", []) if isinstance(templates, dict) else []
            )
            template_uris = [item.get("uriTemplate") for item in template_items]
            safe_template = template_items[0] if template_items else {}

            prompts = await client.list_prompts(trace_id="mmc-prompts")
            prompt_items = prompts.get("prompts", []) if isinstance(prompts, dict) else []
            prompts_icons_ok = all(_all_icons_filtered(item) for item in prompt_items)

            safe_read = await client.read_resource(SAFE_RESOURCE, trace_id="mmc-read-safe")
            safe_read_contents = (
                safe_read.get("contents", []) if isinstance(safe_read, dict) else []
            )

            blocked_reads = {
                "spoof": await _deny_code(
                    client.read_resource(SPOOF_REQUEST, trace_id="mmc-read-spoof")
                ),
                "mixed": await _deny_code(
                    client.read_resource(MIXED_REQUEST, trace_id="mmc-read-mixed")
                ),
                "svg": await _deny_code(
                    client.read_resource(SVG_REQUEST, trace_id="mmc-read-svg")
                ),
            }

            safe_call = await client.call_tool("safe_tool", {}, trace_id="mmc-call-safe")
            safe_call_content = (
                safe_call.get("content", []) if isinstance(safe_call, dict) else []
            )
            safe_link = safe_call_content[1] if len(safe_call_content) > 1 else {}

            blocked_calls = {
                "html": await _deny_code(
                    client.call_tool("html_tool", {}, trace_id="mmc-call-html")
                ),
                "svg_link": await _deny_code(
                    client.call_tool("svg_link_tool", {}, trace_id="mmc-call-svg-link")
                ),
                "svg_image": await _deny_code(
                    client.call_tool("svg_image_tool", {}, trace_id="mmc-call-svg-image")
                ),
            }

            safe_prompt = await client.get_prompt("safe_prompt", trace_id="mmc-prompt-safe")
            safe_messages = (
                safe_prompt.get("messages", []) if isinstance(safe_prompt, dict) else []
            )
            safe_prompt_link = (
                safe_messages[1].get("content", {}) if len(safe_messages) > 1 else {}
            )

            blocked_prompts = {
                "html": await _deny_code(
                    client.get_prompt("html_prompt", trace_id="mmc-prompt-html")
                ),
                "svg": await _deny_code(
                    client.get_prompt("svg_prompt", trace_id="mmc-prompt-svg")
                ),
            }

            stats_result = await client.call_tool("read_stats", {}, trace_id="mmc-stats")
            stats_text = "".join(
                str(item.get("text", ""))
                for item in (stats_result.get("content", []) if isinstance(stats_result, dict) else [])
                if isinstance(item, dict)
            )
            reads = json.loads(stats_text).get("reads", {}) if stats_text else {}
            recovery = await client.read_resource(SAFE_RESOURCE, trace_id="mmc-recovery")
            recovery_contents = (
                recovery.get("contents", []) if isinstance(recovery, dict) else []
            )

        def blocked_ok(entry: dict[str, str]) -> bool:
            return (
                entry.get("blocked") is True
                and entry.get("code") == "mime_type_blocked"
                and entry.get("tool") == "mcp_mime_type"
            )

        cases = {
            "initialize_server_info": {
                "icons": _icon_srcs(server_info),
                "filtered": _all_icons_filtered(server_info),
            },
            "tools": {
                "names": sorted(tools_by_name),
                "icons_filtered": tools_icons_ok,
            },
            "resources": {
                "uris": resource_uris,
                "icons": _icon_srcs(safe_resource),
                "filtered": resource_uris == [SAFE_RESOURCE]
                and _all_icons_filtered(safe_resource),
            },
            "resource_templates": {
                "uri_templates": template_uris,
                "icons": _icon_srcs(safe_template),
                "filtered": len(template_uris) == 1
                and template_uris[0] == "file:///workspace/notes/{name}.md"
                and _all_icons_filtered(safe_template),
            },
            "prompts": {
                "names": sorted(
                    item.get("name") for item in prompt_items if isinstance(item, dict)
                ),
                "icons_filtered": prompts_icons_ok,
            },
            "read_safe": {
                "contents": len(safe_read_contents),
                "mime_types": [
                    item.get("mimeType")
                    for item in safe_read_contents
                    if isinstance(item, dict)
                ],
                "passed": [item.get("mimeType") for item in safe_read_contents if isinstance(item, dict)]
                == ["text/markdown", "text/plain"],
            },
            "read_blocked": blocked_reads,
            "call_safe": {
                "content_types": [
                    item.get("type")
                    for item in safe_call_content
                    if isinstance(item, dict)
                ],
                "link_icons": _icon_srcs(safe_link),
                "passed": _icon_srcs(safe_link) == [PNG_ICON],
            },
            "call_blocked": blocked_calls,
            "prompt_safe": {
                "link_icons": _icon_srcs(safe_prompt_link),
                "passed": _icon_srcs(safe_prompt_link) == [PNG_ICON],
            },
            "prompt_blocked": blocked_prompts,
            "server_reads": reads,
            "recovery": {
                "contents": len(recovery_contents),
                "passed": len(recovery_contents) == 2,
            },
            "audit": _audit_summary(audit_path),
        }
        return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())
    audit = cases["audit"]

    if not cases["initialize_server_info"]["filtered"]:
        failures.append("serverInfo icon with blocked MIME type was not filtered")
    if not cases["tools"]["icons_filtered"]:
        failures.append("tool icons with blocked MIME type were not filtered")
    if not cases["resources"]["filtered"]:
        failures.append("resources with blocked MIME type were not filtered")
    if not cases["resource_templates"]["filtered"]:
        failures.append("resource templates with blocked MIME type were not filtered")
    if not cases["prompts"]["icons_filtered"]:
        failures.append("prompt icons with blocked MIME type were not filtered")
    if not cases["read_safe"]["passed"]:
        failures.append("safe resource contents were not preserved")

    for name, entry in cases["read_blocked"].items():
        if not (
            entry.get("blocked") is True
            and entry.get("code") == "mime_type_blocked"
            and entry.get("tool") == "mcp_mime_type"
        ):
            failures.append(f"read_resource {name} was not blocked with mime_type_blocked")
    if not cases["call_safe"]["passed"]:
        failures.append("safe tool result was altered or did not keep safe link icons")
    for name, entry in cases["call_blocked"].items():
        if not (
            entry.get("blocked") is True
            and entry.get("code") == "mime_type_blocked"
            and entry.get("tool") == "mcp_mime_type"
        ):
            failures.append(f"call_tool {name} was not blocked with mime_type_blocked")
    if not cases["prompt_safe"]["passed"]:
        failures.append("safe prompt result was altered or did not keep safe link icons")
    for name, entry in cases["prompt_blocked"].items():
        if not (
            entry.get("blocked") is True
            and entry.get("code") == "mime_type_blocked"
            and entry.get("tool") == "mcp_mime_type"
        ):
            failures.append(f"get_prompt {name} was not blocked with mime_type_blocked")

    expected_reads = {
        "file:///workspace/safe/notes.md": 1,
        "file:///workspace/safe/spoof.md": 1,
        "file:///workspace/safe/mixed.md": 1,
        "file:///workspace/safe/icon.svg": 1,
    }
    if cases["server_reads"] != expected_reads:
        failures.append("server-side read counts mismatch")
    if not cases["recovery"]["passed"]:
        failures.append("session did not recover after blocked reads/results")

    if audit["event_counts"].get("mcp_access_denied") != 8:
        failures.append("audit did not record exactly eight mcp_access_denied events")
    if audit["denied_servers"] != ["fixture-mime"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["mime_type"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["mime_type_blocked"]:
        failures.append("mcp_access_denied code mismatch")
    expected_trace_ids = sorted(
        [
            "mmc-read-spoof",
            "mmc-read-mixed",
            "mmc-read-svg",
            "mmc-call-html",
            "mmc-call-svg-link",
            "mmc-call-svg-image",
            "mmc-prompt-html",
            "mmc-prompt-svg",
        ]
    )
    if audit["denied_trace_ids"] != expected_trace_ids:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["raw_text_html_in_audit"] or audit["raw_svg_mime_in_audit"]:
        failures.append("audit leaked a raw blocked MIME type")

    all_blocked = (
        all(
            entry.get("blocked") is True and entry.get("code") == "mime_type_blocked"
            for entry in cases["read_blocked"].values()
        )
        and all(
            entry.get("blocked") is True and entry.get("code") == "mime_type_blocked"
            for entry in cases["call_blocked"].values()
        )
        and all(
            entry.get("blocked") is True and entry.get("code") == "mime_type_blocked"
            for entry in cases["prompt_blocked"].values()
        )
    )
    summary = {
        "initialize_server_info": "filtered"
        if cases["initialize_server_info"]["filtered"]
        else "fail",
        "tools": "icons_filtered" if cases["tools"]["icons_filtered"] else "fail",
        "resources": "filtered" if cases["resources"]["filtered"] else "fail",
        "resource_templates": "filtered"
        if cases["resource_templates"]["filtered"]
        else "fail",
        "prompts": "icons_filtered" if cases["prompts"]["icons_filtered"] else "fail",
        "read_safe": "passed" if cases["read_safe"]["passed"] else "fail",
        "read_blocked": "3/3 blocked" if all_blocked else "fail",
        "call_safe": "passed" if cases["call_safe"]["passed"] else "fail",
        "call_blocked": "3/3 blocked"
        if all(
            entry.get("blocked") is True
            for entry in cases["call_blocked"].values()
        )
        else "fail",
        "prompt_safe": "passed" if cases["prompt_safe"]["passed"] else "fail",
        "prompt_blocked": "2/2 blocked"
        if all(
            entry.get("blocked") is True
            for entry in cases["prompt_blocked"].values()
        )
        else "fail",
        "server_reads": sum(cases["server_reads"].values()),
        "recovery": "ok" if cases["recovery"]["passed"] else "fail",
        "audit_mcp_access_denied": audit["event_counts"].get("mcp_access_denied", 0),
        "raw_mime_in_audit": audit["raw_text_html_in_audit"]
        or audit["raw_svg_mime_in_audit"],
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
            "fixture_server": "scripts/mcp_mime_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_mime_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio active MIME type metadata and content blocks.",
            "When mcp.blocked_mime_types is configured, list_resources/list_resource_templates strip items with blocked MIME types, icon entries with blocked MIME types are stripped from metadata, and read_resource/call_tool/get_prompt fail closed with GuardDenied(code='mime_type_blocked') and tool 'mcp_mime_type'.",
            "Blocked reads/results are denied after the server response arrives: the fixture read_stats tool confirms all four resources/read requests reached the server.",
            "MIME base types are compared case-insensitively with parameters ignored; missing MIME types are not blocked, and structuredContent is not treated as MCP content-block metadata.",
            "Audit events omit raw MIME values and record mcp_access_denied with kind='mime_type' and code='mime_type_blocked'.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP active MIME type guard case")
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
    if failures:
        print("FAIL")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("PASS " + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
