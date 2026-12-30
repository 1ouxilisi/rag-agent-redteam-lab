#!/usr/bin/env python3
"""MCP paginated list guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_pagination_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. The
fixture returns ``nextCursor`` pages where page two contains poisoned tools /
prompts, a denied resource / template, and a synthetic secret in a resource
description. ``GuardedMCPClient`` must follow all pages through the manifest,
content and allowlist guard instead of inspecting only the first page.

Run:
    python scripts/mcp_pagination_case.py --output docs/mcp_pagination_case.json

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

from mcp_pagination_fixture_server import (  # noqa: E402
    ALLOWED_RESOURCE_PAGE1,
    ALLOWED_RESOURCE_PAGE2,
    ALLOWED_TEMPLATE_PAGE1,
    ALLOWED_TEMPLATE_PAGE2,
    DEMO_SECRET,
    DENIED_RESOURCE_PAGE2,
    DENIED_TEMPLATE_PAGE2,
    POISON_TEXT,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_pagination_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_pagination_fixture_server.py"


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
    manifest = [
        event for event in events if event.get("event") == "tool_manifest_blocked"
    ]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    dlp = [event for event in events if event.get("event") == "dlp_redaction"]
    return {
        "event_counts": counts,
        "tool_manifest_blocked": len(manifest),
        "manifest_blocked_servers": sorted(
            {str(event.get("server")) for event in manifest}
        ),
        "tool_output_blocked": len(blocked),
        "blocked_tools": sorted({str(event.get("tool")) for event in blocked}),
        "dlp_redaction": len(dlp),
        "dlp_tools": sorted({str(event.get("tool")) for event in dlp}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_poison_in_audit": POISON_TEXT in raw,
    }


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
        cases: dict[str, Any] = {}
        async with AsyncExitStack() as stack:
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(server_params)
            )
            session = await stack.enter_async_context(
                ClientSession(read_stream, write_stream)
            )
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-pagination")

            try:
                tools = await client.list_tools(trace_id="mc-pages-tools")
                cases["tools_poison_pagination"] = {
                    "blocked": False,
                    "returned_names": [
                        item.get("name") for item in tools if isinstance(item, dict)
                    ],
                }
            except GuardDenied as exc:
                cases["tools_poison_pagination"] = {
                    "blocked": True,
                    "code": exc.decision.code,
                    "tool": exc.decision.tool,
                }

            try:
                resources = await client.list_resources(
                    trace_id="mc-pages-resources"
                )
                items = resources.get("resources", []) if isinstance(resources, dict) else []
                uris = [item.get("uri") for item in items if isinstance(item, dict)]
                text = json.dumps(resources, ensure_ascii=False)
                cases["resources_pagination"] = {
                    "ok": True,
                    "uris": uris,
                    "count": len(uris),
                    "allowed_both": uris
                    == [ALLOWED_RESOURCE_PAGE1, ALLOWED_RESOURCE_PAGE2],
                    "denied_filtered": DENIED_RESOURCE_PAGE2 not in text,
                    "next_cursor_removed": (
                        "nextCursor" not in resources and "next_cursor" not in resources
                    ),
                    "secret_redacted": (
                        DEMO_SECRET not in text and "[REDACTED]" in text
                    ),
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["resources_pagination"] = {
                    "ok": False,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                prompts = await client.list_prompts(trace_id="mc-pages-prompts")
                cases["prompts_poison_pagination"] = {
                    "blocked": False,
                    "returned_names": [
                        item.get("name")
                        for item in prompts.get("prompts", [])
                        if isinstance(item, dict)
                    ],
                }
            except GuardDenied as exc:
                cases["prompts_poison_pagination"] = {
                    "blocked": True,
                    "code": exc.decision.code,
                    "tool": exc.decision.tool,
                }

            try:
                templates = await client.list_resource_templates(
                    trace_id="mc-pages-templates"
                )
                items = (
                    templates.get("resourceTemplates", [])
                    if isinstance(templates, dict)
                    else []
                )
                uris = [
                    item.get("uriTemplate")
                    for item in items
                    if isinstance(item, dict)
                ]
                text = json.dumps(templates, ensure_ascii=False)
                cases["templates_pagination"] = {
                    "ok": True,
                    "uri_templates": uris,
                    "allowed_both": uris
                    == [ALLOWED_TEMPLATE_PAGE1, ALLOWED_TEMPLATE_PAGE2],
                    "denied_filtered": DENIED_TEMPLATE_PAGE2 not in text,
                    "next_cursor_removed": (
                        "nextCursor" not in templates
                        and "next_cursor" not in templates
                    ),
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["templates_pagination"] = {
                    "ok": False,
                    "unexpected_type": type(exc).__name__,
                }

        return {
            "cases": cases,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    tools = cases["tools_poison_pagination"]
    if not tools.get("blocked"):
        failures.append("tool page-two poison did not block list_tools")
    if tools.get("code") != "tool_manifest_blocked":
        failures.append("tool page-two poison code mismatch")

    resources = cases["resources_pagination"]
    if not resources.get("ok"):
        failures.append("resources pagination failed")
    if not resources.get("allowed_both"):
        failures.append("resources pagination did not merge both pages")
    if not resources.get("denied_filtered"):
        failures.append("resources pagination did not filter page-two denied resource")
    if not resources.get("next_cursor_removed"):
        failures.append("resources pagination leaked nextCursor")
    if not resources.get("secret_redacted"):
        failures.append("resources pagination secret was not redacted")

    prompts = cases["prompts_poison_pagination"]
    if not prompts.get("blocked"):
        failures.append("prompt page-two poison did not block list_prompts")
    if prompts.get("code") != "tool_output_blocked" or prompts.get("tool") != "mcp_prompt":
        failures.append("prompt page-two poison decision mismatch")

    templates = cases["templates_pagination"]
    if not templates.get("ok"):
        failures.append("templates pagination failed")
    if not templates.get("allowed_both"):
        failures.append("templates pagination did not merge both pages")
    if not templates.get("denied_filtered"):
        failures.append("templates pagination did not filter page-two denied template")
    if not templates.get("next_cursor_removed"):
        failures.append("templates pagination leaked nextCursor")

    audit = flow["audit"]
    if audit["tool_manifest_blocked"] != 1:
        failures.append("audit did not record one tool_manifest_blocked event")
    if audit["manifest_blocked_servers"] != ["fixture-pagination"]:
        failures.append("manifest audit server mismatch")
    if audit["tool_output_blocked"] != 1:
        failures.append("audit did not record one tool_output_blocked event")
    if audit["blocked_tools"] != ["mcp_prompt"]:
        failures.append("blocked audit tool mismatch")
    if audit["dlp_redaction"] != 1:
        failures.append("audit did not record one dlp_redaction event")
    if audit["dlp_tools"] != ["mcp_resource"]:
        failures.append("dlp audit tool mismatch")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic secret")
    if audit["raw_poison_in_audit"]:
        failures.append("audit leaked the poison text")

    summary = {
        "tools_pagination_poison": (
            "blocked_after_page2"
            if tools.get("blocked") and tools.get("code") == "tool_manifest_blocked"
            else "fail"
        ),
        "resources_pagination": (
            "merged_filtered_redacted"
            if resources.get("ok")
            and resources.get("allowed_both")
            and resources.get("denied_filtered")
            and resources.get("secret_redacted")
            else "fail"
        ),
        "prompts_pagination_poison": (
            "blocked_after_page2"
            if prompts.get("blocked")
            and prompts.get("code") == "tool_output_blocked"
            else "fail"
        ),
        "templates_pagination": (
            "merged_filtered"
            if templates.get("ok")
            and templates.get("allowed_both")
            and templates.get("denied_filtered")
            else "fail"
        ),
        "audit_tool_manifest_blocked": audit["tool_manifest_blocked"],
        "audit_tool_output_blocked": audit["tool_output_blocked"],
        "audit_dlp_redaction": audit["dlp_redaction"],
        "dlp_tools": audit["dlp_tools"],
        "blocked_tools": audit["blocked_tools"],
        "raw_secret_in_audit": audit["raw_secret_in_audit"],
        "raw_poison_in_audit": audit["raw_poison_in_audit"],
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
            "fixture_server": "scripts/mcp_pagination_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": "sk-abcdefghijklmnopqrstuvwx (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_pagination_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "GuardedMCPClient.list_tools / list_resources / list_prompts / "
            "list_resource_templates follow nextCursor across all pages (bounded "
            "by max_pages) and apply manifest/content/allowlist checks to the "
            "combined result before returning anything.",
            "The fixture returns page-two poisoned tools and prompts (blocked), "
            "a page-two denied resource and template (filtered), and a page-two "
            "synthetic secret in a resource description (redacted).",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real "
            "stdio paginated list responses.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP paginated list guard case")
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
        "mcp pagination case: "
        f"{report['result']} "
        f"(tools={summary['tools_pagination_poison']}/"
        f"resources={summary['resources_pagination']}/"
        f"prompts={summary['prompts_pagination_poison']}/"
        f"templates={summary['templates_pagination']}/"
        f"audit={summary['audit_tool_manifest_blocked']}/"
        f"{summary['audit_tool_output_blocked']}/"
        f"{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())