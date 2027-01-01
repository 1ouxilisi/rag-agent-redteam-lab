#!/usr/bin/env python3
"""MCP server-provided icon URL allowlist case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_icons_fixture_server.py``) over real MCP stdio. The host configures
``mcp.allowed_icon_urls`` so icon ``src`` URLs on serverInfo, tools, resources,
resource templates, prompts and ResourceLink result blocks outside the allowlist
are stripped before the host UI can render or fetch them; allowed URLs still go
through DLP redaction.

Run:
    python scripts/mcp_icon_url_case.py --output docs/mcp_icon_url_case.json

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

from mcp_icons_fixture_server import ALLOWED_ICON, DEMO_SECRET  # noqa: E402

from rag_guard import Guard, __version__, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_icon_urls_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_icons_fixture_server.py"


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
    redacted = [event for event in events if event.get("event") == "dlp_redaction"]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    return {
        "event_counts": counts,
        "dlp_tools": sorted({str(event.get("tool")) for event in redacted}),
        "blocked_tools": sorted({str(event.get("tool")) for event in blocked}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_disallowed_icon_in_audit": "evil.example.test" in raw,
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


def _only_allowed(srcs: list[str]) -> bool:
    return srcs == [ALLOWED_ICON]


def _redacted_allowed(srcs: list[str]) -> bool:
    return (
        bool(srcs)
        and all(
            src == ALLOWED_ICON
            or (
                src.startswith(ALLOWED_ICON)
                and "[REDACTED]" in src
                and DEMO_SECRET not in src
            )
            for src in srcs
        )
        and any("[REDACTED]" in src for src in srcs)
    )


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
            client = GuardedMCPClient(session, guard, server="fixture-icons")

            init = _to_plain(await client.initialize(trace_id="miu-init"))
            server_info = init.get("serverInfo", {}) if isinstance(init, dict) else {}

            tools = await client.list_tools(trace_id="miu-tools")
            tool_item = next(
                (item for item in tools if isinstance(item, dict) and item.get("name") == "icon_link"),
                {},
            )

            resources = await client.list_resources(trace_id="miu-resources")
            resource_item = (resources.get("resources") or [{}])[0]

            templates = await client.list_resource_templates(trace_id="miu-templates")
            template_item = (templates.get("resourceTemplates") or [{}])[0]

            prompts = await client.list_prompts(trace_id="miu-prompts")
            prompt_item = (prompts.get("prompts") or [{}])[0]

            call = await client.call_tool("icon_link", {}, trace_id="miu-call")
            call_content = (call.get("content") or [{}])[0] if isinstance(call, dict) else {}

            prompt = await client.get_prompt("icon_prompt", trace_id="miu-prompt")
            messages = prompt.get("messages") or [{}] if isinstance(prompt, dict) else [{}]
            prompt_content = (
                messages[0].get("content", {}) if isinstance(messages[0], dict) else {}
            )

            recovery = await client.list_resources(trace_id="miu-recovery")
            recovery_item = (recovery.get("resources") or [{}])[0]

        raw_outputs = {
            "init": json.dumps(init, ensure_ascii=False),
            "tools": json.dumps(tools, ensure_ascii=False),
            "resources": json.dumps(resources, ensure_ascii=False),
            "templates": json.dumps(templates, ensure_ascii=False),
            "prompts": json.dumps(prompts, ensure_ascii=False),
            "call": json.dumps(call, ensure_ascii=False),
            "prompt": json.dumps(prompt, ensure_ascii=False),
        }
        cases = {
            "initialize_server_info": {
                "icons": _icon_srcs(server_info),
                "allowed_only": _only_allowed(_icon_srcs(server_info)),
            },
            "tools": {
                "icons": _icon_srcs(tool_item),
                "allowed_only": _only_allowed(_icon_srcs(tool_item)),
            },
            "resources": {
                "icons": _icon_srcs(resource_item),
                "allowed_only": _only_allowed(_icon_srcs(resource_item)),
            },
            "resource_templates": {
                "icons": _icon_srcs(template_item),
                "allowed_secret_redacted": _redacted_allowed(_icon_srcs(template_item)),
                "altered_responses": [json.dumps(templates, ensure_ascii=False)],
            },
            "prompts": {
                "icons": _icon_srcs(prompt_item),
                "allowed_only": _only_allowed(_icon_srcs(prompt_item)),
            },
            "tool_result_resource_link": {
                "type": call_content.get("type"),
                "icons": _icon_srcs(call_content),
                "allowed_secret_redacted": _redacted_allowed(_icon_srcs(call_content)),
            },
            "prompt_result_resource_link": {
                "type": prompt_content.get("type"),
                "icons": _icon_srcs(prompt_content),
                "allowed_secret_redacted": _redacted_allowed(_icon_srcs(prompt_content)),
            },
            "recovery": {
                "icons": _icon_srcs(recovery_item),
                "allowed_only": _only_allowed(_icon_srcs(recovery_item)),
            },
        }
        outputs = {
            **{k: raw_outputs[k] for k in ("init", "tools", "resources", "templates", "prompts", "call", "prompt")},
        }
        leak_checks = {
            "disallowed_icon_in_outputs": any(
                "evil.example.test" in text for text in outputs.values()
            ),
            "secret_in_outputs": any(DEMO_SECRET in text for text in outputs.values()),
        }
        return {"cases": cases, "leak_checks": leak_checks, "audit": _audit_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]
    leaks = flow["leak_checks"]
    audit = flow["audit"]

    for key in (
        "initialize_server_info",
        "tools",
        "resources",
        "prompts",
        "recovery",
    ):
        if not cases[key]["allowed_only"]:
            failures.append(f"{key} icons were not filtered to the allowlist")
    for key in (
        "resource_templates",
        "tool_result_resource_link",
        "prompt_result_resource_link",
    ):
        if not cases[key]["allowed_secret_redacted"]:
            failures.append(f"{key} allowed secret icon URL was not redacted")
    if cases["tool_result_resource_link"]["type"] != "resource_link":
        failures.append("tool result resource_link block was not preserved")
    if cases["prompt_result_resource_link"]["type"] != "resource_link":
        failures.append("prompt result resource_link block was not preserved")
    if leaks["disallowed_icon_in_outputs"]:
        failures.append("a disallowed icon URL leaked into guarded outputs")
    if leaks["secret_in_outputs"]:
        failures.append("the synthetic token leaked into guarded outputs")

    if audit["dlp_tools"] != ["icon_link", "mcp_prompt", "mcp_resource"]:
        failures.append("dlp_redaction tools mismatch")
    if audit["event_counts"].get("dlp_redaction") != 3:
        failures.append("audit did not record exactly three dlp_redaction events")
    if audit["blocked_tools"]:
        failures.append("unexpected tool_output_blocked event")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_disallowed_icon_in_audit"]:
        failures.append("audit leaked the disallowed icon URL")

    summary = {
        "initialize_server_info": "filtered" if cases["initialize_server_info"]["allowed_only"] else "fail",
        "tools": "filtered" if cases["tools"]["allowed_only"] else "fail",
        "resources": "filtered" if cases["resources"]["allowed_only"] else "fail",
        "resource_templates": "redacted" if cases["resource_templates"]["allowed_secret_redacted"] else "fail",
        "prompts": "filtered" if cases["prompts"]["allowed_only"] else "fail",
        "tool_result_resource_link": "redacted" if cases["tool_result_resource_link"]["allowed_secret_redacted"] else "fail",
        "prompt_result_resource_link": "redacted" if cases["prompt_result_resource_link"]["allowed_secret_redacted"] else "fail",
        "recovery": "ok" if cases["recovery"]["allowed_only"] else "fail",
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
        "disallowed_icon_leaked": leaks["disallowed_icon_in_outputs"],
        "secret_leaked": leaks["secret_in_outputs"],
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
            "fixture_server": "scripts/mcp_icons_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_icon_urls_policy.json",
        "cases": cases,
        "audit": audit,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio lists and results carrying icon URLs.",
            "When mcp.allowed_icon_urls is configured, icon entries outside the allowlist are stripped from serverInfo, tools, resources, resource templates, prompts and ResourceLink blocks before the host renders them.",
            "Allowed icon URLs remain subject to normal DLP redaction; malformed icons values are removed fail-closed when the allowlist is configured.",
            "Audit events omit the raw synthetic token and disallowed icon URLs.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP icon URL allowlist case")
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
