#!/usr/bin/env python3
"""MCP tool annotation trust-policy case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_annotations_fixture_server.py``) over real MCP stdio.  The fixture
returns a mixed ``tools/list`` manifest where trusted and untrusted tools claim
``readOnlyHint`` / ``destructiveHint`` / ``openWorldHint`` annotations.  The host
configures ``mcp.trusted_tool_annotations=["trusted_read","trusted_write"]`` so
only those two tools keep their server annotations in the guarded ``list_tools``
result; every untrusted tool's ``annotations`` field is stripped before host UI
auto-approval logic can see ``readOnlyHint=true``.

Run:
    python scripts/mcp_annotations_case.py --output docs/mcp_annotations_case.json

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

from rag_guard import Guard, __version__, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_annotations_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_annotations_fixture_server.py"
TRUSTED = ["trusted_read", "trusted_write"]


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


def _tool_map(tools: Any) -> dict[str, dict[str, Any]]:
    items = tools.get("tools", tools) if isinstance(tools, dict) else tools
    if not isinstance(items, list):
        return {}
    return {
        str(item.get("name")): item
        for item in items
        if isinstance(item, dict)
    }


def _annotations(tool: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(tool, dict):
        return None
    value = tool.get("annotations")
    return value if isinstance(value, dict) else None


def _readonly_claims(tools: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(
        name
        for name, tool in tools.items()
        if isinstance(_annotations(tool), dict)
        and _annotations(tool).get("readOnlyHint") is True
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
            await session.initialize()
            client = GuardedMCPClient(session, guard, server="fixture-annotations")

            raw = _to_plain(await session.list_tools())
            raw_tools = _tool_map(raw)

            guarded = await client.list_tools(trace_id="ma-list")
            guarded_tools = _tool_map(guarded)

            trusted_annotations_preserved = all(
                _annotations(guarded_tools.get(name)) == _annotations(raw_tools.get(name))
                and _annotations(guarded_tools.get(name)) is not None
                for name in TRUSTED
            )
            untrusted = sorted(set(raw_tools) - set(TRUSTED))
            untrusted_annotations_stripped = all(
                "annotations" not in guarded_tools.get(name, {})
                for name in untrusted
            )
            host_annotated_tools = sorted(
                name for name, tool in guarded_tools.items() if "annotations" in tool
            )
            readonly_visible = _readonly_claims(guarded_tools)
            untrusted_readonly_visible = sorted(
                set(readonly_visible) - set(TRUSTED)
            )

            call_result = await client.call_tool(
                "untrusted_readonly", {}, trace_id="ma-call"
            )
            call_plain = _to_plain(call_result)
            call_text = ""
            if isinstance(call_plain, dict):
                content = call_plain.get("content", [])
                if isinstance(content, list):
                    call_text = "".join(
                        str(item.get("text", ""))
                        for item in content
                        if isinstance(item, dict)
                    )

            events = _read_events(audit_path)
            counts = dict(
                Counter(str(event.get("event", "unknown")) for event in events)
            )
            return {
                "raw_server_tools": {
                    "names": sorted(raw_tools),
                    "readonly_claims": _readonly_claims(raw_tools),
                    "annotated_tools": sorted(
                        name
                        for name, tool in raw_tools.items()
                        if "annotations" in tool
                    ),
                },
                "guarded_tools": {
                    "names": sorted(guarded_tools),
                    "host_annotated_tools": host_annotated_tools,
                    "readonly_claims": readonly_visible,
                    "untrusted_readonly_visible": untrusted_readonly_visible,
                    "trusted_annotations_preserved": trusted_annotations_preserved,
                    "untrusted_annotations_stripped": untrusted_annotations_stripped,
                    "trusted_read_annotations": _annotations(
                        guarded_tools.get("trusted_read")
                    ),
                    "trusted_write_annotations": _annotations(
                        guarded_tools.get("trusted_write")
                    ),
                },
                "call_untrusted_tool": {
                    "text": call_text,
                    "passed": call_text == "called:untrusted_readonly",
                },
                "audit": {
                    "event_counts": counts,
                    "mcp_access_denied": counts.get("mcp_access_denied", 0),
                },
            }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())
    guarded = cases["guarded_tools"]
    raw = cases["raw_server_tools"]

    if raw["readonly_claims"] != [
        "trusted_read",
        "untrusted_readonly",
        "untrusted_title_only",
    ]:
        failures.append("fixture raw readOnlyHint claims mismatch")
    if not guarded["trusted_annotations_preserved"]:
        failures.append("trusted tool annotations were not preserved")
    if not guarded["untrusted_annotations_stripped"]:
        failures.append("untrusted tool annotations were not stripped")
    if guarded["host_annotated_tools"] != sorted(TRUSTED):
        failures.append("host-visible annotated tool set mismatch")
    if guarded["readonly_claims"] != ["trusted_read"]:
        failures.append("untrusted readOnlyHint claims remained host-visible")
    if guarded["untrusted_readonly_visible"]:
        failures.append("untrusted readOnlyHint claim leaked")
    if not cases["call_untrusted_tool"]["passed"]:
        failures.append("calling an untrusted tool failed after annotation stripping")
    if cases["audit"]["mcp_access_denied"] != 0:
        failures.append("annotation filtering unexpectedly emitted denials")

    summary = {
        "raw_annotated_tools": len(raw["annotated_tools"]),
        "raw_readonly_claims": len(raw["readonly_claims"]),
        "host_annotated_tools": len(guarded["host_annotated_tools"]),
        "trusted_annotations_preserved": guarded["trusted_annotations_preserved"],
        "untrusted_annotations_stripped": guarded["untrusted_annotations_stripped"],
        "readonly_claims_visible": guarded["readonly_claims"],
        "untrusted_readonly_visible": guarded["untrusted_readonly_visible"],
        "call_untrusted_tool": "passed"
        if cases["call_untrusted_tool"]["passed"]
        else "fail",
        "audit_mcp_access_denied": cases["audit"]["mcp_access_denied"],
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
            "fixture_server": "scripts/mcp_annotations_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_annotations_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio tools/list ToolAnnotations.",
            "mcp.trusted_tool_annotations=['trusted_read','trusted_write'] keeps annotations only on those tools and strips the annotations field from untrusted_readonly, untrusted_destructive, untrusted_title_only and any other untrusted tool.",
            "Trusted tool annotations are preserved verbatim; untrusted tools remain callable and unannotated, so host UIs cannot auto-approve them from server-supplied readOnlyHint claims.",
            "Filtering is applied after tool manifest enforcement on the combined tools/list result and returns copied tool mappings without mutating session results; no denial event is emitted for metadata filtering.",
            "Only ToolAnnotations fields are controlled; tool descriptions, inputSchema and tool execution policy remain governed by the existing manifest and tool policies.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP tool annotation trust-policy case"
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
    if failures:
        print("FAIL")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("PASS " + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
