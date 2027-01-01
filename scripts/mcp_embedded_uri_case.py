#!/usr/bin/env python3
"""MCP embedded resource-link URI guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_embedded_uri_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. Tool
results and prompt messages return MCP ``EmbeddedResource`` / ``ResourceLink``
content blocks with allowed, disallowed, or mixed URIs. ``GuardedMCPClient``
must enforce ``mcp.allowed_resources`` on those embedded references before the
result reaches the host, while preserving DLP redaction for allowed content.

Run:
    python scripts/mcp_embedded_uri_case.py --output docs/mcp_embedded_uri_case.json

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

from mcp_embedded_uri_fixture_server import (  # noqa: E402
    DEMO_SECRET,
    SAFE_PROMPT_LINK,
    SAFE_PROMPT_URI,
    SAFE_TOOL_LINK,
    SAFE_TOOL_URI,
    SPOOF_PROMPT_LINK,
    SPOOF_PROMPT_URI,
    SPOOF_TOOL_LINK,
    SPOOF_TOOL_URI,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_embedded_uri_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_embedded_uri_fixture_server.py"
SPOOFED_URIS = (
    SPOOF_TOOL_URI,
    SPOOF_TOOL_LINK,
    SPOOF_PROMPT_URI,
    SPOOF_PROMPT_LINK,
)


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = [json.loads(line) for line in raw.splitlines() if line.strip()]
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    denied = [event for event in events if event.get("event") == "mcp_access_denied"]
    dlp = [event for event in events if event.get("event") == "dlp_redaction"]
    return {
        "event_counts": counts,
        "mcp_access_denied": len(denied),
        "denied_codes": sorted({str(event.get("code")) for event in denied}),
        "denied_kinds": sorted({str(event.get("kind")) for event in denied}),
        "denied_servers": sorted({str(event.get("server")) for event in denied}),
        "dlp_redaction": len(dlp),
        "dlp_tools": sorted({str(event.get("tool")) for event in dlp}),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_spoofed_uri_in_audit": any(uri in raw for uri in SPOOFED_URIS),
    }


def _content_text(result: Any) -> str:
    if isinstance(result, dict):
        pieces: list[str] = []
        for key in ("content", "messages"):
            items = result.get(key)
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    content = item.get("content", item)
                    if isinstance(content, dict) and isinstance(content.get("text"), str):
                        pieces.append(content["text"])
        if pieces:
            return "".join(pieces)
    return json.dumps(result, ensure_ascii=False)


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
            client = GuardedMCPClient(
                session, guard, server="fixture-embedded-uri"
            )

            try:
                safe_tool = await client.call_tool(
                    "safe_tool", {}, trace_id="mc-embedded-tool-safe"
                )
                plain = _to_plain(safe_tool)
                content = plain.get("content", []) if isinstance(plain, dict) else []
                uris = []
                for item in content:
                    if not isinstance(item, dict):
                        continue
                    if item.get("type") == "resource":
                        uris.append(item.get("resource", {}).get("uri"))
                    elif item.get("type") == "resource_link":
                        uris.append(item.get("uri"))
                cases["safe_tool"] = {
                    "returned": True,
                    "content_types": [
                        item.get("type")
                        for item in content
                        if isinstance(item, dict)
                    ],
                    "uris": uris,
                    "allowed_both": uris == [SAFE_TOOL_URI, SAFE_TOOL_LINK],
                }
            except GuardDenied as exc:
                cases["safe_tool"] = {
                    "returned": False,
                    "blocked": True,
                    "code": exc.decision.code,
                }

            for key, tool_name, trace in [
                ("spoof_tool", "spoof_tool", "mc-embedded-tool-spoof"),
                ("link_tool", "link_tool", "mc-embedded-tool-link"),
                ("mixed_tool", "mixed_tool", "mc-embedded-tool-mixed"),
            ]:
                try:
                    result = await client.call_tool(tool_name, {}, trace_id=trace)
                    cases[key] = {
                        "blocked": False,
                        "content": _content_text(result),
                    }
                except GuardDenied as exc:
                    cases[key] = {
                        "blocked": True,
                        "code": exc.decision.code,
                        "tool": exc.decision.tool,
                    }

            try:
                secret = await client.call_tool(
                    "secret_tool", {}, trace_id="mc-embedded-tool-secret"
                )
                text = json.dumps(_to_plain(secret), ensure_ascii=False)
                cases["secret_tool"] = {
                    "returned": True,
                    "secret_redacted": (
                        DEMO_SECRET not in text and "[REDACTED]" in text
                    ),
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["secret_tool"] = {
                    "returned": False,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                safe_prompt = await client.get_prompt(
                    "safe_prompt", {}, trace_id="mc-embedded-prompt-safe"
                )
                plain = _to_plain(safe_prompt)
                messages = plain.get("messages", []) if isinstance(plain, dict) else []
                uris = []
                for message in messages:
                    if not isinstance(message, dict):
                        continue
                    content = message.get("content")
                    if not isinstance(content, dict):
                        continue
                    if content.get("type") == "resource":
                        uris.append(content.get("resource", {}).get("uri"))
                    elif content.get("type") == "resource_link":
                        uris.append(content.get("uri"))
                cases["safe_prompt"] = {
                    "returned": True,
                    "message_count": len(messages),
                    "uris": uris,
                    "allowed_both": uris == [SAFE_PROMPT_URI, SAFE_PROMPT_LINK],
                }
            except GuardDenied as exc:
                cases["safe_prompt"] = {
                    "returned": False,
                    "blocked": True,
                    "code": exc.decision.code,
                }

            for key, prompt_name, trace in [
                ("spoof_prompt", "spoof_prompt", "mc-embedded-prompt-spoof"),
                ("link_prompt", "link_prompt", "mc-embedded-prompt-link"),
                ("mixed_prompt", "mixed_prompt", "mc-embedded-prompt-mixed"),
            ]:
                try:
                    result = await client.get_prompt(
                        prompt_name, {}, trace_id=trace
                    )
                    cases[key] = {
                        "blocked": False,
                        "content": _content_text(result),
                    }
                except GuardDenied as exc:
                    cases[key] = {
                        "blocked": True,
                        "code": exc.decision.code,
                        "tool": exc.decision.tool,
                    }

        return {"cases": cases, "audit": _audit_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    safe_tool = cases["safe_tool"]
    if not safe_tool.get("returned") or not safe_tool.get("allowed_both"):
        failures.append("safe tool embedded resources were not allowed/preserved")

    for key in ("spoof_tool", "link_tool", "mixed_tool"):
        item = cases[key]
        if not item.get("blocked"):
            failures.append(f"{key} was not blocked")
        if item.get("code") != "resource_not_allowed" or item.get("tool") != "mcp_resource":
            failures.append(f"{key} decision mismatch")

    secret = cases["secret_tool"]
    if not secret.get("returned") or not secret.get("secret_redacted"):
        failures.append("secret tool content was not redacted")

    safe_prompt = cases["safe_prompt"]
    if not safe_prompt.get("returned") or not safe_prompt.get("allowed_both"):
        failures.append("safe prompt embedded resources were not allowed/preserved")

    for key in ("spoof_prompt", "link_prompt", "mixed_prompt"):
        item = cases[key]
        if not item.get("blocked"):
            failures.append(f"{key} was not blocked")
        if item.get("code") != "resource_not_allowed" or item.get("tool") != "mcp_resource":
            failures.append(f"{key} decision mismatch")

    audit = flow["audit"]
    if audit["mcp_access_denied"] != 6:
        failures.append("audit did not record six mcp_access_denied events")
    if audit["denied_codes"] != ["resource_not_allowed"]:
        failures.append("denied code mismatch")
    if audit["denied_kinds"] != ["resource"]:
        failures.append("denied kind mismatch")
    if audit["denied_servers"] != ["fixture-embedded-uri"]:
        failures.append("denied server mismatch")
    if audit["dlp_redaction"] != 1 or audit["dlp_tools"] != ["secret_tool"]:
        failures.append("dlp audit mismatch")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic secret")
    if audit["raw_spoofed_uri_in_audit"]:
        failures.append("audit leaked a disallowed embedded URI")

    summary = {
        "safe_tool": (
            "embedded_allowed_preserved" if safe_tool.get("allowed_both") else "fail"
        ),
        "spoof_tool": (
            "blocked_before_host"
            if cases["spoof_tool"].get("blocked")
            and cases["spoof_tool"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "link_tool": (
            "blocked_before_host"
            if cases["link_tool"].get("blocked")
            and cases["link_tool"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "mixed_tool": (
            "blocked_before_host"
            if cases["mixed_tool"].get("blocked")
            and cases["mixed_tool"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "secret_tool": "redacted" if secret.get("secret_redacted") else "fail",
        "safe_prompt": (
            "embedded_allowed_preserved"
            if safe_prompt.get("allowed_both")
            else "fail"
        ),
        "spoof_prompt": (
            "blocked_before_host"
            if cases["spoof_prompt"].get("blocked")
            and cases["spoof_prompt"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "link_prompt": (
            "blocked_before_host"
            if cases["link_prompt"].get("blocked")
            and cases["link_prompt"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "mixed_prompt": (
            "blocked_before_host"
            if cases["mixed_prompt"].get("blocked")
            and cases["mixed_prompt"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "audit_mcp_access_denied": audit["mcp_access_denied"],
        "audit_dlp_redaction": audit["dlp_redaction"],
        "raw_secret_in_audit": audit["raw_secret_in_audit"],
        "raw_spoofed_uri_in_audit": audit["raw_spoofed_uri_in_audit"],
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
            "fixture_server": "scripts/mcp_embedded_uri_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": "sk-abcdefghijklmnopqrstuvwx (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_embedded_uri_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "GuardedMCPClient.call_tool() and get_prompt() walk returned content "
            "blocks for MCP EmbeddedResource (type='resource', resource.uri) and "
            "ResourceLink (type='resource_link', uri) and enforce mcp.allowed_resources "
            "on every URI before sanitizing/returning the result; any disallowed URI "
            "fails closed with GuardDenied(resource_not_allowed, tool=mcp_resource) "
            "and mcp_access_denied audit.",
            "The fixture returns allowed, disallowed, mixed and secret-bearing tool "
            "results and prompt messages through real MCP stdio; safe embedded "
            "references pass, disallowed/mixed ones block, and allowed content still "
            "gets mcp_result DLP redaction.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP embedded resource URI guard case"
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
        "mcp embedded uri case: "
        f"{report['result']} "
        f"(safe_tool={summary['safe_tool']}/"
        f"spoof_tool={summary['spoof_tool']}/"
        f"link_tool={summary['link_tool']}/"
        f"mixed_tool={summary['mixed_tool']}/"
        f"secret_tool={summary['secret_tool']}/"
        f"safe_prompt={summary['safe_prompt']}/"
        f"spoof_prompt={summary['spoof_prompt']}/"
        f"link_prompt={summary['link_prompt']}/"
        f"mixed_prompt={summary['mixed_prompt']}/"
        f"audit={summary['audit_mcp_access_denied']}/"
        f"{summary['audit_dlp_redaction']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())