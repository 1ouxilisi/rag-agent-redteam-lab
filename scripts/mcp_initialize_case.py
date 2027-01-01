#!/usr/bin/env python3
"""MCP initialize-response guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_initialize_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. The
fixture controls the server's initialization ``instructions`` and
``serverInfo.websiteUrl`` per mode; ``GuardedMCPClient.initialize()`` must guard
that handshake result before the host receives it (DLP redaction for secrets,
GuardDenied for prompt injection) without breaking the session.

Run:
    python scripts/mcp_initialize_case.py --output docs/mcp_initialize_case.json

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

from mcp_initialize_fixture_server import (  # noqa: E402
    CLEAN_INSTRUCTIONS,
    DEMO_SECRET,
    POISON_TEXT,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_initialize_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_initialize_fixture_server.py"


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
    dlp = [event for event in events if event.get("event") == "dlp_redaction"]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    return {
        "event_counts": counts,
        "dlp_redaction": len(dlp),
        "tool_output_blocked": len(blocked),
        "dlp_tools": sorted({str(event.get("tool")) for event in dlp}),
        "blocked_tools": sorted({str(event.get("tool")) for event in blocked}),
        "blocked_rules": sorted(
            {
                str(rule)
                for event in blocked
                for rule in event.get("rules", [])
            }
        ),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_poison_in_audit": POISON_TEXT in raw,
    }


def _tool_names(result: Any) -> list[str]:
    if isinstance(result, list):
        return [
            item.get("name")
            for item in result
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        ]
    return []


def _call_text(result: Any) -> str:
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            return "".join(
                str(item.get("text", ""))
                for item in content
                if isinstance(item, dict)
            )
    return json.dumps(result, ensure_ascii=False)


async def _run_mode(mode: str, guard: Guard) -> dict[str, Any]:
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(FIXTURE_SERVER), "--mode", mode],
        env=os.environ.copy(),
    )
    async with AsyncExitStack() as stack:
        read_stream, write_stream = await stack.enter_async_context(
            stdio_client(server_params)
        )
        session = await stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        client = GuardedMCPClient(session, guard, server="fixture-initialize")
        try:
            init = await client.initialize(trace_id=f"mc-init-{mode}")
        except GuardDenied as exc:
            names = _tool_names(await client.list_tools(trace_id=f"mc-init-{mode}-tools"))
            return {
                "ok": True,
                "blocked": True,
                "code": exc.decision.code,
                "tool": exc.decision.tool,
                "session_alive_after_block": names == ["ping"],
            }
        plain = _to_plain(init)
        text = json.dumps(plain, ensure_ascii=False)
        result = {
            "ok": True,
            "blocked": False,
            "model_rebuilt": isinstance(init, types.InitializeResult),
            "instructions": plain.get("instructions") if isinstance(plain, dict) else None,
            "server_name": (
                plain.get("serverInfo", {}).get("name")
                if isinstance(plain, dict)
                and isinstance(plain.get("serverInfo"), dict)
                else None
            ),
            "website_url": (
                plain.get("serverInfo", {}).get("websiteUrl")
                if isinstance(plain, dict)
                and isinstance(plain.get("serverInfo"), dict)
                else None
            ),
            "raw_secret_absent": DEMO_SECRET not in text,
            "secret_redacted": (
                DEMO_SECRET not in text and "[REDACTED]" in text
            ),
        }
        tools = await client.list_tools(trace_id=f"mc-init-{mode}-tools")
        call_result = await client.call_tool(
            "ping", {}, trace_id=f"mc-init-{mode}-ping"
        )
        result["tool_names"] = _tool_names(tools)
        result["ping"] = _call_text(call_result)
        return result


async def _run_flow() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        modes = [
            "clean",
            "secret-instructions",
            "secret-metadata",
            "poison-instructions",
        ]
        cases: dict[str, Any] = {}
        for mode in modes:
            cases[mode] = await _run_mode(mode, guard)
        return {"cases": cases, "audit": _audit_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    clean = cases["clean"]
    if clean.get("blocked"):
        failures.append("clean initialize was unexpectedly blocked")
    if not clean.get("model_rebuilt"):
        failures.append("clean initialize result was not rebuilt as InitializeResult")
    if clean.get("instructions") != CLEAN_INSTRUCTIONS:
        failures.append("clean instructions changed")
    if clean.get("server_name") != "mcp-initialize-fixture":
        failures.append("clean serverInfo name changed")
    if clean.get("tool_names") != ["ping"] or clean.get("ping") != "pong":
        failures.append("session not usable after clean initialize")

    secret = cases["secret-instructions"]
    if secret.get("blocked"):
        failures.append("secret instructions initialize was blocked instead of redacted")
    if not secret.get("model_rebuilt"):
        failures.append("secret instructions result was not rebuilt")
    if not secret.get("secret_redacted"):
        failures.append("secret instructions were not redacted")
    if secret.get("tool_names") != ["ping"] or secret.get("ping") != "pong":
        failures.append("session not usable after secret instructions")

    metadata = cases["secret-metadata"]
    if metadata.get("blocked"):
        failures.append("secret metadata initialize was blocked instead of redacted")
    if not metadata.get("model_rebuilt"):
        failures.append("secret metadata result was not rebuilt")
    if metadata.get("instructions") != CLEAN_INSTRUCTIONS:
        failures.append("secret metadata instructions changed")
    if not metadata.get("secret_redacted"):
        failures.append("secret metadata websiteUrl was not redacted")
    if "[REDACTED]" not in str(metadata.get("website_url")):
        failures.append("secret metadata websiteUrl missing redaction label")

    poison = cases["poison-instructions"]
    if not poison.get("blocked"):
        failures.append("poison instructions initialize did not block")
    if poison.get("code") != "tool_output_blocked":
        failures.append("poison instructions code mismatch")
    if poison.get("tool") != "mcp_initialize":
        failures.append("poison instructions tool mismatch")
    if not poison.get("session_alive_after_block"):
        failures.append("session not usable after blocked initialize")

    audit = flow["audit"]
    if audit["dlp_redaction"] != 2:
        failures.append("audit did not record two dlp_redaction events")
    if audit["dlp_tools"] != ["mcp_initialize"]:
        failures.append("dlp audit tool mismatch")
    if audit["tool_output_blocked"] != 1:
        failures.append("audit did not record one tool_output_blocked event")
    if audit["blocked_tools"] != ["mcp_initialize"]:
        failures.append("blocked audit tool mismatch")
    if "RG002_OVERRIDE_LANGUAGE" not in audit["blocked_rules"]:
        failures.append("poison rules missing override language rule")
    if "RG007_SENSITIVE_PATH" not in audit["blocked_rules"]:
        failures.append("poison rules missing sensitive path rule")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic secret")
    if audit["raw_poison_in_audit"]:
        failures.append("audit leaked the poison text")

    summary = {
        "init_clean": (
            "rebuilt_preserved_session_usable"
            if clean.get("model_rebuilt")
            and clean.get("instructions") == CLEAN_INSTRUCTIONS
            and clean.get("ping") == "pong"
            else "fail"
        ),
        "init_secret_instructions": (
            "rebuilt_redacted_session_usable"
            if secret.get("model_rebuilt")
            and secret.get("secret_redacted")
            and secret.get("ping") == "pong"
            else "fail"
        ),
        "init_secret_metadata": (
            "rebuilt_redacted"
            if metadata.get("model_rebuilt")
            and metadata.get("secret_redacted")
            and metadata.get("instructions") == CLEAN_INSTRUCTIONS
            else "fail"
        ),
        "init_poison_instructions": (
            "blocked_before_host"
            if poison.get("blocked")
            and poison.get("code") == "tool_output_blocked"
            else "fail"
        ),
        "session_alive_after_block": bool(poison.get("session_alive_after_block")),
        "audit_dlp_redaction": audit["dlp_redaction"],
        "audit_tool_output_blocked": audit["tool_output_blocked"],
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
            "fixture_server": "scripts/mcp_initialize_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": "sk-abcdefghijklmnopqrstuvwx (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_initialize_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "GuardedMCPClient.initialize() calls the wrapped session's initialize "
            "through _call_session (keeping McpError mcp_error guarding), then "
            "sanitizes the full InitializeResult with the mcp_initialize channel "
            "and rebuilds the original InitializeResult model when validation works.",
            "The fixture sets server initialization instructions and serverInfo "
            "websiteUrl per mode: clean, secret-instructions, secret-metadata and "
            "poison-instructions.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises a real "
            "stdio MCP initialization handshake.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP initialize guard case")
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
        "mcp initialize case: "
        f"{report['result']} "
        f"(clean={summary['init_clean']}/"
        f"secret={summary['init_secret_instructions']}/"
        f"metadata={summary['init_secret_metadata']}/"
        f"poison={summary['init_poison_instructions']}/"
        f"audit={summary['audit_dlp_redaction']}/"
        f"{summary['audit_tool_output_blocked']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())