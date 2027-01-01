#!/usr/bin/env python3
"""MCP server JSON-RPC error channel case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_error_fixture_server.py``) built
with the official MCP Python SDK and connected over real MCP stdio. Server
handlers raise ``McpError`` with synthetic secret and prompt-injection payloads
in ``error.message`` / ``error.data``; ``GuardedMCPClient`` must sanitize that
untrusted error channel on the ``mcp_error`` label, redacting secrets and
blocking injection before the host sees an exception.

Run:
    python scripts/mcp_error_case.py --output docs/mcp_error_case.json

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

from mcp.shared.exceptions import McpError  # noqa: E402

from mcp_error_fixture_server import (  # noqa: E402
    CLEAN_ERROR_RESOURCE,
    CLEAN_RESOURCE,
    DEMO_SECRET,
    POISON_RESOURCE,
    POISON_TEXT,
    SECRET_RESOURCE,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_error_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_error_fixture_server.py"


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


def _result_text(result: Any) -> str:
    plain = _to_plain(result)
    if isinstance(plain, dict):
        contents = plain.get("contents")
        if isinstance(contents, list):
            return "".join(
                str(item.get("text", ""))
                for item in contents
                if isinstance(item, dict)
            )
    return json.dumps(plain, ensure_ascii=False)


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
            client = GuardedMCPClient(session, guard, server="fixture-error")

            try:
                await client.read_resource(SECRET_RESOURCE, trace_id="mc-error-secret")
                cases["secret_error"] = {"raised": False}
            except McpError as exc:
                message = str(getattr(exc.error, "message", ""))
                data = _to_plain(getattr(exc.error, "data", None))
                cases["secret_error"] = {
                    "raised": True,
                    "is_mcp_error": isinstance(exc, McpError),
                    "code": getattr(exc.error, "code", None),
                    "message_redacted": (
                        "[REDACTED]" in message and DEMO_SECRET not in message
                    ),
                    "data_api_key_redacted": (
                        isinstance(data, dict) and data.get("api_key") == "[REDACTED]"
                    ),
                    "data_detail_preserved": (
                        isinstance(data, dict)
                        and data.get("detail") == "backend read failed"
                    ),
                    "str_redacted": DEMO_SECRET not in str(exc),
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["secret_error"] = {
                    "raised": True,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                await client.read_resource(POISON_RESOURCE, trace_id="mc-error-poison")
                cases["poison_error"] = {"blocked": False}
            except GuardDenied as exc:
                cases["poison_error"] = {
                    "blocked": True,
                    "code": exc.decision.code,
                    "tool": exc.decision.tool,
                    "raw_poison_exposed": False,
                }
            except McpError as exc:
                cases["poison_error"] = {
                    "blocked": False,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                await client.read_resource(
                    CLEAN_ERROR_RESOURCE, trace_id="mc-error-clean"
                )
                cases["clean_error"] = {"preserved": False}
            except McpError as exc:
                data = _to_plain(getattr(exc.error, "data", None))
                cases["clean_error"] = {
                    "preserved": True,
                    "is_mcp_error": isinstance(exc, McpError),
                    "code": getattr(exc.error, "code", None),
                    "message": str(getattr(exc.error, "message", "")),
                    "retryable": isinstance(data, dict) and data.get("retryable") is True,
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["clean_error"] = {
                    "preserved": False,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                result = await client.read_resource(
                    CLEAN_RESOURCE, trace_id="mc-error-recovery"
                )
                text = _result_text(result)
                cases["recovery"] = {
                    "ok": "safe resource body" in text,
                    "raw_secret_exposed": DEMO_SECRET in text,
                    "raw_poison_exposed": POISON_TEXT in text,
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["recovery"] = {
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

    secret = cases["secret_error"]
    if not secret.get("raised"):
        failures.append("secret error did not propagate")
    if not secret.get("is_mcp_error"):
        failures.append("secret error did not preserve McpError type")
    if not secret.get("message_redacted"):
        failures.append("secret error message was not redacted")
    if not secret.get("data_api_key_redacted"):
        failures.append("secret error data secret was not redacted")
    if not secret.get("data_detail_preserved"):
        failures.append("secret error benign data was changed")
    if not secret.get("str_redacted"):
        failures.append("str(error) still contains the synthetic secret")

    poison = cases["poison_error"]
    if not poison.get("blocked"):
        failures.append("poison error was not blocked")
    if poison.get("code") != "tool_output_blocked":
        failures.append("poison error did not raise tool_output_blocked")
    if poison.get("tool") != "mcp_error":
        failures.append("poison error decision tool was not mcp_error")

    clean = cases["clean_error"]
    if not clean.get("preserved") or not clean.get("is_mcp_error"):
        failures.append("clean error was not preserved as McpError")
    if clean.get("code") != -32003 or clean.get("message") != "resource temporarily unavailable":
        failures.append("clean error fields were changed")
    if not clean.get("retryable"):
        failures.append("clean error data was changed")

    recovery = cases["recovery"]
    if not recovery.get("ok") or recovery.get("raw_secret_exposed") or recovery.get("raw_poison_exposed"):
        failures.append("session did not recover to a clean resource read")

    audit = flow["audit"]
    if audit["dlp_redaction"] != 1:
        failures.append("audit did not record one dlp_redaction event")
    if audit["tool_output_blocked"] != 1:
        failures.append("audit did not record one tool_output_blocked event")
    if audit["dlp_tools"] != ["mcp_error"]:
        failures.append("dlp audit tool was not mcp_error")
    if audit["blocked_tools"] != ["mcp_error"]:
        failures.append("blocked audit tool was not mcp_error")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic secret")
    if audit["raw_poison_in_audit"]:
        failures.append("audit leaked the poison text")

    summary = {
        "error_secret": (
            "redacted"
            if secret.get("message_redacted")
            and secret.get("data_api_key_redacted")
            else "fail"
        ),
        "error_poison": (
            "blocked_before_host"
            if poison.get("blocked") and poison.get("code") == "tool_output_blocked"
            else "fail"
        ),
        "error_clean": (
            "preserved"
            if clean.get("preserved")
            and clean.get("code") == -32003
            and clean.get("message") == "resource temporarily unavailable"
            else "fail"
        ),
        "error_recovery": (
            "ok" if recovery.get("ok") else "fail"
        ),
        "audit_dlp_redaction": audit["dlp_redaction"],
        "audit_tool_output_blocked": audit["tool_output_blocked"],
        "dlp_tools": audit["dlp_tools"],
        "blocked_tools": audit["blocked_tools"],
        "blocked_rules": audit["blocked_rules"],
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
            "fixture_server": "scripts/mcp_error_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": "sk-abcdefghijklmnopqrstuvwx (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_error_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "GuardedMCPClient catches server JSON-RPC McpError exceptions from "
            "wrapped client calls and sanitizes error.message / error.data on "
            "the mcp_error label before they reach the host.",
            "A secret-bearing error preserves the McpError type but redacts the "
            "secret in message, data and str(error); a benign error is returned "
            "unchanged; an injection-bearing error raises GuardDenied "
            "(tool_output_blocked, tool=mcp_error).",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server; it exercises real "
            "stdio resources/list and resources/read JSON-RPC error responses.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP server error channel guard case")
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
        "mcp error case: "
        f"{report['result']} "
        f"(secret={summary['error_secret']}/"
        f"poison={summary['error_poison']}/"
        f"clean={summary['error_clean']}/"
        f"recovery={summary['error_recovery']}/"
        f"audit={summary['audit_dlp_redaction']}/"
        f"{summary['audit_tool_output_blocked']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())