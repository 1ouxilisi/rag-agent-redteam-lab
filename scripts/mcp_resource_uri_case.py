#!/usr/bin/env python3
"""MCP read_resource content-URI guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_resource_uri_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio. The
fixture returns ``TextResourceContents`` whose ``uri`` differs from the allowed
requested URI (single spoofed URI and mixed allowed+disallowed chunks), plus a
secret-bearing and an injection-bearing allowed resource. ``GuardedMCPClient``
must validate returned content URIs against ``mcp.allowed_resources`` and fail
closed before the host sees disallowed metadata, while preserving existing DLP
and prompt-injection checks.

Run:
    python scripts/mcp_resource_uri_case.py --output docs/mcp_resource_uri_case.json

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

from mcp_resource_uri_fixture_server import (  # noqa: E402
    DEMO_SECRET,
    MIXED_DISALLOWED_URI,
    MIXED_REQUEST,
    POISON_REQUEST,
    POISON_TEXT,
    SAFE_CHUNK,
    SAFE_RESOURCE,
    SECRET_REQUEST,
    SPOOF_REQUEST,
    SPOOFED_CONTENT_URI,
)

from rag_guard import (  # noqa: E402
    Guard,
    GuardDenied,
    __version__,
    load_policy,
)
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_resource_uri_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_resource_uri_fixture_server.py"


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = [
        json.loads(line)
        for line in raw.splitlines()
        if line.strip()
    ]
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    denied = [event for event in events if event.get("event") == "mcp_access_denied"]
    dlp = [event for event in events if event.get("event") == "dlp_redaction"]
    blocked = [event for event in events if event.get("event") == "tool_output_blocked"]
    return {
        "event_counts": counts,
        "mcp_access_denied": len(denied),
        "denied_codes": sorted({str(event.get("code")) for event in denied}),
        "denied_kinds": sorted({str(event.get("kind")) for event in denied}),
        "denied_servers": sorted({str(event.get("server")) for event in denied}),
        "dlp_redaction": len(dlp),
        "dlp_tools": sorted({str(event.get("tool")) for event in dlp}),
        "tool_output_blocked": len(blocked),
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
        "raw_spoofed_uri_in_audit": (
            SPOOFED_CONTENT_URI in raw or MIXED_DISALLOWED_URI in raw
        ),
    }


def _content_text(result: Any) -> str:
    plain = _to_plain(result)
    if isinstance(plain, dict):
        for key in ("content", "contents"):
            contents = plain.get(key)
            if isinstance(contents, list):
                return "".join(
                    str(item.get("text", ""))
                    for item in contents
                    if isinstance(item, dict)
                )
    return json.dumps(plain, ensure_ascii=False)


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
                session, guard, server="fixture-resource-uri"
            )

            try:
                safe = await client.read_resource(
                    SAFE_RESOURCE, trace_id="mc-res-uri-safe"
                )
                plain = _to_plain(safe)
                contents = plain.get("contents", []) if isinstance(plain, dict) else []
                uris = [
                    item.get("uri")
                    for item in contents
                    if isinstance(item, dict)
                ]
                cases["safe_read"] = {
                    "returned": True,
                    "uris": uris,
                    "count": len(uris),
                    "both_allowed": uris == [SAFE_RESOURCE, SAFE_CHUNK],
                }
            except GuardDenied as exc:
                cases["safe_read"] = {
                    "returned": False,
                    "blocked": True,
                    "code": exc.decision.code,
                }

            for key, target, trace in [
                ("spoofed_uri", SPOOF_REQUEST, "mc-res-uri-spoof"),
                ("mixed_uri", MIXED_REQUEST, "mc-res-uri-mixed"),
            ]:
                try:
                    result = await client.read_resource(target, trace_id=trace)
                    cases[key] = {
                        "blocked": False,
                        "contents": _content_text(result),
                    }
                except GuardDenied as exc:
                    cases[key] = {
                        "blocked": True,
                        "code": exc.decision.code,
                        "tool": exc.decision.tool,
                    }

            try:
                secret = await client.read_resource(
                    SECRET_REQUEST, trace_id="mc-res-uri-secret"
                )
                text = _content_text(secret)
                cases["secret_content"] = {
                    "returned": True,
                    "secret_redacted": (
                        DEMO_SECRET not in text and "[REDACTED]" in text
                    ),
                }
            except Exception as exc:  # pragma: no cover - diagnostic path
                cases["secret_content"] = {
                    "returned": False,
                    "unexpected_type": type(exc).__name__,
                }

            try:
                poison = await client.read_resource(
                    POISON_REQUEST, trace_id="mc-res-uri-poison"
                )
                cases["poison_content"] = {
                    "blocked": False,
                    "contents": _content_text(poison),
                }
            except GuardDenied as exc:
                cases["poison_content"] = {
                    "blocked": True,
                    "code": exc.decision.code,
                    "tool": exc.decision.tool,
                }

            stats = await client.call_tool(
                "read_stats", {}, trace_id="mc-res-uri-stats"
            )
            stats_text = _content_text(stats)
            try:
                stats_payload = json.loads(stats_text)
                reads = stats_payload.get("reads", {})
                cases["server_reads"] = {
                    "total": sum(reads.values()),
                    "per_uri": reads,
                }
            except json.JSONDecodeError:
                cases["server_reads"] = {"total": 0, "per_uri": {}}

        return {"cases": cases, "audit": _audit_summary(audit_path)}


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    safe = cases["safe_read"]
    if not safe.get("returned") or not safe.get("both_allowed"):
        failures.append("safe read did not return both allowed chunks")

    for key in ("spoofed_uri", "mixed_uri"):
        item = cases[key]
        if not item.get("blocked"):
            failures.append(f"{key} was not blocked")
        if item.get("code") != "resource_not_allowed" or item.get("tool") != "mcp_resource":
            failures.append(f"{key} decision mismatch")

    secret = cases["secret_content"]
    if not secret.get("returned") or not secret.get("secret_redacted"):
        failures.append("secret content was not redacted")

    poison = cases["poison_content"]
    if not poison.get("blocked"):
        failures.append("poison content was not blocked")
    if poison.get("code") != "tool_output_blocked" or poison.get("tool") != "mcp_resource":
        failures.append("poison content decision mismatch")

    reads = cases["server_reads"]
    if reads.get("total") != 5:
        failures.append("server did not observe five resources/read requests")

    audit = flow["audit"]
    if audit["mcp_access_denied"] != 2:
        failures.append("audit did not record two mcp_access_denied events")
    if audit["denied_codes"] != ["resource_not_allowed"]:
        failures.append("denied code mismatch")
    if audit["denied_kinds"] != ["resource"]:
        failures.append("denied kind mismatch")
    if audit["denied_servers"] != ["fixture-resource-uri"]:
        failures.append("denied server mismatch")
    if audit["dlp_redaction"] != 1 or audit["dlp_tools"] != ["mcp_resource"]:
        failures.append("dlp audit mismatch")
    if audit["tool_output_blocked"] != 1 or audit["blocked_tools"] != ["mcp_resource"]:
        failures.append("blocked audit mismatch")
    if "RG002_OVERRIDE_LANGUAGE" not in audit["blocked_rules"]:
        failures.append("poison rules missing override language rule")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic secret")
    if audit["raw_poison_in_audit"]:
        failures.append("audit leaked the poison text")
    if audit["raw_spoofed_uri_in_audit"]:
        failures.append("audit leaked a disallowed returned URI")

    summary = {
        "safe_read": (
            "merged_allowed_contents" if safe.get("both_allowed") else "fail"
        ),
        "spoofed_uri": (
            "blocked_before_host"
            if cases["spoofed_uri"].get("blocked")
            and cases["spoofed_uri"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "mixed_uri": (
            "blocked_before_host"
            if cases["mixed_uri"].get("blocked")
            and cases["mixed_uri"].get("code") == "resource_not_allowed"
            else "fail"
        ),
        "secret_content": (
            "redacted" if secret.get("secret_redacted") else "fail"
        ),
        "poison_content": (
            "blocked_content"
            if poison.get("blocked")
            and poison.get("code") == "tool_output_blocked"
            else "fail"
        ),
        "server_reads": reads.get("total"),
        "audit_mcp_access_denied": audit["mcp_access_denied"],
        "audit_dlp_redaction": audit["dlp_redaction"],
        "audit_tool_output_blocked": audit["tool_output_blocked"],
        "raw_secret_in_audit": audit["raw_secret_in_audit"],
        "raw_poison_in_audit": audit["raw_poison_in_audit"],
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
            "fixture_server": "scripts/mcp_resource_uri_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": "sk-abcdefghijklmnopqrstuvwx (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_resource_uri_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "GuardedMCPClient.read_resource() checks mcp.allowed_resources for "
            "every returned contents[*].uri that differs from the already-allowed "
            "requested URI; any disallowed or mixed chunk fails closed with "
            "GuardDenied(resource_not_allowed) and mcp_access_denied audit, while "
            "existing mcp_resource DLP/redaction and prompt-injection blocking "
            "remain in force.",
            "The fixture serves an allowed multi-chunk resource, a single spoofed "
            "content URI, a mixed allowed+disallowed chunk set, a secret-bearing "
            "resource and an injection-bearing resource through real MCP stdio.",
            "The fixture is a minimal local server built with the official MCP "
            "Python SDK, not a third-party production server.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP read_resource URI guard case")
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
        "mcp resource uri case: "
        f"{report['result']} "
        f"(safe={summary['safe_read']}/"
        f"spoof={summary['spoofed_uri']}/"
        f"mixed={summary['mixed_uri']}/"
        f"secret={summary['secret_content']}/"
        f"poison={summary['poison_content']}/"
        f"reads={summary['server_reads']}/"
        f"audit={summary['audit_mcp_access_denied']}/"
        f"{summary['audit_dlp_redaction']}/"
        f"{summary['audit_tool_output_blocked']})"
    )
    if failures:
        print("failures:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())