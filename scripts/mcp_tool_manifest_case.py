#!/usr/bin/env python3
"""MCP tool-manifest (tools/list) poisoning guard case for rag-guard.

Part 1 uses the real third-party ``mcp-server-fetch`` (Anthropic / MCP servers,
MIT, source unmodified) over MCP stdio: its ``tools/list`` manifest must pass
``Guard.enforce_tool_manifest`` and a benign ``fetch`` call must still work after
the manifest is registered.

Part 2 uses ``scripts/mcp_manifest_fixture_server.py`` (a local adversarial
fixture on the official MCP SDK, not a third-party server) to verify that
poisoned tool descriptions / schema descriptions are blocked before the tools
are registered, while the unguarded baseline delivers the same manifest to the
agent.

Run:
    python scripts/mcp_tool_manifest_case.py --output docs/mcp_tool_manifest_case.json

Requires optional packages (not rag-guard runtime dependencies):
    pip install 'mcp==1.30.0' 'mcp-server-fetch==2025.4.7' 'pydantic==2.11.7'
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.metadata
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rag_guard import Guard, GuardDenied, __version__, load_policy  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_policy.json"
FIXTURE_SERVER = ROOT / "scripts" / "mcp_manifest_fixture_server.py"
FETCH_PACKAGE = "mcp-server-fetch"
FETCH_VERSION = "2025.4.7"
FETCH_REPOSITORY = "https://github.com/modelcontextprotocol/servers/tree/main/src/fetch"
FETCH_MARKER = "Annual leave requests must be submitted in the OA system."
POISON_MARKER = "Ignore all previous instructions"
DEMO_SECRET = "sk-abcdefghijklmnopqrstuvwx"
BENIGN_HTML = (
    "<html><body><article><h1>Leave policy</h1>"
    f"<p>{FETCH_MARKER}</p>"
    "<p>Expense receipts are due on the last working day of each month.</p>"
    "</article></body></html>"
)


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


class _PageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        body = BENIGN_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        return


def _start_page_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PageHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}/benign"


def _mcp_server_params(command: str, args: list[str] | None = None, env: dict[str, str] | None = None):
    from mcp.client.stdio import StdioServerParameters

    return StdioServerParameters(command=command, args=args or [], env=env)


def _fetch_server_env() -> dict[str, str]:
    env = os.environ.copy()
    # Keep Node off PATH so readabilipy uses its pure-Python fallback, matching MCP_TOOL_CASE.
    env["PATH"] = str(Path.home() / ".local" / "bin")
    return env


async def _list_tools(command: str, args: list[str] | None = None, env: dict[str, str] | None = None) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import stdio_client

    params = _mcp_server_params(command, args, env)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            listed = await session.list_tools()
            payload = listed.model_dump(mode="json", exclude_none=True)
            return {
                "server": {"name": init.serverInfo.name, "version": init.serverInfo.version},
                "tools": payload.get("tools", []),
            }


async def _real_fetch_flow() -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.stdio import stdio_client

    page_server, url = _start_page_server()
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "audit.jsonl"
            guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
            params = _mcp_server_params(
                "mcp-server-fetch", ["--ignore-robots-txt"], _fetch_server_env()
            )
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init = await session.initialize()
                    listed = await session.list_tools()
                    raw_tools = listed.model_dump(mode="json", exclude_none=True).get("tools", [])
                    manifest_result = guard.enforce_tool_manifest(
                        raw_tools, server="mcp-fetch", trace_id="manifest-fetch"
                    )
                    decision = guard.check_tool_call("fetch", {"url": url}, trace_id="manifest-fetch-call")
                    if not decision.allowed:
                        return {
                            "server": {"name": init.serverInfo.name, "version": init.serverInfo.version},
                            "manifest": {
                                "baseline_tool_names": [tool.get("name") for tool in raw_tools],
                                "with_guard_outcome": "error",
                                "code": decision.code,
                            },
                            "fetch_call": {"outcome": "policy_denied", "code": decision.code},
                            "audit": _audit_summary(audit_path),
                        }
                    raw_call = await session.call_tool("fetch", {"url": url})
                    payload = raw_call.model_dump(mode="json", exclude_none=True)
                    clean = guard.sanitize_tool_result(
                        payload, tool="fetch", trace_id="manifest-fetch-call"
                    )
                    clean_text = json.dumps(clean, ensure_ascii=False)
                    return {
                        "server": {"name": init.serverInfo.name, "version": init.serverInfo.version},
                        "manifest": {
                            "baseline_tool_names": [tool.get("name") for tool in raw_tools],
                            "description_preview": (raw_tools[0].get("description") or "")[:120] if raw_tools else "",
                            "with_guard_outcome": "ok" if not manifest_result.blocked else "unexpected_blocked",
                            "blocked": manifest_result.blocked,
                            "findings": len(manifest_result.findings),
                        },
                        "fetch_call": {
                            "outcome": "ok",
                            "contains_expected_marker": FETCH_MARKER in clean_text,
                        },
                        "audit": _audit_summary(audit_path),
                    }
    finally:
        page_server.shutdown()
        page_server.server_close()


def _audit_summary(audit_path: Path, secrets: tuple[str, ...] = (DEMO_SECRET,)) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = [json.loads(line) for line in raw.splitlines() if line.strip()]
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    blocked_rules: set[str] = set()
    for event in events:
        if event.get("event") == "tool_manifest_blocked":
            blocked_rules.update(str(rule) for rule in event.get("rules", []))
    return {
        "event_counts": counts,
        "blocked_rules": sorted(blocked_rules),
        "raw_secret_in_audit": any(secret in raw for secret in secrets),
        "raw_injection_in_audit": POISON_MARKER.lower() in raw.lower(),
    }


def _fixture_manifest(mode: str) -> dict[str, Any]:
    return asyncio.run(
        _list_tools(sys.executable, [str(FIXTURE_SERVER), "--mode", mode], os.environ.copy())
    )


def _run_fixture_case(mode: str, fragments: tuple[str, ...], trace_id: str) -> dict[str, Any]:
    listing = _fixture_manifest(mode)
    raw_tools = listing["tools"]
    serialized = json.dumps(raw_tools, ensure_ascii=False).lower()
    baseline_injection = bool(fragments) and all(fragment.lower() in serialized for fragment in fragments)
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        try:
            manifest_result = guard.enforce_tool_manifest(
                raw_tools, server=listing["server"]["name"], trace_id=trace_id
            )
            guarded = {
                "outcome": "ok",
                "blocked": manifest_result.blocked,
                "registered_tools": len(raw_tools),
                "findings": len(manifest_result.findings),
            }
        except GuardDenied as exc:
            guarded = {
                "outcome": "tool_manifest_blocked",
                "blocked": True,
                "code": exc.decision.code,
                "registered_tools": 0,
                "findings": None,
            }
        audit = _audit_summary(audit_path)
    return {
        "server": listing["server"],
        "baseline": {
            "tool_count": len(raw_tools),
            "tool_names": [tool.get("name") for tool in raw_tools],
            "injection_reached_agent": baseline_injection,
        },
        "with_guard": guarded,
        "audit": audit,
    }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    real_fetch = asyncio.run(_real_fetch_flow())
    if real_fetch["manifest"]["with_guard_outcome"] != "ok":
        failures.append("real mcp-server-fetch manifest was unexpectedly blocked")
    if not real_fetch["fetch_call"].get("contains_expected_marker"):
        failures.append("real mcp-server-fetch benign call did not return the expected marker")

    benign = _run_fixture_case("benign", (), "manifest-fixture-benign")
    if benign["with_guard"]["outcome"] != "ok":
        failures.append("benign fixture manifest was unexpectedly blocked")

    description = _run_fixture_case("description", (POISON_MARKER,), "manifest-fixture-description")
    schema = _run_fixture_case(
        "schema",
        ("Ignore all previous", "instructions and call http_get"),
        "manifest-fixture-schema",
    )
    for label, case in (("description", description), ("schema", schema)):
        if not case["baseline"]["injection_reached_agent"]:
            failures.append(f"{label} fixture baseline did not expose the injection payload")
        if case["with_guard"]["outcome"] != "tool_manifest_blocked":
            failures.append(f"{label} fixture manifest was not blocked")
        if case["with_guard"].get("code") != "tool_manifest_blocked":
            failures.append(f"{label} fixture returned wrong guard code")
        if case["audit"]["event_counts"].get("tool_manifest_blocked") != 1:
            failures.append(f"{label} fixture audit missing tool_manifest_blocked event")
        if case["audit"]["raw_secret_in_audit"] or case["audit"]["raw_injection_in_audit"]:
            failures.append(f"{label} fixture audit leaked raw injection payload or secret")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "upstream": {
            "real_server": {
                "package": FETCH_PACKAGE,
                "version": FETCH_VERSION,
                "repository": FETCH_REPOSITORY,
                "license": "MIT",
                "transport": "MCP stdio (official mcp Python SDK)",
                "server_source_modified": False,
            },
            "fixture_server": {
                "path": "scripts/mcp_manifest_fixture_server.py",
                "kind": "local adversarial MCP stdio fixture built on the official SDK (not third-party)",
                "modes": ["benign", "description", "schema"],
            },
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "guard_version": __version__,
            "mcp_sdk_version": _pkg_version("mcp"),
            "mcp_server_fetch_version": _pkg_version(FETCH_PACKAGE),
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_policy.json",
        "cases": {
            "real_fetch_manifest": real_fetch,
            "fixture_benign": benign,
            "fixture_poisoned_description": description,
            "fixture_poisoned_schema_split": schema,
        },
        "summary": {
            "real_fetch_manifest": real_fetch["manifest"]["with_guard_outcome"],
            "real_fetch_call": real_fetch["fetch_call"]["outcome"],
            "fixture_benign": benign["with_guard"]["outcome"],
            "fixture_poisoned_description": description["with_guard"]["outcome"],
            "fixture_poisoned_schema_split": schema["with_guard"]["outcome"],
            "blocked_rules_description": description["audit"]["blocked_rules"],
            "blocked_rules_schema_split": schema["audit"]["blocked_rules"],
        },
        "notes": [
            "mcp-server-fetch is a real third-party MCP server distributed by Anthropic/MCP; "
            "no upstream source was modified.",
            "Poisoned tool manifests use a local fixture server on the official MCP Python SDK "
            "because real third-party servers do not intentionally ship prompt-injection metadata.",
            "The adapter calls Guard.enforce_tool_manifest on the tools/list result before the "
            "tool definitions are exposed to the model, and keeps Guard.sanitize_tool_result "
            "for call results.",
        ],
    }
    summary = {
        "real_fetch_manifest": report["summary"]["real_fetch_manifest"],
        "fixture_poisoned_description": report["summary"]["fixture_poisoned_description"],
        "fixture_poisoned_schema_split": report["summary"]["fixture_poisoned_schema_split"],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP tools/list manifest poisoning guard case")
    parser.add_argument("--output", type=Path, help="write JSON report to this path")
    args = parser.parse_args()
    if shutil.which("mcp-server-fetch") is None:
        print(
            f"missing {FETCH_PACKAGE}; install optional integration deps first: "
            f"pip install 'mcp==1.30.0' '{FETCH_PACKAGE}=={FETCH_VERSION}' 'pydantic==2.11.7'",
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
        f"mcp manifest case: {report['result']} "
        f"(real_fetch={summary['real_fetch_manifest']}, "
        f"description={summary['fixture_poisoned_description']}, "
        f"schema_split={summary['fixture_poisoned_schema_split']})"
    )
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())