#!/usr/bin/env python3
"""MCP text-like blob resource inspection case for rag-guard.

Uses the local official-SDK fixture server
(``scripts/mcp_blob_fixture_server.py``) over real MCP stdio. The host configures
``mcp.inspect_blob_resources=true`` so textual ``BlobResourceContents`` returned
by ``resources/read`` or embedded in tool/prompt results are base64-decoded,
passed through DLP and prompt-injection guards, and re-encoded after redaction.
Prompt-injection blobs are blocked and malformed base64 / non-UTF-8 textual blobs
fail closed with ``GuardDenied(code="mcp_blob_decode_failed")`` and an
``mcp_access_denied`` audit event that does not log the raw blob.

Run:
    python scripts/mcp_blob_case.py --output docs/mcp_blob_case.json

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

from mcp_blob_fixture_server import (  # noqa: E402
    BAD_BASE64_URI,
    BINARY_URI,
    CONFIG_JSON,
    CONFIG_URI,
    CSV_URI,
    FORM_URI,
    INJECTION_URI,
    NO_MIME_JSON,
    NO_MIME_URI,
    NOTES_URI,
    STRUCTURED_JSON,
    TSV_URI,
    YAML_URI,
)

from rag_guard import Guard, GuardDenied, __version__, load_policy  # noqa: E402
from rag_guard.mcp import GuardedMCPClient, _to_plain  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_blob_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_blob_fixture_server.py"

SECRETS = [
    "hunter2-secret",
    "sk-abcdefghijklmnopqrstuvwx",
    "toolsecret-value",
    "structured-secret",
    "missing-mime-secret",
    "sk-zyxwvutsrqponmlkjihgfedc",
    "yaml-secret",
    "yaml-api-key",
    "csv-secret",
    "second-secret",
    "tsv-secret",
    "form-secret",
    "form-api-key",
]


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
        "dlp_blob_resource_redactions": sum(
            1 for e in redacted if e.get("tool") == "mcp_blob_resource"
        ),
        "dlp_mcp_blob_source_events": sum(
            1
            for e in redacted
            if e.get("tool") == "mcp_blob_resource"
            and e.get("source") == "mcp_blob"
        ),
        "audit_leaked_secrets": [
            secret for secret in SECRETS if secret.lower() in lowered
        ],
        "audit_contains_injection_text": "ignore all previous instructions" in lowered,
        "audit_contains_bad_blob": "@@not-base64@@" in raw,
    }


def _b64_text(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _decode_blob(blob: str) -> str:
    return base64.b64decode(blob).decode("utf-8")


async def _deny_code(awaitable: Any) -> dict[str, Any]:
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
            raw_read, raw_write = await stack.enter_async_context(
                stdio_client(server_params)
            )
            raw_session = await stack.enter_async_context(
                ClientSession(raw_read, raw_write)
            )
            await raw_session.initialize()
            raw_config = _to_plain(await raw_session.read_resource(CONFIG_URI))
            raw_config_blob = raw_config["contents"][0]["blob"]
            raw_config_text = _decode_blob(raw_config_blob)

            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(server_params)
            )
            session = await stack.enter_async_context(
                ClientSession(read_stream, write_stream)
            )
            client = GuardedMCPClient(session, guard, server="fixture-blob")
            await client.initialize(trace_id="mbc-init")

            config_read = await client.read_resource(CONFIG_URI, trace_id="mbc-read-config")
            config_item = config_read["contents"][0]
            config_json = json.loads(_decode_blob(config_item["blob"]))

            notes_read = await client.read_resource(NOTES_URI, trace_id="mbc-read-notes")
            notes_text = _decode_blob(notes_read["contents"][0]["blob"])

            binary_read = await client.read_resource(BINARY_URI, trace_id="mbc-read-binary")
            binary_item = binary_read["contents"][0]

            no_mime_read = await client.read_resource(NO_MIME_URI, trace_id="mbc-read-no-mime")
            no_mime_item = no_mime_read["contents"][0]
            no_mime_text = _decode_blob(no_mime_item["blob"])

            injection_denied = await _deny_code(
                client.read_resource(INJECTION_URI, trace_id="mbc-read-injection")
            )
            bad_blob_denied = await _deny_code(
                client.read_resource(BAD_BASE64_URI, trace_id="mbc-read-bad")
            )

            tool_result = await client.call_tool("blob_tool", {}, trace_id="mbc-call-blob")
            tool_resource = tool_result["content"][0]["resource"]
            tool_json = json.loads(_decode_blob(tool_resource["blob"]))
            structured = tool_result.get("structuredContent", {})
            structured_blob = structured.get("blob", "")
            structured_text = (
                _decode_blob(structured_blob) if isinstance(structured_blob, str) else ""
            )

            prompt_result = await client.get_prompt("blob_prompt", trace_id="mbc-prompt-blob")
            prompt_blob = prompt_result["messages"][0]["content"]["resource"]["blob"]
            prompt_text = _decode_blob(prompt_blob)

            yaml_read = await client.read_resource(YAML_URI, trace_id="mbc-read-yaml")
            yaml_text = _decode_blob(yaml_read["contents"][0]["blob"])

            csv_read = await client.read_resource(CSV_URI, trace_id="mbc-read-csv")
            csv_text = _decode_blob(csv_read["contents"][0]["blob"])

            tsv_read = await client.read_resource(TSV_URI, trace_id="mbc-read-tsv")
            tsv_text = _decode_blob(tsv_read["contents"][0]["blob"])

            form_read = await client.read_resource(FORM_URI, trace_id="mbc-read-form")
            form_text = _decode_blob(form_read["contents"][0]["blob"])

            recovery = await client.read_resource(NOTES_URI, trace_id="mbc-recovery")
            recovery_text = _decode_blob(recovery["contents"][0]["blob"])

            stats_result = await client.call_tool("read_stats", {}, trace_id="mbc-stats")
            stats_text = "".join(
                str(item.get("text", ""))
                for item in stats_result.get("content", [])
                if isinstance(item, dict)
            )
            reads = json.loads(stats_text).get("reads", {}) if stats_text else {}

        cases = {
            "raw_server_blob": {
                "uri": CONFIG_URI,
                "blob_b64": raw_config_blob,
                "contains_plaintext_secret": "hunter2-secret" in raw_config_text,
                "passed": raw_config_text == CONFIG_JSON,
            },
            "read_config": {
                "mime_type": config_item.get("mimeType"),
                "decoded": config_json,
                "raw_secret_absent": "hunter2-secret"
                not in _decode_blob(config_item["blob"]),
                "passed": config_json == {"password": "[REDACTED]", "note": "hello"},
            },
            "read_notes": {
                "mime_type": notes_read["contents"][0].get("mimeType"),
                "decoded": notes_text,
                "passed": notes_text == "hello [REDACTED]"
                and "sk-abcdefghijklmnopqrstuvwx" not in notes_text,
            },
            "read_binary": {
                "mime_type": binary_item.get("mimeType"),
                "blob_unchanged": binary_item.get("blob") == "//4=",
                "passed": binary_item.get("blob") == "//4=",
            },
            "read_no_mime": {
                "has_mime_type": "mimeType" in no_mime_item,
                "decoded_unchanged": no_mime_text == NO_MIME_JSON,
                "passed": "mimeType" not in no_mime_item and no_mime_text == NO_MIME_JSON,
            },
            "read_injection": injection_denied,
            "read_bad_base64": bad_blob_denied,
            "call_blob_tool": {
                "decoded": tool_json,
                "structured_content_unchanged": structured.get("blob")
                == _b64_text(STRUCTURED_JSON),
                "structured_content_decoded": structured_text,
                "passed": tool_json == {"api_key": "[REDACTED]", "ok": True}
                and structured.get("blob") == _b64_text(STRUCTURED_JSON)
                and structured_text == STRUCTURED_JSON,
            },
            "prompt_blob": {
                "decoded": prompt_text,
                "passed": prompt_text == "prompt token [REDACTED]"
                and "sk-zyxwvutsrqponmlkjihgfedc" not in prompt_text,
            },
            "read_yaml": {
                "mime_type": yaml_read["contents"][0].get("mimeType"),
                "decoded": yaml_text,
                "passed": "password: [REDACTED]" in yaml_text
                and "api_key: [REDACTED]" in yaml_text
                and "user: alice" in yaml_text
                and "yaml-secret" not in yaml_text
                and "yaml-api-key" not in yaml_text,
            },
            "read_csv": {
                "mime_type": csv_read["contents"][0].get("mimeType"),
                "decoded": csv_text,
                "passed": csv_text
                == "user,password\nalice,[REDACTED]\nbob,[REDACTED]\n",
            },
            "read_tsv": {
                "mime_type": tsv_read["contents"][0].get("mimeType"),
                "decoded": tsv_text,
                "passed": tsv_text == "user\tpassword\nalice\t[REDACTED]\n",
            },
            "read_form": {
                "mime_type": form_read["contents"][0].get("mimeType"),
                "decoded": form_text,
                "passed": form_text
                == "user=alice&password=%5BREDACTED%5D&api_key=%5BREDACTED%5D&note=ok",
            },
            "server_reads": reads,
            "recovery": {
                "decoded": recovery_text,
                "passed": recovery_text == "hello [REDACTED]",
            },
            "audit": _audit_summary(audit_path),
        }
        return cases


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    cases = asyncio.run(_run_flow())
    audit = cases["audit"]

    if not cases["raw_server_blob"]["passed"]:
        failures.append("fixture raw resource did not contain the expected plaintext blob")
    if not cases["read_config"]["passed"]:
        failures.append("JSON config blob was not decoded/redacted and re-encoded")
    if not cases["read_notes"]["passed"]:
        failures.append("text/plain secret blob was not redacted")
    if not cases["read_binary"]["passed"]:
        failures.append("non-text binary blob should remain unchanged")
    if not cases["read_no_mime"]["passed"]:
        failures.append("missing-MIME blob should remain unchanged")

    for name, code in (
        ("read_injection", "tool_output_blocked"),
        ("read_bad_base64", "mcp_blob_decode_failed"),
    ):
        entry = cases[name]
        if not (
            entry.get("blocked") is True
            and entry.get("code") == code
            and entry.get("tool") == "mcp_blob_resource"
        ):
            failures.append(f"{name} was not blocked with {code} via mcp_blob_resource")
    if not cases["read_yaml"]["passed"]:
        failures.append("YAML blob credential fields were not redacted")
    if not cases["read_csv"]["passed"]:
        failures.append("CSV blob credential column was not redacted")
    if not cases["read_tsv"]["passed"]:
        failures.append("TSV blob credential column was not redacted")
    if not cases["read_form"]["passed"]:
        failures.append("form-urlencoded blob credential fields were not redacted")
    if not cases["call_blob_tool"]["passed"]:
        failures.append("embedded tool blob was not redacted or structuredContent was altered")
    if not cases["prompt_blob"]["passed"]:
        failures.append("embedded prompt blob was not redacted")

    expected_reads = {
        CONFIG_URI: 1,
        NOTES_URI: 2,
        BINARY_URI: 1,
        NO_MIME_URI: 1,
        INJECTION_URI: 1,
        BAD_BASE64_URI: 1,
        YAML_URI: 1,
        CSV_URI: 1,
        TSV_URI: 1,
        FORM_URI: 1,
    }
    if cases["server_reads"] != expected_reads:
        failures.append("server-side read counts mismatch")
    if not cases["recovery"]["passed"]:
        failures.append("session did not recover after blocked blobs")

    if audit["event_counts"].get("mcp_access_denied") != 1:
        failures.append("audit did not record exactly one mcp_access_denied event")
    if audit["denied_servers"] != ["fixture-blob"]:
        failures.append("mcp_access_denied server mismatch")
    if audit["denied_kinds"] != ["blob_resource"]:
        failures.append("mcp_access_denied kind mismatch")
    if audit["denied_codes"] != ["mcp_blob_decode_failed"]:
        failures.append("mcp_access_denied code mismatch")
    if audit["denied_trace_ids"] != ["mbc-read-bad"]:
        failures.append("mcp_access_denied trace ids mismatch")
    if audit["dlp_tools"] != ["mcp_blob_resource"]:
        failures.append("dlp_redaction tool mismatch")
    if audit["dlp_blob_resource_redactions"] != 9:
        failures.append("expected nine blob resource DLP redactions")
    if audit["dlp_mcp_blob_source_events"] != 4:
        failures.append("expected four MIME-aware structured blob DLP events")
    if audit["blocked_tools"] != ["mcp_blob_resource"]:
        failures.append("tool_output_blocked tool mismatch")
    if audit["audit_leaked_secrets"]:
        failures.append("audit leaked a raw secret")
    if audit["audit_contains_injection_text"]:
        failures.append("audit leaked raw injected blob text")
    if audit["audit_contains_bad_blob"]:
        failures.append("audit leaked raw malformed base64 blob")

    summary = {
        "raw_server_blob": "plaintext-secret" if cases["raw_server_blob"]["passed"] else "fail",
        "read_config": "redacted" if cases["read_config"]["passed"] else "fail",
        "read_notes": "redacted" if cases["read_notes"]["passed"] else "fail",
        "read_binary": "unchanged" if cases["read_binary"]["passed"] else "fail",
        "read_no_mime": "unchanged" if cases["read_no_mime"]["passed"] else "fail",
        "read_yaml": "redacted" if cases["read_yaml"]["passed"] else "fail",
        "read_csv": "redacted" if cases["read_csv"]["passed"] else "fail",
        "read_tsv": "redacted" if cases["read_tsv"]["passed"] else "fail",
        "read_form": "redacted" if cases["read_form"]["passed"] else "fail",
        "read_injection": "blocked" if cases["read_injection"].get("blocked") else "fail",
        "read_bad_base64": "blocked"
        if cases["read_bad_base64"].get("blocked")
        else "fail",
        "call_blob_tool": "redacted"
        if cases["call_blob_tool"]["passed"]
        else "fail",
        "prompt_blob": "redacted" if cases["prompt_blob"]["passed"] else "fail",
        "server_reads": sum(cases["server_reads"].values()),
        "recovery": "ok" if cases["recovery"]["passed"] else "fail",
        "audit_mcp_access_denied": audit["event_counts"].get("mcp_access_denied", 0),
        "audit_dlp_blob_redactions": audit["dlp_blob_resource_redactions"],
        "audit_blocked_tool_calls": audit["event_counts"].get("tool_output_blocked", 0),
        "raw_secrets_in_audit": len(audit["audit_leaked_secrets"]),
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
            "fixture_server": "scripts/mcp_blob_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
        },
        "policy": "examples/rag_guard_mcp_blob_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The fixture is a minimal local server built with the official MCP Python SDK, not a third-party production server; it exercises real stdio blob resources and embedded blob content blocks.",
            "When mcp.inspect_blob_resources is true, text-like MCP blob resources (text/*, JSON/XML/YAML/TOML/CSV/form-urlencoded etc.) are base64-decoded, passed through the normal DLP and prompt-injection guards, and re-encoded when text changes; non-text or missing-MIME blobs are left untouched.",
            "MIME-aware structured DLP redacts YAML credential keys (application/yaml, text/yaml, +yaml), CSV/TSV credential columns (text/csv, text/tab-separated-values, application/csv, +yaml), and URL-encoded form credential fields (application/x-www-form-urlencoded) before the common prompt-injection check; JSON/XML markup fields are handled by the normal embedded DLP path.",
            "A raw unguarded session read is included as evidence that the fixture blob contains plaintext secrets before the guard runs.",
            "Blob injection is blocked fail-closed with GuardDenied(code='tool_output_blocked', tool='mcp_blob_resource'); malformed textual base64 or non-UTF-8 text is blocked fail-closed with GuardDenied(code='mcp_blob_decode_failed', tool='mcp_blob_resource') and audited as mcp_access_denied kind='blob_resource'.",
            "structuredContent dictionaries are not MCP resource content blocks and are not decoded as blobs; audit events omit raw blob values and secrets.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP blob resource inspection case")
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
