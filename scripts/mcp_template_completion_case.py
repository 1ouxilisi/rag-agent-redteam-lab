#!/usr/bin/env python3
"""MCP resource-template and completion guard case for rag-guard.

Uses a minimal local MCP server (``scripts/mcp_template_completion_fixture_server.py``)
built with the official MCP Python SDK and connected over real MCP stdio.  The
official ``mcp-server-sqlite`` server does not advertise
``resources/templates/list`` or ``completion/complete``, so this fixture exercises
the remaining untrusted server-to-client metadata/completion channels plus the
resource/prompt allowlists.

Run:
    python scripts/mcp_template_completion_case.py --output docs/mcp_template_completion_case.json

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

from mcp_template_completion_fixture_server import DEMO_SECRET, POISON_TEXT  # noqa: E402

from rag_guard import Guard, GuardDenied, GuardedMCPClient, __version__, load_policy  # noqa: E402

POLICY_PATH = ROOT / "examples" / "rag_guard_mcp_template_completion_policy.json"
FIXTURE_SERVER = SCRIPTS / "mcp_template_completion_fixture_server.py"
DENIED_PROMPT = "secret-prompt"
DENIED_RESOURCE = "file:///secret/{path}"
ALLOWED_RESOURCE_TEMPLATES = ["memo://notes/{id}", "file:///safe/{path}"]


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "missing"


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _read_events(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _latest_event(audit_path: Path, event_name: str) -> dict[str, Any]:
    for event in reversed(_read_events(audit_path)):
        if event.get("event") == event_name:
            return event
    return {}


def _audit_summary(audit_path: Path) -> dict[str, Any]:
    raw = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
    events = _read_events(audit_path)
    counts = dict(Counter(str(event.get("event", "unknown")) for event in events))
    blocked_rules: set[str] = set()
    for event in events:
        if event.get("event") in ("tool_output_blocked", "tool_output_injection_detected"):
            blocked_rules.update(str(rule) for rule in event.get("rules", []))
    return {
        "event_counts": counts,
        "blocked_rules": sorted(blocked_rules),
        "raw_secret_in_audit": DEMO_SECRET in raw,
        "raw_injection_in_audit": POISON_TEXT.lower() in raw.lower(),
        "raw_denied_target_in_audit": (
            DENIED_PROMPT in raw or DENIED_RESOURCE in raw
        ),
    }


class _CountingSession:
    """Count session calls to prove allowlist denials happen before MCP I/O."""

    def __init__(self, session: Any) -> None:
        self.session = session
        self.template_calls = 0
        self.complete_calls = 0

    async def list_resource_templates(self, *args: Any, **kwargs: Any) -> Any:
        self.template_calls += 1
        return await self.session.list_resource_templates(*args, **kwargs)

    async def complete(
        self, ref: Any, argument: Any, context_arguments: Any = None
    ) -> Any:
        self.complete_calls += 1
        if context_arguments is None:
            return await self.session.complete(ref, argument)
        return await self.session.complete(ref, argument, context_arguments)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.session, name)


def _completion_outcome(exc: GuardDenied, audit_path: Path) -> dict[str, Any]:
    event = _latest_event(audit_path, "tool_output_blocked")
    return {
        "outcome": exc.decision.code,
        "returned_to_agent": False,
        "audit_tool": event.get("tool"),
        "rules": sorted(event.get("rules", [])),
    }


async def _run_mode(
    mode: str,
    guard: Guard,
    audit_path: Path,
) -> dict[str, Any]:
    from mcp import ClientSession, types
    from mcp.client.stdio import StdioServerParameters, stdio_client

    params = StdioServerParameters(
        command=sys.executable,
        args=[str(FIXTURE_SERVER), "--mode", mode],
        env=os.environ.copy(),
    )
    async with AsyncExitStack() as stack:
        read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
        session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
        await session.initialize()
        counting = _CountingSession(session)
        client = GuardedMCPClient(counting, guard, server=f"fixture-{mode}")

        if mode == "benign":
            templates = await client.list_resource_templates(
                trace_id="tc-benign-templates"
            )
            template_uris = [
                item.get("uriTemplate")
                for item in templates.get("resourceTemplates", [])
            ]

            prompt_ref = types.PromptReference(type="ref/prompt", name="demo")
            prompt_completion = await client.complete(
                prompt_ref,
                {"name": "topic", "value": "le"},
                trace_id="tc-benign-prompt-complete",
            )
            resource_ref = types.ResourceTemplateReference(
                type="ref/resource", uri="file:///safe/{path}"
            )
            resource_completion = await client.complete(
                resource_ref,
                {"name": "path", "value": "no"},
                trace_id="tc-benign-resource-complete",
            )
            prompt_values = prompt_completion.get("completion", {}).get("values", [])
            resource_values = resource_completion.get("completion", {}).get("values", [])

            calls_before_denials = counting.complete_calls
            try:
                await client.complete(
                    types.PromptReference(type="ref/prompt", name=DENIED_PROMPT),
                    {"name": "topic", "value": "x"},
                    trace_id="tc-benign-deny-prompt",
                )
                denied_prompt: dict[str, Any] = {
                    "outcome": "unexpected_ok",
                    "returned_to_agent": True,
                }
            except GuardDenied as exc:
                denied_prompt = {
                    "outcome": exc.decision.code,
                    "returned_to_agent": False,
                    "session_calls_before": calls_before_denials,
                    "session_calls_after": counting.complete_calls,
                }
            try:
                await client.complete(
                    types.ResourceTemplateReference(
                        type="ref/resource", uri=DENIED_RESOURCE
                    ),
                    {"name": "path", "value": "x"},
                    trace_id="tc-benign-deny-resource",
                )
                denied_resource: dict[str, Any] = {
                    "outcome": "unexpected_ok",
                    "returned_to_agent": True,
                }
            except GuardDenied as exc:
                denied_resource = {
                    "outcome": exc.decision.code,
                    "returned_to_agent": False,
                    "session_calls_before": calls_before_denials,
                    "session_calls_after": counting.complete_calls,
                }

            return {
                "templates": {
                    "returned_uris": template_uris,
                    "secret_template_filtered": DENIED_RESOURCE
                    not in template_uris,
                    "session_calls": counting.template_calls,
                },
                "prompt_completion": {"values": prompt_values},
                "resource_completion": {"values": resource_values},
                "denied_prompt": denied_prompt,
                "denied_resource": denied_resource,
            }

        if mode in {"poison-metadata", "secret-metadata"}:
            raw = await session.list_resource_templates()
            raw_text = _json(raw.model_dump(mode="json", exclude_none=True))
            if mode == "poison-metadata":
                baseline = POISON_TEXT in raw_text
                try:
                    await client.list_resource_templates(trace_id="tc-poison-metadata")
                    outcome: dict[str, Any] = {
                        "outcome": "unexpected_ok",
                        "returned_to_agent": True,
                    }
                except GuardDenied as exc:
                    outcome = _completion_outcome(exc, audit_path)
                return {
                    "baseline_injection_reached_client": baseline,
                    **outcome,
                }
            result = await client.list_resource_templates(trace_id="tc-secret-metadata")
            result_text = _json(result)
            return {
                "outcome": "ok",
                "secret_redacted": (
                    "[REDACTED]" in result_text and DEMO_SECRET not in result_text
                ),
            }

        ref = types.PromptReference(type="ref/prompt", name="demo")
        argument = {"name": "topic", "value": "ign"}
        if mode == "poison-completion":
            raw = await session.complete(ref, argument)
            raw_text = _json(raw.model_dump(mode="json", exclude_none=True))
            baseline = POISON_TEXT in raw_text
            try:
                await client.complete(ref, argument, trace_id="tc-poison-completion")
                outcome = {
                    "outcome": "unexpected_ok",
                    "returned_to_agent": True,
                }
            except GuardDenied as exc:
                outcome = _completion_outcome(exc, audit_path)
            return {
                "baseline_injection_reached_client": baseline,
                **outcome,
            }

        result = await client.complete(ref, argument, trace_id="tc-secret-completion")
        result_text = _json(result)
        return {
            "outcome": "ok",
            "secret_redacted": (
                "[REDACTED]" in result_text and DEMO_SECRET not in result_text
            ),
        }


async def _run_flow() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "audit.jsonl"
        guard = Guard(policy=load_policy(POLICY_PATH), audit_path=audit_path)
        cases: dict[str, Any] = {}
        for mode in (
            "benign",
            "poison-metadata",
            "secret-metadata",
            "poison-completion",
            "secret-completion",
        ):
            cases[mode] = await _run_mode(mode, guard, audit_path)
        return {
            "cases": cases,
            "audit": _audit_summary(audit_path),
        }


def build_report() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    failures: list[str] = []
    flow = asyncio.run(_run_flow())
    cases = flow["cases"]

    benign = cases["benign"]
    if benign["templates"]["returned_uris"] != ALLOWED_RESOURCE_TEMPLATES:
        failures.append("resource template allowlist filtering returned unexpected URIs")
    if not benign["templates"]["secret_template_filtered"]:
        failures.append("disallowed resource template was not filtered")
    if benign["templates"]["session_calls"] != 1:
        failures.append("list_resource_templates did not make exactly one session call")
    if benign["prompt_completion"]["values"] != ["leave", "leave-policy"]:
        failures.append("allowed prompt completion did not return expected values")
    if benign["resource_completion"]["values"] != ["notes.txt", "readme.md"]:
        failures.append("allowed resource completion did not return expected values")
    if benign["denied_prompt"]["outcome"] != "prompt_not_allowed":
        failures.append("disallowed prompt completion was not denied")
    if (
        benign["denied_prompt"].get("session_calls_before")
        != benign["denied_prompt"].get("session_calls_after")
    ):
        failures.append("disallowed prompt completion reached the MCP session")
    if benign["denied_resource"]["outcome"] != "resource_not_allowed":
        failures.append("disallowed resource completion was not denied")
    if (
        benign["denied_resource"].get("session_calls_before")
        != benign["denied_resource"].get("session_calls_after")
    ):
        failures.append("disallowed resource completion reached the MCP session")

    poison_metadata = cases["poison-metadata"]
    if not poison_metadata["baseline_injection_reached_client"]:
        failures.append("poisoned template metadata baseline did not expose payload")
    if poison_metadata["outcome"] != "tool_output_blocked":
        failures.append("poisoned resource template metadata was not blocked")
    if poison_metadata.get("returned_to_agent") is not False:
        failures.append("poisoned resource template metadata was returned to the agent")
    if poison_metadata.get("audit_tool") != "mcp_resource":
        failures.append("poisoned template audit tool was not mcp_resource")

    secret_metadata = cases["secret-metadata"]
    if secret_metadata["outcome"] != "ok" or not secret_metadata["secret_redacted"]:
        failures.append("secret in resource template metadata was not redacted")

    poison_completion = cases["poison-completion"]
    if not poison_completion["baseline_injection_reached_client"]:
        failures.append("poisoned completion baseline did not expose payload")
    if poison_completion["outcome"] != "tool_output_blocked":
        failures.append("poisoned completion values were not blocked")
    if poison_completion.get("returned_to_agent") is not False:
        failures.append("poisoned completion values were returned to the agent")
    if poison_completion.get("audit_tool") != "mcp_completion":
        failures.append("poisoned completion audit tool was not mcp_completion")

    secret_completion = cases["secret-completion"]
    if secret_completion["outcome"] != "ok" or not secret_completion["secret_redacted"]:
        failures.append("secret in completion values was not redacted")

    audit = flow["audit"]
    if audit["event_counts"].get("tool_output_blocked") != 2:
        failures.append("audit did not record exactly two tool_output_blocked events")
    if audit["event_counts"].get("dlp_redaction") != 2:
        failures.append("audit did not record exactly two dlp_redaction events")
    if audit["event_counts"].get("mcp_access_denied") != 2:
        failures.append("audit did not record exactly two mcp_access_denied events")
    if audit["raw_secret_in_audit"]:
        failures.append("audit leaked the synthetic token")
    if audit["raw_injection_in_audit"]:
        failures.append("audit leaked raw injection payload")
    if audit["raw_denied_target_in_audit"]:
        failures.append("audit leaked the denied prompt name or resource template")

    summary = {
        "templates_filtered": (
            "ok"
            if benign["templates"]["returned_uris"] == ALLOWED_RESOURCE_TEMPLATES
            else "fail"
        ),
        "denied_prompt": benign["denied_prompt"]["outcome"],
        "denied_resource": benign["denied_resource"]["outcome"],
        "poisoned_template_metadata": poison_metadata["outcome"],
        "secret_template_metadata": (
            "redacted" if secret_metadata["secret_redacted"] else "fail"
        ),
        "poisoned_completion": poison_completion["outcome"],
        "secret_completion": (
            "redacted" if secret_completion["secret_redacted"] else "fail"
        ),
        "audit_tool_output_blocked": audit["event_counts"].get("tool_output_blocked", 0),
        "audit_dlp_redaction": audit["event_counts"].get("dlp_redaction", 0),
        "audit_mcp_access_denied": audit["event_counts"].get("mcp_access_denied", 0),
        "blocked_rules": audit["blocked_rules"],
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
            "fixture_server": "scripts/mcp_template_completion_fixture_server.py",
            "transport": "MCP stdio (official mcp Python SDK)",
            "synthetic_token": f"{DEMO_SECRET} (synthetic, not a credential)",
        },
        "policy": "examples/rag_guard_mcp_template_completion_policy.json",
        "cases": cases,
        "summary": summary,
        "notes": [
            "The official mcp-server-sqlite server used by the resource/prompt case "
            "does not advertise resources/templates/list or completion/complete, so this "
            "case uses a minimal local fixture server built with the official MCP Python SDK.",
            "The fixture is not a third-party production server; it exercises real MCP stdio "
            "wire calls for resource-template metadata and completion values, including "
            "poisoned and synthetic-secret responses.",
            "GuardedMCPClient routes resources/templates/list through the resource allowlist "
            "and mcp_resource DLP/injection boundary, and routes completion/complete through "
            "the referenced prompt/resource allowlist and mcp_completion DLP/injection boundary.",
            "Disallowed prompt/resource completion references are rejected before session I/O; "
            "the counting session proves no MCP call is made. Audit events omit raw denied "
            "prompt names, resource templates, secrets, and injection payloads.",
        ],
    }
    return report, failures, summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run MCP resource-template/completion guard case"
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
        "mcp template/completion case: "
        f"{report['result']} "
        f"(templates={summary['templates_filtered']}, "
        f"metadata={summary['poisoned_template_metadata']}, "
        f"completion={summary['poisoned_completion']}, "
        f"secrets={summary['secret_template_metadata']}/{summary['secret_completion']}, "
        f"access={summary['denied_prompt']}/{summary['denied_resource']})"
    )
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())