"""Command line interface for rag-guard."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .audit import (
    AuditLogError,
    build_audit_export,
    export_audit_csv,
    filter_audit_events,
    list_audit_files,
    read_audit_events,
    verify_audit_chain,
)
from .compliance import assess_compliance, evidence_template, render_compliance_markdown
from .dlp import Redactor
from .guard import Guard, GuardDenied
from .policy import DEFAULT_POLICY_DICT, PolicyError, load_policy
from .scanner import ScanResult, results_to_sarif, scan_paths, scan_text, summarize_results
from .alerts import OUTBOX_STATUSES

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_BLOCKED = 2


def _read_policy(path: str | None):
    try:
        return load_policy(path)
    except PolicyError as exc:
        print(f"rag-guard: policy error: {exc}", file=sys.stderr)
        return None


def _scan_stdin(policy) -> ScanResult:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        data = buffer.read()
    else:
        data = sys.stdin.read().encode("utf-8", "replace")
    text = data.decode("utf-8", "replace")
    return scan_text(text, doc_id="<stdin>", policy=policy)


def _format_text(results: list[ScanResult]) -> str:
    summary = summarize_results(results)
    lines = [
        "rag-guard scan: "
        f"{summary['files']} file(s), {summary['blocked_files']} blocked, {summary['findings']} finding(s) "
        f"(high={summary['by_severity']['high']}, medium={summary['by_severity']['medium']}, low={summary['by_severity']['low']})"
    ]
    for result in results:
        state = "BLOCKED" if result.blocked else ("FINDINGS" if result.findings else "CLEAN")
        lines.append(f"{state} {result.doc_id}")
        for finding in result.findings:
            lines.append(
                f"  {result.doc_id}:{finding.line}:{finding.column} "
                f"[{finding.severity.upper()}] {finding.rule} {finding.message}"
            )
            if finding.excerpt:
                lines.append(f"    {finding.excerpt}")
    return "\n".join(lines)


def _write_output(text: str, output: str | None) -> None:
    if not output or output == "-":
        print(text)
        return
    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    print(f"rag-guard: wrote {output}")


def _cmd_scan(args: argparse.Namespace) -> int:
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    results: list[ScanResult] = []
    file_paths: list[str] = []
    for raw in args.paths:
        if raw == "-":
            results.append(_scan_stdin(policy))
        else:
            file_paths.append(raw)
    if file_paths:
        try:
            results.extend(scan_paths(file_paths, policy=policy))
        except (FileNotFoundError, OSError) as exc:
            print(f"rag-guard: scan error: {exc}", file=sys.stderr)
            return EXIT_ERROR

    if args.format == "json":
        payload = {
            "tool": "rag-guard",
            "version": __version__,
            "summary": summarize_results(results),
            "results": [result.to_dict() for result in results],
        }
        rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(results_to_sarif(results, version=__version__), ensure_ascii=False, indent=2)
    else:
        rendered = _format_text(results)
    _write_output(rendered, args.output)

    blocked = any(result.blocked for result in results)
    if blocked and not args.no_fail:
        return EXIT_BLOCKED
    return EXIT_OK


def _cmd_check_tool(args: argparse.Namespace) -> int:
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    try:
        parsed_args = json.loads(args.args_json)
    except json.JSONDecodeError as exc:
        print(f"rag-guard: invalid --args-json: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not isinstance(parsed_args, dict):
        print("rag-guard: --args-json must be a JSON object", file=sys.stderr)
        return EXIT_ERROR
    guard = Guard(
        policy=policy,
        audit_path=args.audit_log,
        base_dir=args.base_dir,
        audit_chain=bool(getattr(args, "audit_chain", False)),
    )
    decision = guard.check_tool_call(args.tool, parsed_args, trace_id=args.trace_id)
    print(json.dumps(decision.to_dict(), ensure_ascii=False, indent=2))
    return EXIT_OK if decision.allowed else EXIT_BLOCKED


def _cmd_redact(args: argparse.Namespace) -> int:
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    if args.text is not None and args.file is not None:
        print("rag-guard: use either --text or --file, not both", file=sys.stderr)
        return EXIT_ERROR
    try:
        if args.text is not None:
            text = args.text
        elif args.file is not None:
            text = Path(args.file).read_text(encoding="utf-8")
        else:
            text = sys.stdin.read()
    except OSError as exc:
        print(f"rag-guard: cannot read input: {exc}", file=sys.stderr)
        return EXIT_ERROR
    redactor = Redactor(
        label=policy.redaction_label,
        extra_patterns=policy.extra_dlp_patterns,
        extra_sensitive_keys=policy.extra_sensitive_keys,
    )
    if args.structured_json:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            print(f"rag-guard: invalid JSON input: {exc}", file=sys.stderr)
            return EXIT_ERROR
        redacted, count = redactor.redact_obj(parsed)
        if args.json:
            print(json.dumps({"redacted": redacted, "count": count}, ensure_ascii=False))
        else:
            print(json.dumps(redacted, ensure_ascii=False, indent=2))
        return EXIT_OK
    redacted, count = redactor.redact_text(text)
    if args.json:
        print(json.dumps({"redacted": redacted, "count": count}, ensure_ascii=False))
    else:
        sys.stdout.write(redacted)
        if not redacted.endswith("\n"):
            sys.stdout.write("\n")
    return EXIT_OK


def _cmd_init_policy(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(f"rag-guard: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_ERROR
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(DEFAULT_POLICY_DICT, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"rag-guard: wrote default policy to {target}")
    return EXIT_OK


def _cmd_check_input(args: argparse.Namespace) -> int:
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    if args.text is not None and args.file is not None:
        print("rag-guard: use either --text or --file, not both", file=sys.stderr)
        return EXIT_ERROR
    try:
        if args.text is not None:
            text = args.text
        elif args.file is not None:
            text = Path(args.file).read_text(encoding="utf-8")
        else:
            text = sys.stdin.read()
    except OSError as exc:
        print(f"rag-guard: cannot read input: {exc}", file=sys.stderr)
        return EXIT_ERROR
    guard = Guard(
        policy=policy,
        audit_path=args.audit_log,
        base_dir=args.base_dir,
        audit_chain=bool(getattr(args, "audit_chain", False)),
    )
    result = guard.scan_input(text, source=args.source, trace_id=args.trace_id)
    payload = {
        "allowed": not (result.blocked and policy.input.block_injection),
        "blocked": result.blocked,
        "source": args.source,
        "findings": [finding.to_dict() for finding in result.findings],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return EXIT_BLOCKED if payload["blocked"] and policy.input.block_injection else EXIT_OK


def _cmd_check_manifest(args: argparse.Namespace) -> int:
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    server = args.server.strip() if isinstance(args.server, str) else ""
    if not server:
        print("rag-guard: --server must be a non-empty string", file=sys.stderr)
        return EXIT_ERROR
    if args.pin is not None and re.fullmatch(r"[0-9a-f]{64}", args.pin) is None:
        print(
            "rag-guard: --pin must be a lowercase 64-character sha256 hex digest",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.file and args.file != "-":
        try:
            text = Path(args.file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"rag-guard: cannot read manifest: {exc}", file=sys.stderr)
            return EXIT_ERROR
    else:
        text = sys.stdin.read()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        print(f"rag-guard: invalid manifest JSON: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list):
        tools = parsed["tools"]
    elif isinstance(parsed, list):
        tools = parsed
    else:
        print(
            "rag-guard: manifest must be a JSON array of tools or an object with a 'tools' array",
            file=sys.stderr,
        )
        return EXIT_ERROR

    if args.pin is not None:
        pins = dict(policy.tool_manifest.pinned_sha256)
        pins[server] = args.pin
        policy = replace(
            policy,
            tool_manifest=replace(
                policy.tool_manifest, pinned_sha256=tuple(sorted(pins.items()))
            ),
        )
    expected_pin = dict(policy.tool_manifest.pinned_sha256).get(server)
    guard = Guard(
        policy=policy,
        audit_path=args.audit_log,
        base_dir=args.base_dir,
        audit_chain=bool(getattr(args, "audit_chain", False)),
    )
    manifest_sha256 = guard.tool_manifest_fingerprint(tools)
    denied = None
    scan_result = None
    try:
        scan_result = guard.enforce_tool_manifest(
            tools, server=server, trace_id=args.trace_id
        )
    except GuardDenied as exc:
        denied = exc.decision

    if scan_result is None:
        inspect_guard = Guard(policy=policy, base_dir=args.base_dir)
        inspected = inspect_guard.scan_tool_manifest(
            tools, server=server, trace_id=args.trace_id
        )
        findings = [finding.to_dict() for finding in inspected.findings]
        scan_blocked = inspected.blocked
    else:
        findings = [finding.to_dict() for finding in scan_result.findings]
        scan_blocked = scan_result.blocked

    payload: dict[str, Any] = {
        "allowed": denied is None,
        "blocked": denied is not None,
        "scan_blocked": scan_blocked,
        "server": server,
        "manifest_sha256": manifest_sha256,
        "tool_count": len(tools),
        "pin_configured": expected_pin is not None,
        "pin_match": None if expected_pin is None else expected_pin == manifest_sha256,
        "findings": findings,
    }
    if expected_pin is not None:
        payload["pinned_sha256"] = expected_pin
    if denied is not None:
        payload["code"] = denied.code
        payload["reason"] = denied.reason
        payload["trace_id"] = denied.trace_id
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return EXIT_OK if denied is None else EXIT_BLOCKED


def _cmd_audit_export(args: argparse.Namespace) -> int:
    filters = {
        "event": args.event or None,
        "decision": args.decision,
        "trace_id": args.trace_id,
        "since": args.since,
        "until": args.until,
        "include_rotated": not args.current_only,
    }
    filters = {key: value for key, value in filters.items() if value not in (None, [], False)}
    try:
        files = list_audit_files(args.log, include_rotated=not args.current_only)
        if not files:
            print(f"rag-guard: audit error: audit log not found: {args.log}", file=sys.stderr)
            return EXIT_ERROR
        events = read_audit_events(
            args.log,
            include_rotated=not args.current_only,
            strict=not args.skip_invalid,
        )
        selected = filter_audit_events(
            events,
            event=args.event,
            decision=args.decision,
            trace_id=args.trace_id,
            since=args.since,
            until=args.until,
        )
    except (AuditLogError, OSError, ValueError) as exc:
        print(f"rag-guard: audit error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.format == "json":
        payload = build_audit_export(selected, filters=filters)
        rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    else:
        rendered = export_audit_csv(selected, sanitize_formulas=not args.raw_cells).rstrip("\n")
    _write_output(rendered, args.output)
    return EXIT_OK


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    try:
        report = verify_audit_chain(args.log, include_rotated=not args.current_only)
    except (AuditLogError, OSError) as exc:
        print(f"rag-guard: audit error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif report["ok"]:
        print(
            f"rag-guard audit verify: OK — {report['records']} record(s), "
            f"{report['chained']} chained (seq {report['first_seq']}..{report['last_seq']}), "
            f"{len(report['files'])} file(s)"
        )
    else:
        print(
            f"rag-guard audit verify: FAILED — {len(report['errors'])} problem(s) "
            f"across {report['records']} record(s)"
        )
        for item in report["errors"]:
            where = f"{item.get('file', '?')}:{item.get('line', '?')} " if item.get("line") else ""
            detail = ""
            if "expected_seq" in item:
                detail = f" (expected seq {item['expected_seq']}, got {item['actual_seq']})"
            print(f"  {where}{item['reason']}{detail}")
    return EXIT_OK if report["ok"] else EXIT_BLOCKED


def _cmd_compliance(args: argparse.Namespace) -> int:
    if getattr(args, "print_template", False):
        rendered = json.dumps(evidence_template(), ensure_ascii=False, indent=2)
        _write_output(rendered, args.output)
        return EXIT_OK
    policy = _read_policy(args.policy)
    if policy is None:
        return EXIT_ERROR
    evidence = None
    if args.evidence:
        try:
            evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"rag-guard: cannot read evidence: {exc}", file=sys.stderr)
            return EXIT_ERROR
    try:
        report = assess_compliance(
            policy,
            profile=args.profile,
            audit_path=args.audit_log,
            include_rotated=not args.current_only,
            evidence=evidence,
            policy_path=args.policy,
        )
    except ValueError as exc:
        print(f"rag-guard: compliance error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    else:
        rendered = render_compliance_markdown(report).rstrip("\n")
    _write_output(rendered, args.output)
    if args.fail_on_gap and report["summary"]["gap_controls"]:
        print(
            f"rag-guard compliance: {report['summary']['gap_controls']} control(s) not_satisfied/unverified",
            file=sys.stderr,
        )
        return EXIT_BLOCKED
    return EXIT_OK


def _cmd_console(args: argparse.Namespace) -> int:
    from .cluster import ClusterState
    from .console import ManagementConsole, serve_console

    guard = Guard(policy=args.policy, audit_path=args.audit_log, audit_chain=getattr(args, "audit_chain", False))
    cluster = None
    if getattr(args, "cluster_state", None):
        cluster = ClusterState(
            args.cluster_state,
            node_id=getattr(args, "cluster_node_id", None),
            default_ttl=getattr(args, "cluster_ttl", 15.0),
        )
    try:
        console = ManagementConsole(
            guard,
            audit_log=args.audit_log,
            token=args.token,
            rbac=getattr(args, "rbac", None),
            cluster=cluster,
            cluster_leader_name=getattr(args, "cluster_leader_name", "default"),
            cluster_ttl=getattr(args, "cluster_ttl", 15.0),
        )
    except (ValueError, OSError) as exc:
        print(f"rag-guard: console error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    server = serve_console(console, host=args.host, port=args.port)
    host, port = server.server_address[:2]
    print(f"rag-guard console: http://{host}:{port}/_rag_guard", flush=True)
    if args.token:
        print("console token: enabled (send X-Console-Token or Authorization: Bearer)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return EXIT_OK


def _cmd_siem_forward(args: argparse.Namespace) -> int:
    from .siem import (
        CallbackTransport,
        HTTPTransport,
        SIEMError,
        SiemForwarder,
        SyslogTransport,
    )

    try:
        headers = {}
        for raw in args.http_header or []:
            name, sep, value = raw.partition(":")
            if not sep:
                print(f"rag-guard: siem error: invalid --http-header {raw!r} (expected NAME:VALUE)", file=sys.stderr)
                return EXIT_ERROR
            headers[name.strip()] = value.strip()
        if args.dry_run:
            def _emit(batch):
                for line in batch:
                    print(line)
                return len(batch)

            transport = CallbackTransport(_emit)
            checkpoint = None
        elif args.http_url:
            transport = HTTPTransport(args.http_url, headers=headers, timeout=args.timeout, mode=args.http_mode)
            checkpoint = args.checkpoint
        elif args.syslog_host:
            transport = SyslogTransport(
                args.syslog_host,
                args.syslog_port,
                protocol=args.syslog_protocol,
                timeout=args.timeout,
            )
            checkpoint = args.checkpoint
        else:
            print("rag-guard: siem error: one of --dry-run, --http-url or --syslog-host is required", file=sys.stderr)
            return EXIT_ERROR
        forwarder = SiemForwarder(
            args.audit_log,
            transport=transport,
            fmt=args.format,
            checkpoint=checkpoint,
            batch_size=args.batch_size,
            max_events=args.max_events,
            retries=args.retries,
        )
        summary = forwarder.forward_once()
    except (SIEMError, ValueError, OSError) as exc:
        print(f"rag-guard: siem error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    stream = sys.stderr if args.dry_run else sys.stdout
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True), file=stream)
    if not summary.get("ok"):
        return EXIT_ERROR
    return EXIT_OK


def _cmd_cluster_status(args: argparse.Namespace) -> int:
    from .cluster import ClusterState

    try:
        state = ClusterState(args.state, node_id=args.node_id, default_ttl=args.ttl)
        if args.register:
            state.register_node(
                endpoint=args.endpoint or "",
                version=args.node_version or "",
                ttl=args.ttl,
            )
        pruned = state.prune_stale() if args.prune else 0
        snapshot = state.snapshot(leader_name=args.leader_name)
        snapshot["pruned"] = pruned
    except Exception as exc:  # CLI boundary: ClusterError, sqlite3.Error, ValueError, OSError
        print(f"rag-guard: cluster error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK


def _cmd_cluster_leader(args: argparse.Namespace) -> int:
    from .cluster import ClusterState

    try:
        state = ClusterState(
            args.state,
            node_id=args.node_id,
            default_ttl=args.ttl,
        )
        if args.leader_command == "acquire":
            ok = state.acquire_leader(args.name, ttl=args.ttl)
        elif args.leader_command == "renew":
            ok = state.renew_leader(args.name, ttl=args.ttl)
        else:
            ok = state.step_down(args.name)
        leader = state.get_leader(args.name)
        payload = {
            "action": args.leader_command,
            "node_id": state.node_id,
            "name": args.name,
            "ok": bool(ok),
            "leader": leader,
        }
    except Exception as exc:  # CLI boundary: ClusterError, sqlite3.Error, ValueError, OSError
        print(f"rag-guard: cluster leader error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    return EXIT_OK if ok else EXIT_BLOCKED


def _cmd_rbac_init(args: argparse.Namespace) -> int:
    from .rbac import DEFAULT_RBAC_DICT

    target = Path(args.output)
    if target.exists() and not args.force:
        print(f"rag-guard: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_ERROR
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(DEFAULT_RBAC_DICT, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"rag-guard: wrote default RBAC policy to {target}")
    return EXIT_OK


def _cmd_rbac_check(args: argparse.Namespace) -> int:
    from .rbac import RBACError, load_rbac_policy

    try:
        policy = load_rbac_policy(args.policy)
    except (RBACError, OSError) as exc:
        print(f"rag-guard: rbac error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    groups = list(args.group or [])
    if args.permission:
        result = policy.authorize(args.subject, groups, args.permission)
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            verdict = "allowed" if result["allowed"] else "denied"
            print(f"{result['subject'] or '<anonymous>'}: {verdict} {args.permission} (reason={result['reason']})")
        return EXIT_OK if result["allowed"] else EXIT_BLOCKED
    roles = policy.roles_for(args.subject, groups)
    payload = {
        "subject": (args.subject or "").strip() or None,
        "groups": groups,
        "roles": list(roles),
        "permissions": sorted(policy.permissions_for(args.subject, groups)),
    }
    if args.format == "json":
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"{payload['subject'] or '<anonymous>'}: roles={','.join(roles) or '-'} permissions={','.join(payload['permissions']) or '-'}")
    return EXIT_OK


def _load_single_event(args: argparse.Namespace) -> dict[str, Any]:
    if args.event_json and args.event_file:
        raise ValueError("--event-json and --event-file cannot be used together")
    if args.event_file:
        return json.loads(Path(args.event_file).read_text(encoding="utf-8"))
    if args.event_json:
        return json.loads(args.event_json)
    raise ValueError("provide --event-json or --event-file")


def _add_retry_tuning_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--retry-max-delay",
        type=float,
        default=None,
        help="maximum exponential backoff delay in seconds; Retry-After is also capped",
    )
    parser.add_argument(
        "--retry-jitter",
        type=float,
        default=0.0,
        help="random jitter factor from 0 to 1 applied to each retry delay",
    )


def _add_cluster_leader_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cluster-state", help="shared SQLite cluster state path")
    parser.add_argument("--cluster-node-id", help="stable node id for leader lease")
    parser.add_argument("--leader-name", default="alert-dispatch", help="alert dispatch leader lease name")
    parser.add_argument("--leader-ttl", type=float, default=15.0, help="leader lease TTL in seconds")


def _build_cluster(args: argparse.Namespace):
    path = getattr(args, "cluster_state", None)
    if not path:
        return None
    from .cluster import ClusterState

    return ClusterState(
        path,
        node_id=getattr(args, "cluster_node_id", None),
        default_ttl=getattr(args, "leader_ttl", 15.0),
    )


def _build_alert_sink(args: argparse.Namespace):
    from .alerts import WebhookSink

    if not args.webhook_url:
        if getattr(args, "send", False):
            raise ValueError("--send requires --webhook-url")
        return None
    return WebhookSink(
        args.webhook_url,
        secret=args.secret,
        timeout=args.timeout,
        retries=args.retries,
        retry_max_delay=getattr(args, "retry_max_delay", None),
        retry_jitter=getattr(args, "retry_jitter", 0.0),
    )


def _cmd_alerts_outbox(args: argparse.Namespace) -> int:
    from .alerts import AlertError, AlertOutbox

    try:
        outbox = AlertOutbox(
            args.path,
            max_attempts=args.max_attempts,
            retry_backoff=args.retry_backoff,
            retry_max_delay=getattr(args, "retry_max_delay", None),
            retry_jitter=getattr(args, "retry_jitter", 0.0),
        )
        if args.outbox_command == "list":
            records = outbox.list_records(args.status, args.limit)
            payload = {
                "ok": True,
                "path": str(args.path),
                "status": args.status,
                "count": len(records),
                "stats": outbox.summary(),
                "records": records,
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        if args.outbox_command == "stats":
            summary = outbox.summary()
            if args.prometheus:
                print(outbox.prometheus_metrics())
            else:
                payload = {
                    "ok": True,
                    "path": str(args.path),
                    "stats": summary,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        if args.outbox_command == "inspect":
            record = outbox.get(args.alert_id)
            payload = {
                "ok": True,
                "path": str(args.path),
                "record": record,
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        if args.outbox_command == "export":
            records = outbox.export_records(
                status=args.status,
                since=args.since,
                until=args.until,
                time_field=args.time_field,
                limit=args.limit,
            )
            if args.format == "jsonl":
                for record in records:
                    print(json.dumps(record, ensure_ascii=False, sort_keys=True))
            else:
                payload = {
                    "ok": True,
                    "path": str(args.path),
                    "count": len(records),
                    "records": records,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        if args.outbox_command == "retry":
            if args.dry_run:
                records = outbox.due_records(
                    limit=args.limit,
                    include_dead=args.include_dead,
                    due_only=args.due_only,
                )
                payload = {
                    "ok": True,
                    "dry_run": True,
                    "path": str(args.path),
                    "due_only": args.due_only,
                    "include_dead": args.include_dead,
                    "count": len(records),
                    "records": records,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
                return EXIT_OK

            sink = _build_alert_sink(args)
            if sink is None:
                raise ValueError("outbox retry requires --webhook-url")
            cluster = _build_cluster(args)
            result = outbox.retry(
                [sink],
                limit=args.limit,
                due_only=args.due_only,
                include_dead=args.include_dead,
                cluster=cluster,
                leader_name=args.leader_name,
                leader_ttl=args.leader_ttl,
            )
            payload = {
                "ok": result["failed"] == 0,
                "path": str(args.path),
                "stats": outbox.summary(),
                "result": result,
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK if result["failed"] == 0 else EXIT_ERROR

        if args.outbox_command == "purge":
            if not args.yes:
                raise ValueError("purge requires --yes to confirm deletion")
            removed = outbox.purge(
                status=args.status,
                older_than_seconds=args.older_than_seconds,
                allow_pending=args.allow_pending,
            )
            payload = {
                "ok": True,
                "path": str(args.path),
                "removed": removed,
                "stats": outbox.summary(),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        if args.outbox_command == "prune":
            if not args.yes:
                raise ValueError("prune requires --yes to confirm deletion")
            removed = outbox.prune_retention(
                delivered_older_than_seconds=args.delivered_older_than_seconds,
                dead_older_than_seconds=args.dead_older_than_seconds,
            )
            payload = {
                "ok": True,
                "path": str(args.path),
                "removed": removed,
                "stats": outbox.summary(),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        raise ValueError(f"unknown outbox command: {args.outbox_command}")
    except (AlertError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"rag-guard: alerts outbox error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _cmd_alerts(args: argparse.Namespace) -> int:
    from .alerts import (
        AlertError,
        AlertManager,
        default_alert_policy,
        load_alert_policy,
    )

    try:
        if args.alerts_command == "outbox":
            return _cmd_alerts_outbox(args)

        if args.alerts_command == "init":
            policy = default_alert_policy()
            path = Path(args.output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(policy.to_dict(), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"wrote {path} ({len(policy.rules)} rules)")
            return EXIT_OK

        if args.alerts_command == "check":
            policy = load_alert_policy(args.policy)
            payload = {
                "ok": True,
                "rules": len(policy.rules),
                "enabled_rules": len(policy.enabled_rules()),
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            return EXIT_OK

        policy = load_alert_policy(args.policy)
        sink = _build_alert_sink(args)
        sinks = [sink] if sink is not None else []

        if args.alerts_command == "test":
            event = _load_single_event(args)
            cluster = _build_cluster(args)
            manager = AlertManager(
                policy,
                sinks=sinks,
                cluster=cluster,
                leader_name=args.leader_name,
                leader_ttl=args.leader_ttl,
            )
            results = manager.process_event(event)
            alerts = [result.alert for result in results if result.alert is not None]
            deliveries = [
                delivery
                for result in results
                for delivery in result.deliveries
            ]
            payload = {
                "event": event,
                "alerts": alerts,
                "delivered": sum(1 for item in deliveries if item.get("ok")),
                "failed": sum(1 for item in deliveries if not item.get("ok")),
                "errors": [result.error for result in results if result.error],
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
            if payload["failed"] or payload["errors"]:
                return EXIT_ERROR
            return EXIT_OK

        events = read_audit_events(args.audit_log, strict=True)
        if args.since_seq > 0:
            events = [event for event in events if int(event.get("seq", 0) or 0) > args.since_seq]
        if args.limit > 0:
            events = events[: args.limit]

        state_path = None if args.dry_run else args.state
        outbox_path = None if args.dry_run else args.outbox
        cluster = _build_cluster(args)
        manager = AlertManager(
            policy,
            sinks=sinks,
            state_path=state_path,
            outbox_path=outbox_path,
            outbox_max_attempts=args.outbox_max_attempts,
            outbox_retry_backoff=args.outbox_retry_backoff,
            outbox_retry_max_delay=getattr(args, "retry_max_delay", None),
            outbox_retry_jitter=getattr(args, "retry_jitter", 0.0),
            cluster=cluster,
            leader_name=args.leader_name,
            leader_ttl=args.leader_ttl,
        )
        stats = {
            "events": 0,
            "matched": 0,
            "alerts": 0,
            "delivered": 0,
            "failed": 0,
            "suppressed": 0,
            "skipped_leader": 0,
        }
        emitted: list[dict[str, Any]] = []
        for event in events:
            stats["events"] += 1
            try:
                results = manager.process_event(event)
            except AlertError:
                # State persistence or policy failure; continue scanning so
                # later events can still be evaluated.
                stats["failed"] += 1
                continue
            for result in results:
                if result.matched:
                    stats["matched"] += 1
                if result.suppressed:
                    stats["suppressed"] += 1
                if result.skipped:
                    stats["skipped_leader"] += 1
                if result.alert is None:
                    continue
                stats["alerts"] += 1
                for delivery in result.deliveries:
                    if delivery.get("ok"):
                        stats["delivered"] += 1
                    else:
                        stats["failed"] += 1
                if result.error:
                    stats["failed"] += 1
                if args.show_alerts:
                    emitted.append(result.alert)

        if manager.outbox is not None:
            stats["outbox"] = manager.outbox.stats()
        payload = {
            "ok": stats["failed"] == 0,
            "dry_run": args.dry_run,
            "state": str(state_path) if state_path else None,
            "outbox": str(outbox_path) if outbox_path else None,
            "stats": stats,
        }
        if args.show_alerts:
            payload["alerts"] = emitted
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        if stats["failed"]:
            return EXIT_ERROR
        if args.fail_on_alert and stats["alerts"]:
            return EXIT_BLOCKED
        return EXIT_OK
    except (AlertError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"rag-guard: alerts error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rag-guard",
        description="Production guardrails for RAG/Agent: ingest injection scanner, tool-call policy, output DLP, audit log.",
    )
    parser.add_argument("--version", action="version", version=f"rag-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="scan files/directories for prompt injection and exfiltration payloads")
    scan_p.add_argument("paths", nargs="+", help="files/directories, or '-' for stdin")
    scan_p.add_argument("--policy", help="policy JSON path (default: built-in strict policy)")
    scan_p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan_p.add_argument("--output", "-o", help="write report to file instead of stdout")
    scan_p.add_argument("--no-fail", action="store_true", help="always exit 0 even when documents are blocked")
    scan_p.set_defaults(func=_cmd_scan)

    tool_p = sub.add_parser("check-tool", help="evaluate one tool call against a policy")
    tool_p.add_argument("--tool", required=True)
    tool_p.add_argument("--args-json", default="{}")
    tool_p.add_argument("--policy", help="policy JSON path")
    tool_p.add_argument("--trace-id")
    tool_p.add_argument("--audit-log", help="append JSONL audit events to this file")
    tool_p.add_argument("--base-dir", help="base directory for relative path arguments (default: cwd)")
    tool_p.add_argument(
        "--audit-chain",
        action="store_true",
        help="write tamper-evident audit records (seq/prev_hash/hash)",
    )
    tool_p.set_defaults(func=_cmd_check_tool)

    redact_p = sub.add_parser("redact", help="redact API keys/tokens from text")
    redact_p.add_argument("--text")
    redact_p.add_argument("--file")
    redact_p.add_argument("--policy", help="policy JSON path for custom redaction label/patterns")
    redact_p.add_argument("--json", action="store_true", help="output JSON with replacement count")
    redact_p.add_argument(
        "--structured-json",
        action="store_true",
        help="parse input as JSON and redact credential-named object fields as well as secret values",
    )
    redact_p.set_defaults(func=_cmd_redact)

    input_p = sub.add_parser("check-input", help="scan user/model input before tool execution")
    input_p.add_argument("--text")
    input_p.add_argument("--file")
    input_p.add_argument("--source", default="user_input")
    input_p.add_argument("--policy", help="policy JSON path")
    input_p.add_argument("--trace-id")
    input_p.add_argument("--audit-log", help="append JSONL audit events to this file")
    input_p.add_argument("--base-dir", help="base directory for policy-relative paths")
    input_p.add_argument(
        "--audit-chain",
        action="store_true",
        help="write tamper-evident audit records (seq/prev_hash/hash)",
    )
    input_p.set_defaults(func=_cmd_check_input)

    manifest_p = sub.add_parser(
        "check-manifest",
        help="scan a tools/list JSON manifest and verify its pinned fingerprint",
    )
    manifest_p.add_argument("--file", help="manifest JSON file ('-' or omitted = stdin)")
    manifest_p.add_argument("--server", default="mcp", help="server id used for pin lookup and audit")
    manifest_p.add_argument("--pin", help="expected lowercase 64-char sha256 fingerprint")
    manifest_p.add_argument("--policy", help="policy JSON path")
    manifest_p.add_argument("--trace-id")
    manifest_p.add_argument("--audit-log", help="append JSONL audit events to this file")
    manifest_p.add_argument("--base-dir", help="base directory for policy-relative paths")
    manifest_p.add_argument(
        "--audit-chain",
        action="store_true",
        help="write tamper-evident audit records (seq/prev_hash/hash)",
    )
    manifest_p.set_defaults(func=_cmd_check_manifest)

    audit_p = sub.add_parser("audit", help="export or verify JSONL audit logs")
    audit_sub = audit_p.add_subparsers(dest="audit_command", required=True)

    export_p = audit_sub.add_parser("export", help="export audit events as CSV or JSON")
    export_p.add_argument("--log", required=True, help="audit JSONL path (rotated .N backups included)")
    export_p.add_argument("--format", choices=["csv", "json"], default="csv")
    export_p.add_argument("--event", action="append", help="event name filter (repeatable or comma-separated)")
    export_p.add_argument("--decision", help="filter by decision/outcome value")
    export_p.add_argument("--trace-id", help="filter by trace_id")
    export_p.add_argument("--since", help="inclusive ISO time lower bound (date-only = 00:00 UTC)")
    export_p.add_argument("--until", help="inclusive ISO time upper bound (date-only = end of that UTC day)")
    export_p.add_argument("--current-only", action="store_true", help="exclude rotated .1/.2/... backups")
    export_p.add_argument("--skip-invalid", action="store_true", help="skip malformed JSON lines instead of failing")
    export_p.add_argument(
        "--raw-cells",
        action="store_true",
        help="do not prefix spreadsheet formula characters in CSV string cells",
    )
    export_p.add_argument("--output", "-o", help="write export to file instead of stdout")
    export_p.set_defaults(func=_cmd_audit_export)

    verify_p = audit_sub.add_parser("verify", help="verify the audit hash chain for tampering")
    verify_p.add_argument("--log", required=True, help="audit JSONL path (rotated .N backups included)")
    verify_p.add_argument("--current-only", action="store_true", help="exclude rotated .1/.2/... backups")
    verify_p.add_argument("--json", action="store_true", help="print the full verification report as JSON")
    verify_p.set_defaults(func=_cmd_audit_verify)

    compliance_p = sub.add_parser(
        "compliance",
        help="generate a Dengbao 2.0 Level 3 product-side compliance mapping report",
    )
    compliance_p.add_argument("--profile", choices=["dengbao2-l3"], default="dengbao2-l3")
    compliance_p.add_argument("--policy", help="policy JSON path (default: built-in policy)")
    compliance_p.add_argument("--audit-log", help="audit JSONL path to verify and summarize as evidence")
    compliance_p.add_argument("--evidence", help="JSON file with operator-filled assessment metadata")
    compliance_p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    compliance_p.add_argument("--current-only", action="store_true", help="exclude rotated .1/.2/... audit backups")
    compliance_p.add_argument(
        "--print-template",
        action="store_true",
        help="print the evidence JSON template to fill and exit",
    )
    compliance_p.add_argument(
        "--fail-on-gap",
        action="store_true",
        help="exit 2 when any control is not_satisfied or unverified",
    )
    compliance_p.add_argument("--output", "-o", help="write report to file instead of stdout")
    compliance_p.set_defaults(func=_cmd_compliance)

    init_p = sub.add_parser("init-policy", help="write a default policy JSON template")
    init_p.add_argument("output", nargs="?", default="rag_guard_policy.json")
    init_p.add_argument("--force", action="store_true")
    init_p.set_defaults(func=_cmd_init_policy)

    console_p = sub.add_parser("console", help="serve the lightweight management console")
    console_p.add_argument("--host", default="127.0.0.1")
    console_p.add_argument("--port", type=int, default=8787)
    console_p.add_argument("--policy", help="policy JSON path (default: built-in strict policy)")
    console_p.add_argument("--audit-log", help="audit JSONL path to display and verify")
    console_p.add_argument("--token", help="require this shared token (X-Console-Token / Bearer)")
    console_p.add_argument("--audit-chain", action="store_true", help="enable hash chaining for audit events")
    console_p.add_argument("--rbac", help="RBAC policy JSON path; enables per-endpoint role checks from SSO identity headers")
    console_p.add_argument("--cluster-state", help="shared SQLite cluster state path for node/leader status")
    console_p.add_argument("--cluster-node-id", help="this console node's cluster id (default: generated)")
    console_p.add_argument("--cluster-leader-name", default="default", help="leader lease name to display")
    console_p.add_argument("--cluster-ttl", type=float, default=15.0, help="cluster heartbeat/lease TTL in seconds")
    console_p.set_defaults(func=_cmd_console)

    siem_p = sub.add_parser("siem", help="forward audit logs to third-party SIEM / log pipelines")
    siem_sub = siem_p.add_subparsers(dest="siem_command", required=True)
    siem_forward = siem_sub.add_parser("forward", help="incrementally forward new audit events")
    siem_forward.add_argument("--audit-log", required=True, help="audit JSONL path")
    siem_forward.add_argument("--format", choices=["cef", "leef", "syslog", "json"], default="cef")
    siem_forward.add_argument("--checkpoint", help="checkpoint JSON path (default: in-memory, start at 0)")
    siem_forward.add_argument("--http-url", help="POST batches to this webhook/HTTP collector URL")
    siem_forward.add_argument("--http-header", action="append", metavar="NAME:VALUE", help="extra HTTP header (repeatable)")
    siem_forward.add_argument("--http-mode", choices=["ndjson", "json_array", "splunk_hec"], default="ndjson")
    siem_forward.add_argument("--syslog-host", help="send RFC 5424 messages to this syslog host")
    siem_forward.add_argument("--syslog-port", type=int, default=514)
    siem_forward.add_argument("--syslog-protocol", choices=["udp", "tcp"], default="udp")
    siem_forward.add_argument("--timeout", type=float, default=5.0)
    siem_forward.add_argument("--batch-size", type=int, default=100)
    siem_forward.add_argument("--max-events", type=int, default=0, help="process at most N events this run (0 = all)")
    siem_forward.add_argument("--retries", type=int, default=0)
    siem_forward.add_argument("--dry-run", action="store_true", help="print formatted events to stdout without sending")
    siem_forward.set_defaults(func=_cmd_siem_forward)

    cluster_p = sub.add_parser("cluster", help="inspect cluster / HA coordination state")
    cluster_sub = cluster_p.add_subparsers(dest="cluster_command", required=True)
    cluster_status = cluster_sub.add_parser("status", help="show nodes, quorum and leader")
    cluster_status.add_argument("--state", required=True, help="SQLite cluster state path")
    cluster_status.add_argument("--node-id")
    cluster_status.add_argument("--register", action="store_true", help="register/heartbeat this node before reading state")
    cluster_status.add_argument("--endpoint", default="")
    cluster_status.add_argument("--node-version", default="")
    cluster_status.add_argument("--ttl", type=float, default=15.0)
    cluster_status.add_argument("--leader-name", default="default", help="leader lease name to inspect")
    cluster_status.add_argument("--prune", action="store_true", help="prune stale nodes and expired nonces")
    cluster_status.set_defaults(func=_cmd_cluster_status)

    for leader_action, help_text in (
        ("acquire", "acquire or renew a leader lease"),
        ("renew", "renew an existing leader lease"),
        ("step-down", "release this node's leader lease"),
    ):
        leader_p = cluster_sub.add_parser(leader_action, help=help_text)
        leader_p.add_argument("--state", required=True, help="SQLite cluster state path")
        leader_p.add_argument("--node-id", required=True, help="this node's stable cluster id")
        leader_p.add_argument("--name", default="default", help="lease name")
        leader_p.add_argument("--ttl", type=float, default=15.0, help="lease TTL in seconds")
        leader_p.set_defaults(func=_cmd_cluster_leader, leader_command=leader_action)

    rbac_p = sub.add_parser("rbac", help="manage and evaluate RBAC policies")
    rbac_sub = rbac_p.add_subparsers(dest="rbac_command", required=True)
    rbac_init = rbac_sub.add_parser("init", help="write a default RBAC policy template")
    rbac_init.add_argument("output", nargs="?", default="rag_guard_rbac.json")
    rbac_init.add_argument("--force", action="store_true")
    rbac_init.set_defaults(func=_cmd_rbac_init)
    rbac_check = rbac_sub.add_parser("check", help="resolve roles or check one permission for a subject")
    rbac_check.add_argument("--policy", required=True, help="RBAC policy JSON path")
    rbac_check.add_argument("--subject", default="", help="authenticated subject/user name")
    rbac_check.add_argument("--group", action="append", default=[], help="group membership (repeatable)")
    rbac_check.add_argument("--permission", help="permission to check, e.g. audit:read; omit to list roles/permissions")
    rbac_check.add_argument("--format", choices=["json", "text"], default="json")
    rbac_check.set_defaults(func=_cmd_rbac_check)

    alerts_p = sub.add_parser("alerts", help="evaluate audit events and deliver signed alert webhooks")
    alerts_sub = alerts_p.add_subparsers(dest="alerts_command", required=True)

    alerts_init = alerts_sub.add_parser("init", help="write a default alert policy")
    alerts_init.add_argument("output", nargs="?", default="rag_guard_alerts.json")
    alerts_init.set_defaults(func=_cmd_alerts)

    alerts_check = alerts_sub.add_parser("check", help="validate an alert policy")
    alerts_check.add_argument("--policy", required=True)
    alerts_check.set_defaults(func=_cmd_alerts)

    alerts_test = alerts_sub.add_parser("test", help="evaluate one event and optionally deliver it")
    alerts_test.add_argument("--policy", required=True)
    alerts_test.add_argument("--event-json")
    alerts_test.add_argument("--event-file")
    alerts_test.add_argument("--webhook-url")
    alerts_test.add_argument("--secret")
    alerts_test.add_argument("--timeout", type=float, default=5.0)
    alerts_test.add_argument("--retries", type=int, default=2)
    _add_retry_tuning_args(alerts_test)
    _add_cluster_leader_args(alerts_test)
    alerts_test.add_argument("--send", action="store_true", help="require and use --webhook-url")
    alerts_test.set_defaults(func=_cmd_alerts)

    alerts_scan = alerts_sub.add_parser("scan", help="scan audit JSONL and deliver threshold alerts")
    alerts_scan.add_argument("--audit-log", required=True)
    alerts_scan.add_argument("--policy", required=True)
    alerts_scan.add_argument("--state", default="rag_guard_alerts_state.json")
    alerts_scan.add_argument("--since-seq", type=int, default=0)
    alerts_scan.add_argument("--limit", type=int, default=0)
    alerts_scan.add_argument("--webhook-url")
    alerts_scan.add_argument("--secret")
    alerts_scan.add_argument("--timeout", type=float, default=5.0)
    alerts_scan.add_argument("--retries", type=int, default=2)
    alerts_scan.add_argument("--dry-run", action="store_true", help="evaluate without state writes or delivery")
    alerts_scan.add_argument("--show-alerts", action="store_true", help="include emitted alerts in JSON output")
    alerts_scan.add_argument("--fail-on-alert", action="store_true", help="exit blocked when any alert is emitted")
    alerts_scan.add_argument("--outbox", default="rag_guard_alerts_outbox.json", help="persist failed alerts to this outbox file")
    alerts_scan.add_argument("--outbox-max-attempts", type=int, default=5, help="maximum attempts before dead-lettering")
    alerts_scan.add_argument("--outbox-retry-backoff", type=float, default=30.0, help="initial exponential backoff in seconds")
    _add_retry_tuning_args(alerts_scan)
    _add_cluster_leader_args(alerts_scan)
    alerts_scan.set_defaults(func=_cmd_alerts)

    alerts_outbox = alerts_sub.add_parser("outbox", help="inspect, retry, export and purge durable failed alerts")
    alerts_outbox_sub = alerts_outbox.add_subparsers(dest="outbox_command", required=True)

    outbox_list = alerts_outbox_sub.add_parser("list", help="list outbox records")
    outbox_list.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_list.add_argument("--status", choices=sorted(OUTBOX_STATUSES), default=None)
    outbox_list.add_argument("--limit", type=int, default=100)
    outbox_list.add_argument("--max-attempts", type=int, default=5)
    outbox_list.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_list)
    outbox_list.set_defaults(func=_cmd_alerts)

    outbox_stats = alerts_outbox_sub.add_parser("stats", help="show outbox backlog and retry statistics")
    outbox_stats.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_stats.add_argument("--prometheus", action="store_true", help="emit Prometheus text metrics")
    outbox_stats.add_argument("--max-attempts", type=int, default=5)
    outbox_stats.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_stats)
    outbox_stats.set_defaults(func=_cmd_alerts)

    outbox_inspect = alerts_outbox_sub.add_parser("inspect", help="show one outbox record")
    outbox_inspect.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_inspect.add_argument("--alert-id", required=True)
    outbox_inspect.add_argument("--max-attempts", type=int, default=5)
    outbox_inspect.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_inspect)
    outbox_inspect.set_defaults(func=_cmd_alerts)

    outbox_export = alerts_outbox_sub.add_parser("export", help="export filtered outbox records")
    outbox_export.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_export.add_argument("--status", choices=sorted(OUTBOX_STATUSES), default=None)
    outbox_export.add_argument("--since", default=None, help="ISO-8601 or epoch seconds")
    outbox_export.add_argument("--until", default=None, help="ISO-8601 or epoch seconds")
    outbox_export.add_argument(
        "--time-field",
        choices=("created_at", "updated_at", "delivered_at", "next_attempt_at"),
        default="updated_at",
    )
    outbox_export.add_argument("--limit", type=int, default=1000)
    outbox_export.add_argument("--format", choices=("json", "jsonl"), default="json")
    outbox_export.add_argument("--max-attempts", type=int, default=5)
    outbox_export.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_export)
    outbox_export.set_defaults(func=_cmd_alerts)

    outbox_retry = alerts_outbox_sub.add_parser("retry", help="retry due pending or dead-lettered alerts")
    outbox_retry.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_retry.add_argument("--webhook-url")
    outbox_retry.add_argument("--secret")
    outbox_retry.add_argument("--timeout", type=float, default=5.0)
    outbox_retry.add_argument("--retries", type=int, default=2)
    outbox_retry.add_argument("--limit", type=int, default=100)
    outbox_retry.add_argument("--max-attempts", type=int, default=5)
    outbox_retry.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_retry)
    _add_cluster_leader_args(outbox_retry)
    outbox_retry.add_argument("--due-only", action="store_true", default=True)
    outbox_retry.add_argument("--all", dest="due_only", action="store_false", help="ignore next-attempt time")
    outbox_retry.add_argument("--include-dead", action="store_true", help="also retry dead-lettered records")
    outbox_retry.add_argument("--dry-run", action="store_true", help="show candidates without sending")
    outbox_retry.set_defaults(func=_cmd_alerts)

    outbox_purge = alerts_outbox_sub.add_parser("purge", help="remove delivered, dead or pending records")
    outbox_purge.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_purge.add_argument("--status", choices=["all", *sorted(OUTBOX_STATUSES)], default="delivered")
    outbox_purge.add_argument("--older-than-seconds", type=float, default=None)
    outbox_purge.add_argument("--allow-pending", action="store_true", help="allow deleting pending records")
    outbox_purge.add_argument("--yes", action="store_true", help="confirm deletion")
    outbox_purge.add_argument("--max-attempts", type=int, default=5)
    outbox_purge.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_purge)
    outbox_purge.set_defaults(func=_cmd_alerts)

    outbox_prune = alerts_outbox_sub.add_parser("prune", help="apply delivered/dead retention windows")
    outbox_prune.add_argument("--path", default="rag_guard_alerts_outbox.json")
    outbox_prune.add_argument("--delivered-older-than-seconds", type=float, default=None)
    outbox_prune.add_argument("--dead-older-than-seconds", type=float, default=None)
    outbox_prune.add_argument("--yes", action="store_true", help="confirm deletion")
    outbox_prune.add_argument("--max-attempts", type=int, default=5)
    outbox_prune.add_argument("--retry-backoff", type=float, default=30.0)
    _add_retry_tuning_args(outbox_prune)
    outbox_prune.set_defaults(func=_cmd_alerts)

    ver_p = sub.add_parser("version", help="print version")
    ver_p.set_defaults(func=lambda _args: (print(f"rag-guard {__version__}") or EXIT_OK))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func: Any = args.func
    return int(func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())