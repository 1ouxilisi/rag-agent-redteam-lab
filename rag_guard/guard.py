"""Runtime tool-call guard: default-deny path/URL allowlists plus output DLP and audit logs."""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qsl, unquote, urlsplit

from .audit import AuditLogger
from .dlp import Redactor
from .metrics import GuardMetrics, MetricsRegistry
from .policy import GuardPolicy, ToolPolicy, default_policy, load_policy
from .scanner import ScanResult, scan_text


def _iter_text_leaves(value: Any) -> list[str]:
    """Collect string keys/values from a tool result without recursing into cycles."""
    texts: list[str] = []
    stack: list[Any] = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            texts.append(item)
            continue
        if isinstance(item, Mapping):
            marker = id(item)
            if marker in seen:
                continue
            seen.add(marker)
            items = list(item.items())
            for key, child in reversed(items):
                stack.append(child)
                if isinstance(key, str):
                    stack.append(key)
            continue
        if isinstance(item, (list, tuple, set, frozenset)):
            marker = id(item)
            if marker in seen:
                continue
            seen.add(marker)
            stack.extend(reversed(list(item)))
    return texts


def _iter_manifest_fields(value: Any) -> tuple[list[str], list[str]]:
    """Split manifest strings into prose fields and other metadata.

    Concatenating all ``description``/``title`` values lets the scanner catch an
    instruction split across a tool description and a schema property description,
    while the remaining keys/values are still scanned for single-field payloads.
    """
    prose: list[str] = []
    other: list[str] = []
    stack: list[Any] = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            other.append(item)
            continue
        if isinstance(item, Mapping):
            marker = id(item)
            if marker in seen:
                continue
            seen.add(marker)
            items = list(item.items())
            for key, child in reversed(items):
                if isinstance(key, str):
                    other.append(key)
                if key in ("description", "title") and isinstance(child, str):
                    prose.append(child)
                    continue
                stack.append(child)
            continue
        if isinstance(item, (list, tuple, set, frozenset)):
            marker = id(item)
            if marker in seen:
                continue
            seen.add(marker)
            stack.extend(reversed(list(item)))
    return prose, other


def _manifest_to_plain(tools: Any) -> Any:
    """Convert pydantic MCP tool models to JSON-like data without importing the SDK."""

    def dump_one(item: Any) -> Any:
        dumper = getattr(item, "model_dump", None)
        if callable(dumper):
            try:
                return dumper(mode="json", exclude_none=True)
            except TypeError:
                return dumper()
        return item

    dumped = dump_one(tools)
    if isinstance(dumped, (list, tuple)):
        return [dump_one(item) for item in dumped]
    return dumped


def _canonical_manifest_items(tools: Any) -> list[str]:
    """Return deterministic JSON encodings of manifest tools, sorted by name then body."""
    plain = _manifest_to_plain(tools)
    if isinstance(plain, Mapping) and isinstance(plain.get("tools"), list):
        plain = plain["tools"]
    if isinstance(plain, Mapping):
        plain = [plain]
    if not isinstance(plain, (list, tuple)):
        plain = [plain]
    encoded_items: list[tuple[str, str]] = []
    for item in plain:
        encoded = json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        name = ""
        if isinstance(item, Mapping) and isinstance(item.get("name"), str):
            name = item["name"]
        encoded_items.append((name, encoded))
    encoded_items.sort()
    return [encoded for _, encoded in encoded_items]


def tool_manifest_fingerprint(tools: Any) -> str:
    """Stable SHA-256 fingerprint for a normalized tool list.

    Key order and tool order are ignored, so the digest changes only when tool
    metadata (name, description, schema, annotations, ...) actually changes.
    """
    canonical = "[" + ",".join(_canonical_manifest_items(tools)) + "]"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class GuardDenied(Exception):
    """Raised by ``enforce_tool_call`` / ``execute`` when a tool call is denied."""

    def __init__(self, decision: "GuardDecision") -> None:
        self.decision = decision
        super().__init__(f"{decision.tool}: {decision.code} ({decision.reason})")


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    code: str
    reason: str
    tool: str
    trace_id: str
    sanitized_args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "tool": self.tool,
            "trace_id": self.trace_id,
            "sanitized_args": self.sanitized_args,
        }


class Guard:
    """Production guard used by an agent runtime and/or HTTP middleware.

    ``Guard`` is stateless apart from the redactor and audit logger; it is safe to share
    across threads (audit writes are locked).
    """

    def __init__(
        self,
        policy: GuardPolicy | str | Path | None = None,
        *,
        audit_path: str | Path | None = None,
        base_dir: str | Path | None = None,
        audit_max_bytes: int | None = 10_000_000,
        audit_backup_count: int = 3,
        audit_failure_policy: str = "drop",
        audit_on_error: Callable[[OSError], None] | None = None,
        audit_chain: bool = False,
        metrics: GuardMetrics | MetricsRegistry | None = None,
    ) -> None:
        if isinstance(policy, (str, Path)):
            policy = load_policy(policy)
        elif policy is None:
            policy = default_policy(base_dir=base_dir)
        self.policy = policy
        self.base_dir = Path(base_dir).resolve() if base_dir is not None else self.policy.base_dir
        self.audit = AuditLogger(
            audit_path,
            max_bytes=audit_max_bytes,
            backup_count=audit_backup_count,
            failure_policy=audit_failure_policy,
            on_error=audit_on_error,
            hash_chain=audit_chain,
        )
        self._audit_metrics_enabled = audit_path is not None or policy.audit_log_allowed
        # URL egress secret blocking is a policy check, not an output-DLP feature:
        # build the probe even when dlp.enabled is false so block_secret_in_url cannot
        # be silently bypassed.  ``_redactor`` remains the output-DLP switch.
        self._secret_probe = Redactor(
            label=self.policy.redaction_label,
            extra_patterns=self.policy.extra_dlp_patterns,
            extra_sensitive_keys=self.policy.extra_sensitive_keys,
        )
        self._redactor = self._secret_probe if self.policy.dlp_enabled else None
        if isinstance(metrics, MetricsRegistry):
            self.metrics = GuardMetrics(metrics)
        else:
            self.metrics = metrics or GuardMetrics()

    def log_event(self, event: Mapping[str, Any]) -> None:
        self.audit.log(event)
        if not self._audit_metrics_enabled:
            return
        event_name = str(event.get("event", "unknown"))
        outcome = str(event.get("decision", event.get("outcome", "unknown")))
        self.metrics.audit_event(event=event_name, outcome=outcome)

    def scan_document(self, text: str, doc_id: str = "<memory>") -> ScanResult:
        started = time.perf_counter()
        result = scan_text(text, doc_id=doc_id, policy=self.policy)
        duration = time.perf_counter() - started
        self.metrics.scan(
            source="document",
            result="block" if result.blocked else ("flag" if result.findings else "clean"),
            rule=",".join(sorted({f.rule for f in result.findings})),
            duration_seconds=duration,
        )
        return result

    def scan_input(
        self,
        text: str,
        *,
        source: str = "user_input",
        trace_id: str | None = None,
    ) -> ScanResult:
        """Scan user/model input before it reaches tool execution or retrieval."""
        if not self.policy.input.scan_injection:
            encoded = text.encode("utf-8")
            return ScanResult(
                doc_id=source,
                blocked=False,
                findings=(),
                bytes=len(encoded),
                sha256=hashlib.sha256(encoded).hexdigest(),
            )
        started = time.perf_counter()
        result = scan_text(text, doc_id=source, policy=self.policy)
        duration = time.perf_counter() - started
        blocked = result.blocked and self.policy.input.block_injection
        self.metrics.scan(
            source=source,
            result="block" if blocked else ("flag" if result.findings else "clean"),
            rule=",".join(sorted({f.rule for f in result.findings})),
            duration_seconds=duration,
        )
        if blocked:
            self.log_event(
                {
                    "event": "input_blocked",
                    "trace_id": trace_id or uuid.uuid4().hex,
                    "source": source,
                    "count": len(result.findings),
                    "rules": sorted({f.rule for f in result.findings}),
                    "action": "block",
                }
            )
        return result

    def enforce_input(
        self,
        text: str,
        *,
        source: str = "user_input",
        trace_id: str | None = None,
    ) -> ScanResult:
        """Raise ``GuardDenied`` when input reaches the configured block threshold."""
        result = self.scan_input(text, source=source, trace_id=trace_id)
        if result.blocked and self.policy.input.block_injection:
            rules = sorted({f.rule for f in result.findings})
            raise GuardDenied(
                GuardDecision(
                    allowed=False,
                    code="input_blocked",
                    reason=f"prompt injection indicators in input: {', '.join(rules)}",
                    tool=source,
                    trace_id=trace_id or uuid.uuid4().hex,
                )
            )
        return result

    def scan_tool_manifest(
        self,
        tools: Any,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> ScanResult:
        """Scan untrusted tool metadata (e.g. MCP ``tools/list``) before registration.

        Tool names, descriptions and schema annotations are prompt input as well: a
        malicious server can hide instructions there before any tool is called.  The
        scanner runs on all string keys/values (including pydantic ``model_dump``
        output) with the same deobfuscation and ``scan.block_severity`` threshold.
        """
        plain = _manifest_to_plain(tools)
        prose, other = _iter_manifest_fields(plain)
        groups = [group for group in ("\n".join(prose), "\n".join(other)) if group]
        joined = "\n".join(groups)
        encoded = joined.encode("utf-8", "replace")
        doc_id = f"tool_manifest:{server}"
        digest = hashlib.sha256(encoded).hexdigest()
        policy = self.policy.tool_manifest
        if not groups or not policy.scan_injection:
            return ScanResult(doc_id=doc_id, blocked=False, findings=(), bytes=len(encoded), sha256=digest)
        started = time.perf_counter()
        if len(encoded) <= self.policy.scan.max_bytes:
            scans = [scan_text(group, doc_id=doc_id, policy=self.policy) for group in groups]
        else:
            scans = [scan_text(text, doc_id=doc_id, policy=self.policy) for text in prose + other]
        findings = tuple(finding for scan in scans for finding in scan.findings)
        blocked = any(scan.blocked for scan in scans)
        rules = sorted({finding.rule for finding in findings})
        self.metrics.scan(
            source="tool_manifest",
            result=(
                "block"
                if blocked and policy.block_injection
                else ("flag" if findings else "clean")
            ),
            rule=",".join(rules),
            duration_seconds=time.perf_counter() - started,
        )
        trace = trace_id or uuid.uuid4().hex
        if blocked:
            event_name = "tool_manifest_blocked" if policy.block_injection else "tool_manifest_injection_detected"
            self.log_event(
                {
                    "event": event_name,
                    "trace_id": trace,
                    "server": server,
                    "count": len(findings),
                    "rules": rules,
                    "action": "block" if policy.block_injection else "flag",
                }
            )
        return ScanResult(
            doc_id=doc_id,
            blocked=blocked,
            findings=findings,
            bytes=len(encoded),
            sha256=digest,
        )

    def enforce_tool_manifest(
        self,
        tools: Any,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> ScanResult:
        """Raise ``GuardDenied(tool_manifest_blocked)`` for poisoned tool metadata."""
        trace = trace_id or uuid.uuid4().hex
        result = self.scan_tool_manifest(tools, server=server, trace_id=trace)
        policy = self.policy.tool_manifest
        if result.blocked and policy.block_injection:
            rules = sorted({finding.rule for finding in result.findings})
            raise GuardDenied(
                GuardDecision(
                    allowed=False,
                    code="tool_manifest_blocked",
                    reason=f"prompt injection indicators in tool manifest: {', '.join(rules)}",
                    tool=server,
                    trace_id=trace,
                )
            )
        expected = dict(policy.pinned_sha256).get(server)
        if expected is not None:
            actual = self.tool_manifest_fingerprint(tools)
            if actual != expected:
                action = "block" if policy.block_changes else "flag"
                self.log_event(
                    {
                        "event": "tool_manifest_changed",
                        "trace_id": trace,
                        "server": server,
                        "expected_sha256": expected,
                        "actual_sha256": actual,
                        "action": action,
                    }
                )
                self.metrics.scan(
                    source="tool_manifest",
                    result=action,
                    rule="manifest_sha256_mismatch",
                    duration_seconds=0.0,
                )
                if policy.block_changes:
                    raise GuardDenied(
                        GuardDecision(
                            allowed=False,
                            code="tool_manifest_changed",
                            reason=f"tool manifest digest changed for server '{server}'",
                            tool=server,
                            trace_id=trace,
                        )
                    )
        return result

    def tool_manifest_fingerprint(self, tools: Any) -> str:
        """Return the stable SHA-256 fingerprint used for manifest pinning."""
        return tool_manifest_fingerprint(tools)

    def _redact_obj(self, value: Any) -> tuple[Any, int]:
        if self._redactor is None:
            return value, 0
        return self._redactor.redact_obj(value)

    def _decision(
        self,
        *,
        allowed: bool,
        code: str,
        reason: str,
        tool: str,
        trace_id: str,
        execution_args: Mapping[str, Any] | None = None,
        audit_args: Mapping[str, Any] | None = None,
    ) -> GuardDecision:
        raw_args = dict(audit_args if audit_args is not None else (execution_args or {}))
        # Audit records and denied-call arguments are always secret-redacted, even when
        # output DLP is disabled (``dlp.enabled=false`` only turns off model/tool output DLP).
        redacted_args, _ = self._secret_probe.redact_obj(raw_args)
        if not isinstance(redacted_args, dict):
            redacted_args = {"value": redacted_args}
        if allowed:
            decision = GuardDecision(
                allowed=True,
                code=code,
                reason=reason,
                tool=tool,
                trace_id=trace_id,
                sanitized_args=dict(execution_args or {}),
            )
        else:
            decision = GuardDecision(
                allowed=False,
                code=code,
                reason=reason,
                tool=tool,
                trace_id=trace_id,
                sanitized_args=redacted_args,
            )
        if not allowed or self.policy.audit_log_allowed:
            self.log_event(
                {
                    "event": "tool_call",
                    "trace_id": trace_id,
                    "tool": tool,
                    "decision": "allow" if allowed else "deny",
                    "code": code,
                    "reason": reason,
                    "args": redacted_args,
                }
            )
        return decision

    def check_tool_call(self, tool: str, args: Mapping[str, Any] | None, trace_id: str | None = None) -> GuardDecision:
        trace = trace_id or uuid.uuid4().hex
        started = time.perf_counter()
        if not isinstance(tool, str) or not tool:
            decision = self._decision(
                allowed=False,
                code="invalid_tool",
                reason="tool name must be a non-empty string",
                tool=str(tool),
                trace_id=trace,
                audit_args={"args": str(args)[:500]},
            )
            self._record_tool_metric(decision, started)
            return decision
        if args is None:
            arg_map: dict[str, Any] = {}
        elif isinstance(args, Mapping):
            arg_map = dict(args)
        else:
            decision = self._decision(
                allowed=False,
                code="invalid_args",
                reason="tool args must be an object",
                tool=tool,
                trace_id=trace,
                audit_args={"args": str(args)[:500]},
            )
            self._record_tool_metric(decision, started)
            return decision

        rule = self.policy.tools.get(tool)
        if rule is None:
            decision = self._decision(
                allowed=False,
                code="unknown_tool",
                reason=f"tool {tool!r} is not in the policy allowlist (default deny)",
                tool=tool,
                trace_id=trace,
                audit_args=arg_map,
            )
            self._record_tool_metric(decision, started)
            return decision

        if rule.kind == "safe":
            decision = self._decision(
                allowed=True,
                code="ok",
                reason="safe tool allowed by policy",
                tool=tool,
                trace_id=trace,
                execution_args=arg_map,
            )
            self._record_tool_metric(decision, started)
            return decision

        if rule.kind == "path":
            decision = self._check_path(tool, rule, arg_map, trace)
        elif rule.kind == "http":
            decision = self._check_http(tool, rule, arg_map, trace)
        else:
            decision = self._decision(
                allowed=False,
                code="invalid_policy",
                reason=f"unsupported tool kind {rule.kind!r}",
                tool=tool,
                trace_id=trace,
                audit_args=arg_map,
            )
        self._record_tool_metric(decision, started)
        return decision

    def _record_tool_metric(self, decision: GuardDecision, started: float) -> None:
        self.metrics.tool_call(
            tool=decision.tool,
            decision="allow" if decision.allowed else "deny",
            code=decision.code,
            duration_seconds=time.perf_counter() - started,
        )

    def _check_path(self, tool: str, rule: ToolPolicy, args: dict[str, Any], trace_id: str) -> GuardDecision:
        raw_path = args.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._decision(
                allowed=False,
                code="invalid_args",
                reason="path must be a non-empty string",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )
        if "\x00" in raw_path:
            return self._decision(
                allowed=False,
                code="invalid_path",
                reason="path contains a NUL byte",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )
        try:
            candidate = Path(raw_path).expanduser()
            if not candidate.is_absolute():
                candidate = self.base_dir / candidate
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            return self._decision(
                allowed=False,
                code="invalid_path",
                reason=f"path could not be resolved: {exc}",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )
        if not rule.allowed_roots:
            return self._decision(
                allowed=False,
                code="path_not_allowed",
                reason="no allowed_roots configured for this path tool (default deny)",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )
        if not any(_is_within(resolved, root) for root in rule.allowed_roots):
            return self._decision(
                allowed=False,
                code="path_outside_allowed_roots",
                reason="path resolves outside the allowed roots",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )
        if rule.allowed_extensions and resolved.suffix.lower() not in rule.allowed_extensions:
            return self._decision(
                allowed=False,
                code="extension_not_allowed",
                reason="file extension is not in allowed_extensions",
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )

        if rule.path_mode == "file":
            try:
                stat = resolved.stat()
            except FileNotFoundError:
                return self._decision(
                    allowed=False,
                    code="path_not_found",
                    reason="file does not exist",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )
            except OSError as exc:
                return self._decision(
                    allowed=False,
                    code="path_unreadable",
                    reason=f"file stat failed: {exc}",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )
            if not resolved.is_file():
                return self._decision(
                    allowed=False,
                    code="not_a_file",
                    reason="path is not a regular file",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )
            if stat.st_size > rule.max_bytes:
                return self._decision(
                    allowed=False,
                    code="file_too_large",
                    reason=f"file size {stat.st_size} exceeds max_bytes={rule.max_bytes}",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )
        elif rule.path_mode == "dir":
            try:
                if not resolved.is_dir():
                    return self._decision(
                        allowed=False,
                        code="not_a_directory",
                        reason="path is not a directory",
                        tool=tool,
                        trace_id=trace_id,
                        audit_args=args,
                    )
                count = 0
                with os.scandir(resolved) as entries:
                    for _ in entries:
                        count += 1
                        if count > rule.max_entries:
                            return self._decision(
                                allowed=False,
                                code="too_many_entries",
                                reason=f"directory has more than max_entries={rule.max_entries} entries",
                                tool=tool,
                                trace_id=trace_id,
                                audit_args=args,
                            )
            except FileNotFoundError:
                return self._decision(
                    allowed=False,
                    code="path_not_found",
                    reason="directory does not exist",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )
            except OSError as exc:
                return self._decision(
                    allowed=False,
                    code="path_unreadable",
                    reason=f"directory scan failed: {exc}",
                    tool=tool,
                    trace_id=trace_id,
                    audit_args=args,
                )

        execution_args = dict(args)
        execution_args["path"] = str(resolved)
        return self._decision(
            allowed=True,
            code="ok",
            reason="path is within the allowed roots",
            tool=tool,
            trace_id=trace_id,
            execution_args=execution_args,
        )

    def _check_http(self, tool: str, rule: ToolPolicy, args: dict[str, Any], trace_id: str) -> GuardDecision:
        def deny(code: str, reason: str) -> GuardDecision:
            return self._decision(
                allowed=False,
                code=code,
                reason=reason,
                tool=tool,
                trace_id=trace_id,
                audit_args=args,
            )

        raw_url = args.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return deny("invalid_args", "url must be a non-empty string")
        if len(raw_url) > rule.max_url_length:
            return deny("url_too_long", f"url length {len(raw_url)} exceeds max_url_length={rule.max_url_length}")
        if any(ord(ch) < 0x20 or ch in " \t\r\n\\" for ch in raw_url):
            return deny("invalid_url", "url contains whitespace, control characters or backslashes")
        if not raw_url.isascii():
            return deny("invalid_url", "url must be ASCII (IDN must be punycode-encoded)")
        try:
            parts = urlsplit(raw_url)
        except ValueError:
            return deny("invalid_url", "url could not be parsed")
        scheme = parts.scheme.lower()
        if scheme not in rule.allowed_schemes:
            return deny("scheme_not_allowed", f"scheme {scheme!r} is not allowed")
        if parts.username is not None or parts.password is not None:
            return deny("userinfo_not_allowed", "credentials in URLs are not allowed")
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return deny("invalid_url", "url has no host")
        try:
            port = parts.port
        except ValueError:
            return deny("invalid_url", "url has an invalid port")
        if port is not None and not (1 <= port <= 65535):
            return deny("invalid_url", "url port is out of range")
        if not _host_allowed(host, rule.allowed_hosts):
            return deny("host_not_allowed", f"host {host!r} is not in allowed_hosts (empty list denies all)")
        path = parts.path or "/"
        decoded_path = unquote(path)
        if "\x00" in decoded_path or "\\" in decoded_path:
            return deny("invalid_url", "url path contains NUL or backslash after decoding")
        if any(segment == ".." for segment in decoded_path.split("/")):
            return deny("path_traversal", "url path contains a '..' segment")
        if rule.block_percent_encoded_path and "%" in path:
            return deny("encoded_path_blocked", "percent-encoded characters are not allowed in URL path")
        if rule.allowed_path_prefixes and not any(_path_prefix_ok(path, prefix) for prefix in rule.allowed_path_prefixes):
            return deny("path_not_allowed", "url path is not under allowed_path_prefixes")
        query = parts.query
        if rule.block_percent_encoded_query and "%" in query:
            return deny("encoded_query_blocked", "percent-encoded characters are not allowed in URL query")
        try:
            pairs = parse_qsl(query, keep_blank_values=True)
        except ValueError:
            return deny("invalid_url", "url query could not be parsed")
        if len(pairs) > rule.max_query_params:
            return deny("too_many_query_params", f"query has more than max_query_params={rule.max_query_params} params")
        for key, value in pairs:
            if len(value) > rule.max_query_value_length:
                return deny(
                    "query_value_too_long",
                    f"query parameter {key!r} length {len(value)} exceeds max_query_value_length={rule.max_query_value_length}",
                )
        if rule.block_secret_in_url:
            if (
                self._secret_probe.has_secret(raw_url)
                or self._secret_probe.has_secret(parts.fragment)
                or self._secret_probe.has_secret(unquote(parts.fragment))
                or self._secret_probe.has_secret(decoded_path)
                or any(
                    self._secret_probe.has_secret(key) or self._secret_probe.has_secret(value)
                    for key, value in pairs
                )
            ):
                return deny("secret_in_url", "url contains a secret or sensitive parameter and is blocked from egress")
        return self._decision(
            allowed=True,
            code="ok",
            reason="url passed scheme/host/path/query allowlist checks",
            tool=tool,
            trace_id=trace_id,
            execution_args=dict(args),
        )

    def enforce_tool_call(self, tool: str, args: Mapping[str, Any] | None, trace_id: str | None = None) -> GuardDecision:
        decision = self.check_tool_call(tool, args, trace_id=trace_id)
        if not decision.allowed:
            raise GuardDenied(decision)
        return decision

    @staticmethod
    def _mcp_normalize_uri(value: str) -> str:
        """Lower-case only the URI scheme; keep path/content case intact."""
        sep = value.find("://")
        if sep <= 0:
            return value
        return value[:sep].lower() + value[sep:]

    def mcp_target_allowed(self, kind: str, target: str) -> bool:
        """Return whether an MCP resource URI, prompt name, root, or metadata URL is allowed."""
        if kind in {"resource", "root", "elicitation_url", "icon_url"}:
            if kind == "resource":
                patterns = self.policy.mcp.allowed_resources
            elif kind == "root":
                patterns = self.policy.mcp.allowed_roots
            elif kind == "icon_url":
                patterns = self.policy.mcp.allowed_icon_urls
            else:
                patterns = self.policy.mcp.allowed_elicitation_urls
            if patterns is None:
                return True
            normalized = self._mcp_normalize_uri(target)
            for pattern in patterns:
                normalized_pattern = self._mcp_normalize_uri(pattern)
                if normalized_pattern.endswith("*"):
                    if normalized.startswith(normalized_pattern[:-1]):
                        return True
                elif normalized == normalized_pattern:
                    return True
            return False
        if kind == "prompt":
            patterns = self.policy.mcp.allowed_prompts
            if patterns is None:
                return True
            return target in patterns
        raise ValueError(
            "MCP access kind must be 'resource', 'prompt', 'root', 'elicitation_url', or 'icon_url'"
        )

    @staticmethod
    def _mcp_normalize_mime_type(value: str) -> str:
        """Lower-case the MIME base type and ignore parameters."""
        return value.split(";", 1)[0].strip().lower()

    def mcp_mime_type_allowed(self, mime_type: Any) -> bool:
        """Return whether an MCP content MIME type is allowed by policy.

        ``mcp.blocked_mime_types`` matches normalized base types case-insensitively
        with parameters ignored.  Missing or non-string values are not blocked.
        """
        patterns = self.policy.mcp.blocked_mime_types
        if patterns is None:
            return True
        if not isinstance(mime_type, str) or not mime_type.strip():
            return True
        return self._mcp_normalize_mime_type(mime_type) not in patterns

    def enforce_mcp_mime_type(
        self,
        mime_type: str,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> GuardDecision:
        """Block active MCP content MIME types and audit without logging raw values."""
        if not isinstance(mime_type, str) or not mime_type.strip():
            raise ValueError("MCP mime type must be a non-empty string")
        trace = trace_id or uuid.uuid4().hex
        if self.mcp_mime_type_allowed(mime_type):
            self.metrics.scan(
                source="mcp_access", result="clean", rule="mime_type", duration_seconds=0.0
            )
            if self.policy.audit_log_allowed:
                self.log_event(
                    {
                        "event": "mcp_access",
                        "trace_id": trace,
                        "server": server,
                        "kind": "mime_type",
                        "decision": "allow",
                        "code": "ok",
                        "reason": "allowed by MCP policy",
                    }
                )
            return GuardDecision(
                allowed=True,
                code="ok",
                reason="allowed by MCP policy",
                tool="mcp_mime_type",
                trace_id=trace,
            )
        code = "mime_type_blocked"
        reason = "MCP content MIME type is blocked by policy"
        self.metrics.scan(source="mcp_access", result="block", rule=code, duration_seconds=0.0)
        self.log_event(
            {
                "event": "mcp_access_denied",
                "trace_id": trace,
                "server": server,
                "kind": "mime_type",
                "code": code,
                "reason": reason,
                "action": "block",
            }
        )
        raise GuardDenied(
            GuardDecision(
                allowed=False,
                code=code,
                reason=reason,
                tool="mcp_mime_type",
                trace_id=trace,
            )
        )

    def enforce_mcp_blob_decode(
        self,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> None:
        """Fail closed for an undecodable textual MCP blob resource.

        Called when ``mcp.inspect_blob_resources`` is enabled and a text-like
        ``BlobResourceContents`` carries a non-string/empty-invalid base64 blob or
        bytes that are not valid UTF-8. Audits ``mcp_access_denied`` with kind
        ``blob_resource`` without logging the raw blob and raises ``GuardDenied``.
        """
        trace = trace_id or uuid.uuid4().hex
        code = "mcp_blob_decode_failed"
        reason = "MCP blob resource is malformed or not valid UTF-8 text"
        self.metrics.scan(
            source="mcp_access", result="block", rule=code, duration_seconds=0.0
        )
        self.log_event(
            {
                "event": "mcp_access_denied",
                "trace_id": trace,
                "server": server,
                "kind": "blob_resource",
                "code": code,
                "reason": reason,
                "action": "block",
            }
        )
        raise GuardDenied(
            GuardDecision(
                allowed=False,
                code=code,
                reason=reason,
                tool="mcp_blob_resource",
                trace_id=trace,
            )
        )

    def enforce_mcp_sampling(
        self,
        params: Any,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> GuardDecision:
        """Enforce optional MCP ``sampling/createMessage`` request policy.

        ``mcp.allowed_sampling_context`` limits the request ``includeContext`` field
        (missing is treated as ``none``); ``mcp.max_sampling_tokens`` caps the
        positive integer ``maxTokens``; ``mcp.max_sampling_messages`` caps the
        count of ``messages`` entries; ``mcp.max_sampling_request_bytes`` caps
        the canonical compact UTF-8 JSON size of the full request payload;
        ``mcp.allowed_sampling_tools`` optionally allowlists server-supplied
        sampling tool names and ``mcp.max_sampling_tools`` caps their count;
        ``mcp.allowed_sampling_tool_choices`` restricts the server-supplied
        ``toolChoice.mode`` (missing ``toolChoice`` or mode defaults to ``auto``).
        Denials audit ``mcp_access_denied`` with kind ``sampling_context`` /
        ``sampling_tokens`` / ``sampling_messages`` / ``sampling_request`` /
        ``sampling_tools`` / ``sampling_tool_choice`` without logging raw request
        payloads and raise ``GuardDenied`` before the host sampling callback runs.
        """
        trace = trace_id or uuid.uuid4().hex
        policy = self.policy.mcp
        context_allowed = policy.allowed_sampling_context
        max_tokens_limit = policy.max_sampling_tokens
        max_messages_limit = policy.max_sampling_messages
        max_request_bytes_limit = policy.max_sampling_request_bytes
        allowed_tools = policy.allowed_sampling_tools
        max_tools_limit = policy.max_sampling_tools
        allowed_tool_choices = policy.allowed_sampling_tool_choices
        if (
            context_allowed is None
            and max_tokens_limit is None
            and max_messages_limit is None
            and max_request_bytes_limit is None
            and allowed_tools is None
            and max_tools_limit is None
            and allowed_tool_choices is None
        ):
            return GuardDecision(
                allowed=True,
                code="ok",
                reason="no MCP sampling policy configured",
                tool="mcp_sampling",
                trace_id=trace,
            )
        plain = params if isinstance(params, Mapping) else {}

        def deny(kind: str, code: str, reason: str) -> GuardDenied:
            self.metrics.scan(
                source="mcp_access", result="block", rule=code, duration_seconds=0.0
            )
            self.log_event(
                {
                    "event": "mcp_access_denied",
                    "trace_id": trace,
                    "server": server,
                    "kind": kind,
                    "code": code,
                    "reason": reason,
                    "action": "block",
                }
            )
            return GuardDenied(
                GuardDecision(
                    allowed=False,
                    code=code,
                    reason=reason,
                    tool="mcp_sampling",
                    trace_id=trace,
                )
            )

        if context_allowed is not None:
            raw_context = plain.get("includeContext")
            if raw_context is None:
                effective_context: Any = "none"
            elif isinstance(raw_context, str):
                effective_context = raw_context
            else:
                effective_context = None
            if effective_context not in context_allowed:
                raise deny(
                    "sampling_context",
                    "sampling_context_blocked",
                    "MCP sampling includeContext is not allowed by policy",
                )
        if max_tokens_limit is not None:
            max_tokens = plain.get("maxTokens")
            if (
                not isinstance(max_tokens, int)
                or isinstance(max_tokens, bool)
                or max_tokens <= 0
                or max_tokens > max_tokens_limit
            ):
                raise deny(
                    "sampling_tokens",
                    "sampling_tokens_blocked",
                    "MCP sampling maxTokens is invalid or exceeds policy limit",
                )
        if max_messages_limit is not None:
            raw_messages = plain.get("messages") if isinstance(params, Mapping) else None
            if not isinstance(raw_messages, list) or len(raw_messages) > max_messages_limit:
                raise deny(
                    "sampling_messages",
                    "sampling_messages_blocked",
                    "MCP sampling messages list is invalid or exceeds policy limit",
                )
        if max_request_bytes_limit is not None:
            if not isinstance(params, Mapping):
                raise deny(
                    "sampling_request",
                    "sampling_request_blocked",
                    "MCP sampling request is invalid or exceeds policy size limit",
                )
            try:
                encoded_request = json.dumps(
                    plain,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                encoded_request = None
            if encoded_request is None or len(encoded_request) > max_request_bytes_limit:
                raise deny(
                    "sampling_request",
                    "sampling_request_blocked",
                    "MCP sampling request is invalid or exceeds policy size limit",
                )
        if allowed_tools is not None or max_tools_limit is not None:
            raw_tools = plain.get("tools")
            if raw_tools is not None:
                if not isinstance(raw_tools, list):
                    raise deny(
                        "sampling_tools",
                        "sampling_tools_blocked",
                        "MCP sampling tools must be a list of named tool mappings",
                    )
                if max_tools_limit is not None and len(raw_tools) > max_tools_limit:
                    raise deny(
                        "sampling_tools",
                        "sampling_tools_blocked",
                        "MCP sampling tool count exceeds policy limit",
                    )
                seen_names: set[str] = set()
                for raw_tool in raw_tools:
                    if not isinstance(raw_tool, Mapping):
                        raise deny(
                            "sampling_tools",
                            "sampling_tools_blocked",
                            "MCP sampling tools must be a list of named tool mappings",
                        )
                    tool_name = raw_tool.get("name")
                    if not isinstance(tool_name, str) or not tool_name.strip():
                        raise deny(
                            "sampling_tools",
                            "sampling_tools_blocked",
                            "MCP sampling tool name is missing or malformed",
                        )
                    if tool_name in seen_names:
                        raise deny(
                            "sampling_tools",
                            "sampling_tools_blocked",
                            "MCP sampling tool names must be unique",
                        )
                    seen_names.add(tool_name)
                    if allowed_tools is not None and tool_name not in allowed_tools:
                        raise deny(
                            "sampling_tools",
                            "sampling_tools_blocked",
                            "MCP sampling tool is not allowed by policy",
                        )
        if allowed_tool_choices is not None:
            raw_choice = plain.get("toolChoice")
            if raw_choice is None:
                effective_choice: Any = "auto"
            elif isinstance(raw_choice, Mapping):
                raw_mode = raw_choice.get("mode")
                effective_choice = "auto" if raw_mode is None else raw_mode
            else:
                effective_choice = None
            if not isinstance(effective_choice, str) or effective_choice not in allowed_tool_choices:
                raise deny(
                    "sampling_tool_choice",
                    "sampling_tool_choice_blocked",
                    "MCP sampling toolChoice is not allowed by policy",
                )
        self.metrics.scan(
            source="mcp_access", result="clean", rule="sampling_policy", duration_seconds=0.0
        )
        if self.policy.audit_log_allowed:
            self.log_event(
                {
                    "event": "mcp_access",
                    "trace_id": trace,
                    "server": server,
                    "kind": "sampling_policy",
                    "decision": "allow",
                    "code": "ok",
                    "reason": "allowed by MCP policy",
                }
            )
        return GuardDecision(
            allowed=True,
            code="ok",
            reason="allowed by MCP policy",
            tool="mcp_sampling",
            trace_id=trace,
        )

    def enforce_mcp_access(
        self,
        kind: str,
        target: str,
        *,
        server: str = "mcp",
        trace_id: str | None = None,
    ) -> GuardDecision:
        """Enforce optional MCP resource/prompt/elicitation-URL allowlists without logging raw targets."""
        if kind not in {"resource", "prompt", "elicitation_url"}:
            raise ValueError(
                "MCP access kind must be 'resource', 'prompt', or 'elicitation_url'"
            )
        if not isinstance(target, str) or not target.strip():
            raise ValueError("MCP target must be a non-empty string")
        trace = trace_id or uuid.uuid4().hex
        labels = {
            "resource": "resource",
            "prompt": "prompt",
            "elicitation_url": "elicitation URL",
        }
        tools = {
            "resource": "mcp_resource",
            "prompt": "mcp_prompt",
            "elicitation_url": "mcp_elicitation_url",
        }
        codes = {
            "resource": "resource_not_allowed",
            "prompt": "prompt_not_allowed",
            "elicitation_url": "elicitation_url_not_allowed",
        }
        tool = tools[kind]
        if self.mcp_target_allowed(kind, target):
            self.metrics.scan(source="mcp_access", result="clean", rule=kind, duration_seconds=0.0)
            if self.policy.audit_log_allowed:
                self.log_event(
                    {
                        "event": "mcp_access",
                        "trace_id": trace,
                        "server": server,
                        "kind": kind,
                        "decision": "allow",
                        "code": "ok",
                        "reason": "allowed by MCP policy",
                    }
                )
            return GuardDecision(
                allowed=True,
                code="ok",
                reason="allowed by MCP policy",
                tool=tool,
                trace_id=trace,
            )
        code = codes[kind]
        reason = f"MCP {labels[kind]} is not in the configured allowlist"
        self.metrics.scan(source="mcp_access", result="block", rule=code, duration_seconds=0.0)
        self.log_event(
            {
                "event": "mcp_access_denied",
                "trace_id": trace,
                "server": server,
                "kind": kind,
                "code": code,
                "reason": reason,
                "action": "block",
            }
        )
        raise GuardDenied(
            GuardDecision(
                allowed=False,
                code=code,
                reason=reason,
                tool=tool,
                trace_id=trace,
            )
        )

    def execute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        handler: Callable[..., Any],
        trace_id: str | None = None,
    ) -> Any:
        """Validate args, run ``handler(**sanitized_args)``, and DLP-redact its result."""
        decision = self.enforce_tool_call(tool, args, trace_id=trace_id)
        result = handler(**decision.sanitized_args)
        return self.sanitize_tool_result(result, tool=tool, trace_id=decision.trace_id)

    def redact_data(
        self,
        value: Any,
        *,
        source: str = "data",
        tool: str | None = None,
        trace_id: str | None = None,
        embedded_json: bool = False,
    ) -> Any:
        if self._redactor is None:
            return value
        clean, count = self._redactor.redact_obj(value, embedded_json=embedded_json)
        if count:
            event: dict[str, Any] = {
                "event": "dlp_redaction",
                "trace_id": trace_id or uuid.uuid4().hex,
                "source": source,
                "count": count,
            }
            if tool:
                event["tool"] = tool
            self.log_event(event)
            self.metrics.dlp_redaction(source=source, count=count)
        return clean

    def _enforce_tool_result_injection(self, result: Any, tool: str, trace_id: str) -> None:
        """Block or flag prompt-injection indicators in untrusted tool output.

        Tool results (file reads, HTTP responses, MCP/agent tool payloads) are another
        untrusted input channel into the model, separate from knowledge-base ingestion.
        The active scanner policy (including deobfuscation, disabled rules and
        ``scan.block_severity``) is applied to string keys and values after output DLP.
        """
        policy = self.policy.tool_results
        if not policy.scan_injection:
            return
        started = time.perf_counter()
        texts = _iter_text_leaves(result)
        if not texts:
            return
        joined = "\n".join(texts)
        if len(joined.encode("utf-8", "replace")) <= self.policy.scan.max_bytes:
            scans = [scan_text(joined, doc_id=f"tool_result:{tool}", policy=self.policy)]
        else:
            scans = [scan_text(text, doc_id=f"tool_result:{tool}", policy=self.policy) for text in texts]
        blocked_scans = [scan for scan in scans if scan.blocked]
        if not blocked_scans:
            for scan in scans:
                if scan.findings:
                    self.metrics.scan(
                        source="tool_result",
                        result="flag",
                        rule=",".join(sorted({f.rule for f in scan.findings})),
                        duration_seconds=time.perf_counter() - started,
                    )
            return
        findings = [finding for scan in blocked_scans for finding in scan.findings]
        rules = sorted({finding.rule for finding in findings})
        self.metrics.scan(
            source="tool_result",
            result="block" if policy.block_injection else "flag",
            rule=",".join(rules),
            duration_seconds=time.perf_counter() - started,
        )
        event = {
            "event": "tool_output_blocked" if policy.block_injection else "tool_output_injection_detected",
            "trace_id": trace_id,
            "tool": tool,
            "count": len(findings),
            "rules": rules,
            "action": "block" if policy.block_injection else "flag",
        }
        self.log_event(event)
        if policy.block_injection:
            raise GuardDenied(
                GuardDecision(
                    allowed=False,
                    code="tool_output_blocked",
                    reason=f"prompt injection indicators in tool result: {', '.join(rules)}",
                    tool=tool,
                    trace_id=trace_id,
                )
            )

    def enforce_tool_result_injection(
        self,
        result: Any,
        *,
        tool: str = "tool_result",
        trace_id: str | None = None,
    ) -> Any:
        """Apply the tool-result prompt-injection policy to already DLP-cleaned data.

        Returns ``result`` unchanged when allowed; raises ``GuardDenied`` (or logs
        ``tool_output_injection_detected`` when blocking is disabled) exactly like
        ``sanitize_tool_result``. DLP is not re-run, so MIME-aware blob handlers can
        redact structured text once and then reuse the common injection boundary.
        """
        self._enforce_tool_result_injection(
            result, tool=tool, trace_id=trace_id or uuid.uuid4().hex
        )
        return result

    def sanitize_tool_result(self, result: Any, tool: str = "tool_result", trace_id: str | None = None) -> Any:
        """DLP-redact a tool result, then enforce the tool-result injection policy."""
        trace = trace_id or uuid.uuid4().hex
        clean = self.redact_data(
            result,
            source="tool_result",
            tool=tool,
            trace_id=trace,
            embedded_json=True,
        )
        self._enforce_tool_result_injection(clean, tool=tool, trace_id=trace)
        return clean

    def guard_model_output(self, text: str, trace_id: str | None = None) -> str:
        """DLP-redact model output, including JSON/XML-like credential fields embedded in text."""
        return self.redact_json_fragment(text, source="model_output", trace_id=trace_id)

    def redact_text(self, text: str, *, source: str = "text", trace_id: str | None = None) -> str:
        clean = self.redact_data(text, source=source, trace_id=trace_id)
        return clean if isinstance(clean, str) else str(clean)

    def redact_json_fragment(
        self, text: str, *, source: str = "text", trace_id: str | None = None
    ) -> str:
        """Redact text secrets plus JSON/XML-like credential fields in text fragments."""
        if self._redactor is None:
            return text
        clean = self.redact_text(text, source=source, trace_id=trace_id)
        clean, count = self._redactor.redact_markup_like_fields(clean)
        if count:
            self.log_event(
                {
                    "event": "dlp_redaction",
                    "trace_id": trace_id or uuid.uuid4().hex,
                    "source": source,
                    "count": count,
                }
            )
        return clean if isinstance(clean, str) else str(clean)

    def redact_yaml_like_fields(
        self,
        text: str,
        *,
        source: str = "yaml",
        trace_id: str | None = None,
        tool: str | None = None,
    ) -> str:
        """Redact text secrets plus credential keys in YAML-like block mappings."""
        if self._redactor is None:
            return text
        clean = self.redact_text(text, source=source, trace_id=trace_id)
        clean, count = self._redactor.redact_yaml_like_fields(clean)
        if count:
            event: dict[str, Any] = {
                "event": "dlp_redaction",
                "trace_id": trace_id or uuid.uuid4().hex,
                "source": source,
                "count": count,
            }
            if tool:
                event["tool"] = tool
            self.log_event(event)
        return clean if isinstance(clean, str) else str(clean)

    def redact_form_urlencoded(
        self,
        text: str,
        *,
        source: str = "form",
        trace_id: str | None = None,
        tool: str | None = None,
    ) -> str:
        """Redact URL-encoded form bodies, including credential-named field values."""
        if self._redactor is None:
            return text
        clean, count = self._redactor.redact_form_urlencoded(text)
        if count:
            event: dict[str, Any] = {
                "event": "dlp_redaction",
                "trace_id": trace_id or uuid.uuid4().hex,
                "source": source,
                "count": count,
            }
            if tool:
                event["tool"] = tool
            self.log_event(event)
        return clean if isinstance(clean, str) else str(clean)

    def redact_csv_like_fields(
        self,
        text: str,
        *,
        delimiter: str = ",",
        source: str = "csv",
        trace_id: str | None = None,
        tool: str | None = None,
    ) -> str:
        """Redact text secrets plus credential columns in CSV/TSV content."""
        if self._redactor is None:
            return text
        clean = self.redact_text(text, source=source, trace_id=trace_id)
        clean, count = self._redactor.redact_csv_like_fields(clean, delimiter=delimiter)
        if count:
            event: dict[str, Any] = {
                "event": "dlp_redaction",
                "trace_id": trace_id or uuid.uuid4().hex,
                "source": source,
                "count": count,
            }
            if tool:
                event["tool"] = tool
            self.log_event(event)
        return clean if isinstance(clean, str) else str(clean)

    def has_secret_across_boundary(self, prefix: str, suffix: str) -> bool:
        """Detect a secret token split across two adjacent output chunks (DLP must be enabled)."""
        if self._redactor is None:
            return False
        return self._redactor.has_secret_across_boundary(prefix, suffix)

    def redact_field(self, name: str, value: str, *, source: str = "field", trace_id: str | None = None) -> str:
        """Redact a named scalar field: credential-named fields are replaced whole, others scanned."""
        if self._redactor is None:
            return value
        clean, count = self._redactor.redact_field(name, value)
        if count:
            self.log_event(
                {
                    "event": "dlp_redaction",
                    "trace_id": trace_id or uuid.uuid4().hex,
                    "source": source,
                    "count": count,
                }
            )
        return clean if isinstance(clean, str) else str(clean)


def _is_within(path: Path, root: Path) -> bool:
    try:
        return path == root or path.is_relative_to(root)
    except ValueError:
        return False


def _host_allowed(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    for entry in allowed_hosts:
        pattern = entry.lower().rstrip(".")
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == pattern:
            return True
    return False


def _path_prefix_ok(path: str, prefix: str) -> bool:
    normalized = prefix.rstrip("/") or "/"
    if normalized == "/":
        return True
    return path == normalized or path.startswith(normalized + "/")