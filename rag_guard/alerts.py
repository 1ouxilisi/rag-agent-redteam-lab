"""Alert rules, deduplication, threshold windows and signed webhook delivery.

The module is intentionally dependency-free and does not perform any network
access unless a ``WebhookSink`` is used.  Audit events are matched by a small
declarative rule set; repeated events are aggregated in a sliding window and
cooldown state can be persisted atomically for CLI replay or long-running
processes.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

__all__ = [
    "ALERT_SEVERITIES",
    "AlertError",
    "AlertManager",
    "AlertPolicy",
    "AlertResult",
    "AlertRule",
    "MemorySink",
    "WebhookSink",
    "DEFAULT_ALERT_POLICY",
    "default_alert_policy",
    "load_alert_policy",
]

ALERT_SEVERITIES = ("info", "warning", "high", "critical")
SAFE_EVENT_FIELDS = (
    "ts",
    "seq",
    "event",
    "decision",
    "outcome",
    "action",
    "trace_id",
    "tool",
    "source",
    "count",
    "rules",
    "code",
    "reason",
    "request_id",
)
DEDUPE_FIELDS = (
    "event",
    "decision",
    "outcome",
    "action",
    "tool",
    "source",
    "rules",
    "code",
)
_RULE_FIELDS = {
    "id",
    "name",
    "enabled",
    "severity",
    "events",
    "event_prefixes",
    "decisions",
    "sources",
    "tools",
    "tool_prefixes",
    "rules",
    "threshold",
    "window_seconds",
    "cooldown_seconds",
    "dedupe_fields",
    "include_event",
}
_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}

DEFAULT_ALERT_POLICY: dict[str, Any] = {
    "version": 1,
    "rules": [
        {
            "id": "input_blocked",
            "name": "高危输入被阻断",
            "enabled": True,
            "severity": "high",
            "events": ["input_blocked"],
            "threshold": 1,
            "window_seconds": 60,
            "cooldown_seconds": 300,
            "dedupe_fields": ["event", "source", "rules"],
            "include_event": True,
        },
        {
            "id": "tool_call_denied",
            "name": "工具调用被拒绝",
            "enabled": True,
            "severity": "warning",
            "events": ["tool_call"],
            "decisions": ["deny"],
            "threshold": 5,
            "window_seconds": 300,
            "cooldown_seconds": 600,
            "dedupe_fields": ["event", "decision", "tool", "source"],
            "include_event": True,
        },
        {
            "id": "tool_output_injection",
            "name": "工具结果注入命中",
            "enabled": True,
            "severity": "critical",
            "events": ["tool_output_blocked", "tool_output_injection_detected"],
            "threshold": 1,
            "window_seconds": 60,
            "cooldown_seconds": 300,
            "dedupe_fields": ["event", "tool", "rules"],
            "include_event": True,
        },
        {
            "id": "mcp_access_denied",
            "name": "MCP 访问被拒绝",
            "enabled": True,
            "severity": "high",
            "events": ["mcp_access_denied"],
            "threshold": 3,
            "window_seconds": 300,
            "cooldown_seconds": 600,
            "dedupe_fields": ["event", "tool", "source", "code"],
            "include_event": True,
        },
    ],
}


class AlertError(ValueError):
    """Alert policy, state or delivery failed."""


@dataclass(frozen=True)
class AlertRule:
    id: str
    name: str
    severity: str
    events: tuple[str, ...] = ()
    event_prefixes: tuple[str, ...] = ()
    decisions: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    tool_prefixes: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    threshold: int = 1
    window_seconds: float = 60.0
    cooldown_seconds: float = 300.0
    dedupe_fields: tuple[str, ...] = ("event", "decision", "tool", "source")
    include_event: bool = True
    enabled: bool = True

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "AlertRule":
        if not isinstance(raw, Mapping):
            raise AlertError("alert rule must be an object")
        unknown = set(raw) - _RULE_FIELDS
        if unknown:
            raise AlertError(f"unknown alert rule fields: {sorted(unknown)}")

        rule_id = raw.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise AlertError("alert rule id must be a non-empty string")
        name = raw.get("name", rule_id)
        if not isinstance(name, str) or not name.strip():
            raise AlertError(f"alert rule {rule_id}: name must be a non-empty string")

        severity = raw.get("severity", "warning")
        if severity not in ALERT_SEVERITIES:
            raise AlertError(
                f"alert rule {rule_id}: severity must be one of {ALERT_SEVERITIES}"
            )

        def strings(field: str, *, optional: bool = True) -> tuple[str, ...]:
            value = raw.get(field, ())
            if value is None:
                if optional:
                    return ()
                raise AlertError(f"alert rule {rule_id}: {field} is required")
            if not isinstance(value, list | tuple):
                raise AlertError(f"alert rule {rule_id}: {field} must be a list")
            result: list[str] = []
            for item in value:
                if not isinstance(item, str) or not item.strip():
                    raise AlertError(f"alert rule {rule_id}: {field} contains empty/non-string values")
                result.append(item.strip())
            return tuple(dict.fromkeys(result))

        threshold = raw.get("threshold", 1)
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise AlertError(f"alert rule {rule_id}: threshold must be a positive integer")

        window_seconds = raw.get("window_seconds", 60.0)
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int | float)
            or window_seconds <= 0
        ):
            raise AlertError(f"alert rule {rule_id}: window_seconds must be positive")

        cooldown_seconds = raw.get("cooldown_seconds", 300.0)
        if (
            isinstance(cooldown_seconds, bool)
            or not isinstance(cooldown_seconds, int | float)
            or cooldown_seconds < 0
        ):
            raise AlertError(f"alert rule {rule_id}: cooldown_seconds must be non-negative")

        dedupe_fields = strings("dedupe_fields")
        if not dedupe_fields:
            raise AlertError(f"alert rule {rule_id}: dedupe_fields must not be empty")
        invalid = set(dedupe_fields) - set(DEDUPE_FIELDS)
        if invalid:
            raise AlertError(
                f"alert rule {rule_id}: unsupported dedupe fields {sorted(invalid)}"
            )

        include_event = raw.get("include_event", True)
        if not isinstance(include_event, bool):
            raise AlertError(f"alert rule {rule_id}: include_event must be boolean")
        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise AlertError(f"alert rule {rule_id}: enabled must be boolean")

        return cls(
            id=rule_id.strip(),
            name=name.strip(),
            severity=severity,
            events=strings("events"),
            event_prefixes=strings("event_prefixes"),
            decisions=strings("decisions"),
            sources=strings("sources"),
            tools=strings("tools"),
            tool_prefixes=strings("tool_prefixes"),
            rules=strings("rules"),
            threshold=threshold,
            window_seconds=float(window_seconds),
            cooldown_seconds=float(cooldown_seconds),
            dedupe_fields=dedupe_fields,
            include_event=include_event,
            enabled=enabled,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "enabled": self.enabled,
            "severity": self.severity,
            "events": list(self.events),
            "event_prefixes": list(self.event_prefixes),
            "decisions": list(self.decisions),
            "sources": list(self.sources),
            "tools": list(self.tools),
            "tool_prefixes": list(self.tool_prefixes),
            "rules": list(self.rules),
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "dedupe_fields": list(self.dedupe_fields),
            "include_event": self.include_event,
        }


@dataclass(frozen=True)
class AlertPolicy:
    version: int
    rules: tuple[AlertRule, ...]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "AlertPolicy":
        if not isinstance(raw, Mapping):
            raise AlertError("alert policy must be a JSON object")
        unknown = set(raw) - {"version", "rules"}
        if unknown:
            raise AlertError(f"unknown alert policy fields: {sorted(unknown)}")
        version = raw.get("version", 1)
        if version != 1:
            raise AlertError(f"unsupported alert policy version: {version!r}")
        rules_raw = raw.get("rules")
        if not isinstance(rules_raw, list):
            raise AlertError("alert policy rules must be a list")
        rules: list[AlertRule] = []
        seen: set[str] = set()
        for item in rules_raw:
            rule = AlertRule.from_dict(item)
            if rule.id in seen:
                raise AlertError(f"duplicate alert rule id: {rule.id}")
            seen.add(rule.id)
            rules.append(rule)
        return cls(version=1, rules=tuple(rules))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    def enabled_rules(self) -> tuple[AlertRule, ...]:
        return tuple(rule for rule in self.rules if rule.enabled)


def default_alert_policy() -> AlertPolicy:
    return AlertPolicy.from_dict(DEFAULT_ALERT_POLICY)


def load_alert_policy(path: str | Path | None = None) -> AlertPolicy:
    if path is None:
        return default_alert_policy()
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise AlertError(f"cannot read alert policy {target}: {exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AlertError(f"invalid alert policy JSON: {exc.msg}") from exc
    return AlertPolicy.from_dict(raw)


def _event_time(event: Mapping[str, Any], now: float) -> float:
    value = event.get("ts")
    if not isinstance(value, str) or not value.strip():
        return now
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return now


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list | tuple):
        return list(value)
    return [value]


def _rule_matches(rule: AlertRule, event: Mapping[str, Any]) -> bool:
    event_name = event.get("event")
    if rule.events and event_name not in rule.events:
        return False
    if rule.event_prefixes and not any(
        isinstance(event_name, str) and event_name.startswith(prefix)
        for prefix in rule.event_prefixes
    ):
        return False

    decision = event.get("decision")
    if rule.decisions and decision not in rule.decisions:
        return False

    source = event.get("source")
    if rule.sources and source not in rule.sources:
        return False

    tool = event.get("tool")
    if rule.tools and tool not in rule.tools:
        return False
    if rule.tool_prefixes and not any(
        isinstance(tool, str) and tool.startswith(prefix) for prefix in rule.tool_prefixes
    ):
        return False

    if rule.rules:
        event_rules = {str(item) for item in _as_list(event.get("rules"))}
        if not event_rules.intersection(rule.rules):
            return False
    return True


def _fingerprint(rule: AlertRule, event: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in rule.dedupe_fields:
        value = event.get(key)
        if key == "rules" and isinstance(value, list | tuple):
            value = sorted(str(item) for item in value)
        parts.append(
            json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
        )
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:16]


def _safe_sample(event: Mapping[str, Any], include_event: bool) -> dict[str, Any]:
    fields = SAFE_EVENT_FIELDS if include_event else (
        "ts",
        "seq",
        "event",
        "decision",
        "tool",
        "source",
        "rules",
    )
    sample: dict[str, Any] = {}
    for key in fields:
        if key in event:
            value = event[key]
            if key == "rules" and isinstance(value, list | tuple):
                sample[key] = [str(item) for item in value]
            else:
                sample[key] = value
    return sample


@dataclass
class AlertResult:
    rule_id: str
    matched: bool = False
    suppressed: bool = False
    alert: dict[str, Any] | None = None
    deliveries: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class AlertState:
    """In-memory threshold/cooldown state with optional atomic JSON persistence."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.entries: dict[str, dict[str, Any]] = {}
        if self.path is not None:
            self.load()

    def load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AlertError(f"cannot load alert state {self.path}: {exc}") from exc
        if not isinstance(raw, Mapping) or raw.get("version") != 1:
            raise AlertError("alert state must be a version 1 JSON object")
        entries = raw.get("entries")
        if not isinstance(entries, Mapping):
            raise AlertError("alert state entries must be an object")
        self.entries = {}
        for key, value in entries.items():
            if not isinstance(key, str) or not isinstance(value, Mapping):
                raise AlertError("alert state contains an invalid entry")
            self.entries[key] = dict(value)

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {"version": 1, "entries": self.entries}
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.path)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise AlertError(f"cannot save alert state {self.path}: {exc}") from exc

    def get(self, key: str) -> dict[str, Any]:
        return self.entries.setdefault(
            key,
            {
                "count": 0,
                "window_start": 0.0,
                "first_seen": 0.0,
                "last_seen": 0.0,
                "last_alert": 0.0,
                "suppressed": 0,
            },
        )


def evaluate_rule(
    rule: AlertRule,
    event: Mapping[str, Any],
    state: AlertState,
    *,
    now: float | None = None,
) -> AlertResult:
    """Evaluate one event and mutate threshold/cooldown state.

    The caller is responsible for persisting state and delivering the alert.
    On delivery failure, restore the returned ``rollback`` snapshot.
    """
    current = time.time() if now is None else now
    if not rule.enabled or not _rule_matches(rule, event):
        return AlertResult(rule_id=rule.id, matched=False)

    fingerprint = _fingerprint(rule, event)
    key = f"{rule.id}:{fingerprint}"
    entry = state.get(key)
    event_time = _event_time(event, current)
    last_alert = float(entry.get("last_alert", 0.0))

    # Cooldown suppresses matching events immediately, even before the next
    # threshold window has accumulated enough samples.
    if last_alert and event_time - last_alert < rule.cooldown_seconds:
        entry["suppressed"] = int(entry.get("suppressed", 0)) + 1
        entry["last_seen"] = event_time
        return AlertResult(rule_id=rule.id, matched=True, suppressed=True)

    if entry["window_start"] == 0.0 or event_time - float(entry["window_start"]) > rule.window_seconds:
        entry["count"] = 0
        entry["window_start"] = event_time
        entry["first_seen"] = event_time
    entry["count"] = int(entry.get("count", 0)) + 1
    entry["last_seen"] = event_time

    if entry["count"] < rule.threshold:
        return AlertResult(rule_id=rule.id, matched=True)

    alert = {
        "alert_id": key,
        "rule_id": rule.id,
        "rule_name": rule.name,
        "severity": rule.severity,
        "fired_at": _iso(event_time),
        "window_start": _iso(float(entry["window_start"])),
        "first_seen": _iso(float(entry["first_seen"])),
        "last_seen": _iso(event_time),
        "count": int(entry["count"]),
        "suppressed_since_last_alert": int(entry.get("suppressed", 0)),
        "dedupe_key": fingerprint,
        "sample": _safe_sample(event, rule.include_event),
    }
    entry["last_alert"] = event_time
    entry["count"] = 0
    entry["window_start"] = event_time
    entry["first_seen"] = event_time
    entry["suppressed"] = 0
    return AlertResult(rule_id=rule.id, matched=True, alert=alert)


class MemorySink:
    """Collect alerts for tests and local dry runs."""

    def __init__(self) -> None:
        self.alerts: list[dict[str, Any]] = []

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        self.alerts.append(dict(alert))
        return {"ok": True, "status": 200, "sink": "memory"}


class WebhookSink:
    """POST JSON alerts with optional HMAC-SHA256 signing and retries."""

    def __init__(
        self,
        url: str,
        *,
        secret: str | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 5.0,
        retries: int = 2,
        retry_backoff: float = 0.2,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
            raise AlertError("webhook url must start with http:// or https://")
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or timeout <= 0:
            raise AlertError("timeout must be a positive number")
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise AlertError("retries must be a non-negative integer")
        if (
            isinstance(retry_backoff, bool)
            or not isinstance(retry_backoff, int | float)
            or retry_backoff < 0
        ):
            raise AlertError("retry_backoff must be non-negative")
        if secret is not None and not isinstance(secret, str):
            raise AlertError("secret must be a string or None")
        self.url = url
        self.secret = secret
        self.timeout = float(timeout)
        self.retries = retries
        self.retry_backoff = float(retry_backoff)
        self.sleep = sleep
        self.headers: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not key or any(ch in key for ch in "\r\n:"):
                raise AlertError("invalid HTTP header name")
            if not isinstance(value, str) or any(ch in value for ch in "\r\n"):
                raise AlertError("invalid HTTP header value")
            self.headers[key] = value

    def _headers(self, body: bytes, timestamp: str) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "rag-guard-alerts/1.20.0",
            "X-Rag-Guard-Timestamp": timestamp,
        }
        if self.secret:
            digest = hmac.new(
                self.secret.encode("utf-8"), f"{timestamp}.{body.decode('utf-8')}".encode("utf-8"), hashlib.sha256
            ).hexdigest()
            headers["X-Rag-Guard-Signature"] = f"sha256={digest}"
        headers.update(self.headers)
        return headers

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        body = json.dumps(alert, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        last_error = "alert_delivery_failed"
        for attempt in range(self.retries + 1):
            timestamp = str(int(time.time()))
            request = urllib.request.Request(
                self.url,
                data=body,
                headers=self._headers(body, timestamp),
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                    status = int(getattr(response, "status", 200))
                    with contextlib.suppress(Exception):
                        response.read(65536)
                if 200 <= status < 300:
                    return {"ok": True, "status": status, "attempt": attempt + 1}
                last_error = f"http_status_{status}"
                if status not in _RETRYABLE_STATUS or attempt == self.retries:
                    raise AlertError(last_error)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                last_error = f"http_status_{status}"
                if status not in _RETRYABLE_STATUS or attempt == self.retries:
                    raise AlertError(last_error) from exc
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                last_error = "http_unreachable"
                if attempt == self.retries:
                    raise AlertError(last_error) from exc
            if attempt < self.retries:
                self.sleep(self.retry_backoff * (2**attempt))
        raise AlertError(last_error)


class AlertManager:
    """Match audit events, aggregate thresholds and deliver alerts."""

    def __init__(
        self,
        policy: AlertPolicy | Mapping[str, Any] | str | Path | None = None,
        *,
        sinks: Sequence[Any] | None = None,
        state_path: str | Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(policy, AlertPolicy):
            self.policy = policy
        elif isinstance(policy, str | Path) or policy is None:
            self.policy = load_alert_policy(policy)
        elif isinstance(policy, Mapping):
            self.policy = AlertPolicy.from_dict(policy)
        else:
            raise AlertError("policy must be AlertPolicy, mapping, path or None")
        self.sinks = list(sinks or [])
        self.state = AlertState(state_path)
        self.clock = clock

    def process_event(self, event: Mapping[str, Any]) -> list[AlertResult]:
        results: list[AlertResult] = []
        for rule in self.policy.enabled_rules():
            key = f"{rule.id}:{_fingerprint(rule, event)}"
            snapshot = json.loads(json.dumps(self.state.entries.get(key, {})))
            result = evaluate_rule(rule, event, self.state, now=self.clock())
            if result.alert is None:
                if self.state.path is not None:
                    self.state.save()
                results.append(result)
                continue

            deliveries: list[dict[str, Any]] = []
            errors: list[str] = []
            for sink in self.sinks:
                try:
                    delivery = sink.send(result.alert)
                    if not isinstance(delivery, Mapping):
                        raise AlertError("sink returned a non-object result")
                    deliveries.append(dict(delivery))
                except Exception as exc:  # noqa: BLE001 - aggregate sink failures
                    errors.append(f"{type(exc).__name__}: {exc}")
                    deliveries.append({"ok": False, "error": str(exc)})

            result.deliveries = deliveries
            if errors:
                # At-least-once: roll back threshold/cooldown state so a later
                # event can retry the same alert instead of silently losing it.
                if snapshot:
                    self.state.entries[key] = snapshot
                else:
                    self.state.entries.pop(key, None)
                result.error = "; ".join(errors)
            elif self.state.path is not None:
                self.state.save()
            results.append(result)
        return results

    def process_events(self, events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        fired: list[dict[str, Any]] = []
        suppressed = 0
        matched = 0
        errors: list[str] = []
        for event in events:
            for result in self.process_event(event):
                if result.matched:
                    matched += 1
                if result.suppressed:
                    suppressed += 1
                if result.alert is not None:
                    fired.append(result.alert)
                if result.error:
                    errors.append(f"{result.rule_id}: {result.error}")
        return {
            "events": len(events),
            "matched": matched,
            "fired": len(fired),
            "suppressed": suppressed,
            "errors": errors,
            "alerts": fired,
            "ok": not errors,
        }
