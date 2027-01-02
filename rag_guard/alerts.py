"""Alert rules, deduplication, threshold windows and signed webhook delivery.

The module is intentionally dependency-free and does not perform any network
access unless a ``WebhookSink`` is used.  Audit events are matched by a small
declarative rule set; repeated events are aggregated in a sliding window and
cooldown state can be persisted atomically for CLI replay or long-running
processes.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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
    "WebhookAlertIdCache",
    "WebhookNonceCache",
    "WebhookSink",
    "WebhookVerificationError",
    "WebhookVerifier",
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
OUTBOX_VERSION = 1
OUTBOX_PENDING = "pending"
OUTBOX_DELIVERED = "delivered"
OUTBOX_DEAD = "dead"
OUTBOX_STATUSES = {OUTBOX_PENDING, OUTBOX_DELIVERED, OUTBOX_DEAD}


def _parse_retry_after(value: Any, now: datetime | None = None) -> float | None:
    """Parse a numeric or HTTP-date Retry-After header into non-negative seconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return max(0.0, float(value))
    text = str(value).strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        retry_at = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if retry_at is None:
        return None
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return max(0.0, (retry_at - current).total_seconds())


def _retry_delay(
    attempt: int,
    base_delay: float,
    *,
    max_delay: float | None = None,
    jitter: float = 0.0,
    retry_after: float | None = None,
    rng: Callable[[], float] = random.random,
) -> float:
    """Calculate capped exponential backoff with optional jitter and Retry-After."""
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 0:
        raise AlertError("attempt must be a non-negative integer")
    if (
        not isinstance(base_delay, int | float)
        or isinstance(base_delay, bool)
        or base_delay < 0
    ):
        raise AlertError("base_delay must be a non-negative number")
    if max_delay is not None and (
        not isinstance(max_delay, int | float)
        or isinstance(max_delay, bool)
        or max_delay < 0
    ):
        raise AlertError("max_delay must be a non-negative number or None")
    if (
        not isinstance(jitter, int | float)
        or isinstance(jitter, bool)
        or not 0 <= jitter <= 1
    ):
        raise AlertError("jitter must be between 0 and 1")
    if retry_after is not None and (
        not isinstance(retry_after, int | float)
        or isinstance(retry_after, bool)
        or retry_after < 0
    ):
        raise AlertError("retry_after must be a non-negative number or None")
    if not callable(rng):
        raise AlertError("rng must be callable")

    delay = float(base_delay) * (2**attempt)
    if max_delay is not None:
        delay = min(delay, float(max_delay))
    if retry_after is not None:
        delay = max(delay, float(retry_after))
        if max_delay is not None:
            delay = min(delay, float(max_delay))
    if jitter:
        delay *= 1.0 - float(jitter) + float(jitter) * rng()
    return max(0.0, float(delay))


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


class WebhookVerificationError(AlertError):
    """Incoming webhook failed signature, timestamp or replay verification."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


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


def _parse_time_bound(value: str | int | float | None, field: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise AlertError(f"{field} must be a timestamp or ISO-8601 string")
    if isinstance(value, int | float):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        raise AlertError(f"{field} must be a non-empty timestamp or ISO-8601 string")
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError as exc:
        raise AlertError(f"invalid {field}: {value!r}") from exc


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
    outbox: dict[str, Any] | None = None
    skipped: bool = False
    skip_reason: str | None = None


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


class AlertOutbox:
    """Durable failed-alert queue with retry, dead-letter and purge support.

    The outbox is intentionally a single-file, single-writer queue. It does not
    provide distributed locking or a broker; deployments needing concurrent
    workers should use an external queue or run one writer per outbox file.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_attempts: int = 5,
        retry_backoff: float = 30.0,
        retry_max_delay: float | None = None,
        retry_jitter: float = 0.0,
        max_delivered: int = 1000,
        max_dead: int = 1000,
        clock: Callable[[], float] = time.time,
        jitter_rng: Callable[[], float] = random.random,
    ) -> None:
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise AlertError("max_attempts must be a positive integer")
        if not isinstance(retry_backoff, (int, float)) or isinstance(retry_backoff, bool) or retry_backoff < 0:
            raise AlertError("retry_backoff must be a non-negative number")
        if retry_max_delay is not None and (
            not isinstance(retry_max_delay, (int, float))
            or isinstance(retry_max_delay, bool)
            or retry_max_delay < 0
        ):
            raise AlertError("retry_max_delay must be a non-negative number or None")
        if (
            not isinstance(retry_jitter, (int, float))
            or isinstance(retry_jitter, bool)
            or not 0 <= retry_jitter <= 1
        ):
            raise AlertError("retry_jitter must be between 0 and 1")
        if not callable(jitter_rng):
            raise AlertError("jitter_rng must be callable")
        for name, value in (("max_delivered", max_delivered), ("max_dead", max_dead)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise AlertError(f"{name} must be a non-negative integer")
        if not callable(clock):
            raise AlertError("clock must be callable")
        self.path = Path(path) if path else None
        self.max_attempts = max_attempts
        self.retry_backoff = float(retry_backoff)
        self.retry_max_delay = (
            None if retry_max_delay is None else float(retry_max_delay)
        )
        self.retry_jitter = float(retry_jitter)
        self.jitter_rng = jitter_rng
        self.max_delivered = max_delivered
        self.max_dead = max_dead
        self.clock = clock
        self.records: list[dict[str, Any]] = []
        if self.path is not None:
            self.load()

    def load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AlertError(f"cannot load alert outbox {self.path}: {exc}") from exc
        if not isinstance(raw, Mapping) or raw.get("version") != OUTBOX_VERSION:
            raise AlertError("alert outbox must be a version 1 JSON object")
        records = raw.get("records")
        if not isinstance(records, list):
            raise AlertError("alert outbox records must be a list")
        loaded: list[dict[str, Any]] = []
        for item in records:
            if not isinstance(item, Mapping):
                raise AlertError("alert outbox contains an invalid record")
            alert = item.get("alert")
            status = item.get("status")
            alert_id = item.get("id")
            attempts = item.get("attempts")
            if not isinstance(alert, Mapping) or not isinstance(alert_id, str) or not alert_id:
                raise AlertError("alert outbox record is missing id or alert")
            if status not in OUTBOX_STATUSES:
                raise AlertError(f"invalid alert outbox status: {status!r}")
            if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 0:
                raise AlertError("alert outbox attempts must be a non-negative integer")
            for timestamp_field in ("created_at", "updated_at"):
                if not isinstance(item.get(timestamp_field), (int, float)) or isinstance(
                    item.get(timestamp_field), bool
                ):
                    raise AlertError(f"alert outbox {timestamp_field} must be a number")
            next_attempt = item.get("next_attempt_at")
            if next_attempt is not None and (
                not isinstance(next_attempt, (int, float)) or isinstance(next_attempt, bool)
            ):
                raise AlertError("alert outbox next_attempt_at must be a number or null")
            loaded.append(dict(item))
        self.records = loaded

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {"version": OUTBOX_VERSION, "records": self.records}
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
            raise AlertError(f"cannot save alert outbox {self.path}: {exc}") from exc

    def _prune(self) -> None:
        for status, limit in (
            (OUTBOX_DELIVERED, self.max_delivered),
            (OUTBOX_DEAD, self.max_dead),
        ):
            items = [record for record in self.records if record.get("status") == status]
            if len(items) <= limit:
                continue
            items.sort(key=lambda record: float(record.get("updated_at", 0.0)))
            remove_ids = {record["id"] for record in items[: len(items) - limit]}
            self.records = [record for record in self.records if record.get("id") not in remove_ids]

    def _find(self, alert_id: str) -> dict[str, Any] | None:
        for record in self.records:
            if record.get("id") == alert_id:
                return record
        return None

    @staticmethod
    def _alert_id(alert: Mapping[str, Any]) -> str:
        alert_id = alert.get("alert_id")
        if isinstance(alert_id, str) and alert_id:
            return alert_id
        canonical = json.dumps(alert, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return "alert:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def _next_attempt_at(
        self,
        attempts: int,
        *,
        retry_after: float | None = None,
        now: float | None = None,
    ) -> float:
        current = float(self.clock() if now is None else now)
        delay = _retry_delay(
            max(0, attempts - 1),
            self.retry_backoff,
            max_delay=self.retry_max_delay,
            jitter=self.retry_jitter,
            retry_after=retry_after,
            rng=self.jitter_rng,
        )
        return current + delay

    def add(
        self,
        alert: Mapping[str, Any],
        error: str | None = None,
        *,
        retry_after: float | None = None,
    ) -> dict[str, Any]:
        """Persist a failed alert. Repeated failures update the same record."""
        if not isinstance(alert, Mapping):
            raise AlertError("outbox alert must be an object")
        now = float(self.clock())
        alert_id = self._alert_id(alert)
        existing = self._find(alert_id)
        if existing is not None:
            if existing.get("status") == OUTBOX_DELIVERED:
                return copy.deepcopy(existing)
            if existing.get("status") == OUTBOX_DEAD:
                return copy.deepcopy(existing)
            attempts = int(existing.get("attempts", 0)) + 1
            existing["attempts"] = attempts
            existing["last_error"] = str(error) if error else None
            existing["updated_at"] = now
            if attempts >= self.max_attempts:
                existing["status"] = OUTBOX_DEAD
                existing["next_attempt_at"] = None
            else:
                existing["status"] = OUTBOX_PENDING
                existing["next_attempt_at"] = self._next_attempt_at(
                    attempts, retry_after=retry_after, now=now
                )
            self.save()
            return copy.deepcopy(existing)

        attempts = 1
        status = OUTBOX_DEAD if attempts >= self.max_attempts else OUTBOX_PENDING
        record = {
            "id": alert_id,
            "alert": copy.deepcopy(dict(alert)),
            "status": status,
            "attempts": attempts,
            "created_at": now,
            "updated_at": now,
            "next_attempt_at": (
                None
                if status == OUTBOX_DEAD
                else self._next_attempt_at(1, retry_after=retry_after, now=now)
            ),
            "last_error": str(error) if error else None,
            "deliveries": [],
            "delivered_at": None,
        }
        self.records.append(record)
        self._prune()
        self.save()
        return copy.deepcopy(record)

    def mark_delivered(
        self, alert_id: str, delivery: Mapping[str, Any], *, now: float | None = None
    ) -> dict[str, Any]:
        record = self._find(alert_id)
        if record is None:
            raise AlertError(f"outbox record not found: {alert_id}")
        current = float(self.clock() if now is None else now)
        record["status"] = OUTBOX_DELIVERED
        record["delivered_at"] = current
        record["next_attempt_at"] = None
        record["last_delivery"] = dict(delivery)
        record["updated_at"] = current
        self.save()
        return copy.deepcopy(record)

    def mark_failed(
        self,
        alert_id: str,
        error: str,
        *,
        now: float | None = None,
        retry_after: float | None = None,
    ) -> dict[str, Any]:
        record = self._find(alert_id)
        if record is None:
            raise AlertError(f"outbox record not found: {alert_id}")
        current = float(self.clock() if now is None else now)
        attempts = int(record.get("attempts", 0)) + 1
        record["attempts"] = attempts
        record["last_error"] = str(error)
        record["updated_at"] = current
        if attempts >= self.max_attempts:
            record["status"] = OUTBOX_DEAD
            record["next_attempt_at"] = None
        else:
            record["status"] = OUTBOX_PENDING
            record["next_attempt_at"] = self._next_attempt_at(
                attempts, retry_after=retry_after, now=current
            )
        self.save()
        return copy.deepcopy(record)

    def list_records(
        self, status: str | None = None, limit: int | None = None
    ) -> list[dict[str, Any]]:
        if status is not None and status not in OUTBOX_STATUSES:
            raise AlertError(f"invalid outbox status filter: {status!r}")
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
            raise AlertError("limit must be a non-negative integer")
        records = [
            copy.deepcopy(record)
            for record in self.records
            if status is None or record.get("status") == status
        ]
        records.sort(key=lambda item: float(item.get("updated_at", 0.0)), reverse=True)
        if limit is not None:
            records = records[:limit]
        return records

    def due_records(
        self,
        *,
        limit: int | None = None,
        include_dead: bool = False,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        current = float(self.clock() if now is None else now)
        candidates: list[dict[str, Any]] = []
        for record in self.records:
            status = record.get("status")
            if status == OUTBOX_PENDING:
                next_attempt = record.get("next_attempt_at")
                if next_attempt is None or float(next_attempt) <= current:
                    candidates.append(record)
            elif include_dead and status == OUTBOX_DEAD:
                candidates.append(record)
        candidates.sort(
            key=lambda item: (
                float(item.get("next_attempt_at") or item.get("updated_at", 0.0)),
                float(item.get("updated_at", 0.0)),
            )
        )
        if limit is not None:
            candidates = candidates[:limit]
        return copy.deepcopy(candidates)

    def retry(
        self,
        sinks: Sequence[Any],
        *,
        limit: int | None = None,
        due_only: bool = True,
        include_dead: bool = False,
        now: float | None = None,
        cluster: Any | None = None,
        leader_name: str = "alert-dispatch",
        leader_ttl: float = 15.0,
    ) -> dict[str, Any]:
        if not sinks:
            raise AlertError("at least one alert sink is required")
        if cluster is not None:
            if not callable(getattr(cluster, "acquire_leader", None)):
                raise AlertError("cluster must implement acquire_leader")
            if not isinstance(leader_name, str) or not leader_name.strip():
                raise AlertError("leader_name must be a non-empty string")
            if isinstance(leader_ttl, bool) or not isinstance(leader_ttl, int | float) or leader_ttl <= 0:
                raise AlertError("leader_ttl must be a positive number")
            try:
                is_leader = cluster.acquire_leader(leader_name, ttl=leader_ttl)
            except Exception as exc:  # noqa: BLE001 - return a retryable gate result
                return {
                    "attempted": 0,
                    "delivered": 0,
                    "failed": 0,
                    "dead": 0,
                    "records": [],
                    "skipped": True,
                    "skip_reason": "leader_lease_error",
                    "error": str(exc),
                }
            if not is_leader:
                return {
                    "attempted": 0,
                    "delivered": 0,
                    "failed": 0,
                    "dead": 0,
                    "records": [],
                    "skipped": True,
                    "skip_reason": "not_leader",
                }
        current = float(self.clock() if now is None else now)
        candidates = self.due_records(
            limit=limit, include_dead=include_dead, now=current if due_only else None
        )
        results: list[dict[str, Any]] = []
        delivered = 0
        failed = 0
        dead = 0
        for record in candidates:
            alert_id = str(record["id"])
            deliveries: list[dict[str, Any]] = []
            errors: list[str] = []
            retry_after: float | None = None
            for sink in sinks:
                try:
                    delivery = sink.send(record["alert"])
                    if not isinstance(delivery, Mapping):
                        raise AlertError("alert sink must return an object")
                    deliveries.append(dict(delivery))
                except Exception as exc:  # noqa: BLE001 - retry boundary
                    errors.append(str(exc))
                    candidate = getattr(exc, "retry_after", None)
                    if retry_after is None and isinstance(candidate, int | float) and not isinstance(
                        candidate, bool
                    ):
                        retry_after = max(0.0, float(candidate))
            if errors:
                updated = self.mark_failed(
                    alert_id,
                    "; ".join(errors),
                    now=current,
                    retry_after=retry_after,
                )
                failed += 1
                if updated.get("status") == OUTBOX_DEAD:
                    dead += 1
            else:
                updated = self.mark_delivered(alert_id, deliveries[-1], now=current)
                delivered += 1
            results.append(
                {
                    "id": alert_id,
                    "status": updated.get("status"),
                    "attempts": updated.get("attempts"),
                    "deliveries": deliveries,
                    "error": updated.get("last_error"),
                }
            )
        return {
            "attempted": len(candidates),
            "delivered": delivered,
            "failed": failed,
            "dead": dead,
            "records": results,
            "skipped": False,
        }

    def purge(
        self,
        *,
        status: str = "delivered",
        older_than_seconds: float | None = None,
        allow_pending: bool = False,
        now: float | None = None,
    ) -> int:
        if status != "all" and status not in OUTBOX_STATUSES:
            raise AlertError(f"invalid purge status: {status!r}")
        if not isinstance(allow_pending, bool):
            raise AlertError("allow_pending must be a boolean")
        if status in (OUTBOX_PENDING, "all") and not allow_pending:
            raise AlertError(
                "pending records cannot be purged; pass allow_pending=True to confirm"
            )
        if older_than_seconds is not None and (
            not isinstance(older_than_seconds, (int, float))
            or isinstance(older_than_seconds, bool)
            or older_than_seconds < 0
        ):
            raise AlertError("older_than_seconds must be a non-negative number")
        current = float(self.clock() if now is None else now)
        kept: list[dict[str, Any]] = []
        removed = 0
        for record in self.records:
            age = current - float(record.get("updated_at", 0.0))
            matches_status = status == "all" or record.get("status") == status
            matches_age = older_than_seconds is None or age >= older_than_seconds
            if matches_status and matches_age:
                removed += 1
            else:
                kept.append(record)
        self.records = kept
        self.save()
        return removed

    def prune_retention(
        self,
        *,
        delivered_older_than_seconds: float | None = None,
        dead_older_than_seconds: float | None = None,
        now: float | None = None,
    ) -> dict[str, int]:
        """Remove delivered/dead records after their retention windows.

        Pending records are never removed by retention pruning.
        """
        for name, value in (
            ("delivered_older_than_seconds", delivered_older_than_seconds),
            ("dead_older_than_seconds", dead_older_than_seconds),
        ):
            if value is not None and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or value < 0
            ):
                raise AlertError(f"{name} must be a non-negative number")
        current = float(self.clock() if now is None else now)
        kept: list[dict[str, Any]] = []
        removed_delivered = 0
        removed_dead = 0
        for record in self.records:
            status = record.get("status")
            timestamp_field = "delivered_at" if status == OUTBOX_DELIVERED else "updated_at"
            timestamp = record.get(timestamp_field)
            if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
                timestamp = record.get("updated_at", 0.0)
            age = current - float(timestamp)
            if (
                status == OUTBOX_DELIVERED
                and delivered_older_than_seconds is not None
                and age >= delivered_older_than_seconds
            ):
                removed_delivered += 1
                continue
            if (
                status == OUTBOX_DEAD
                and dead_older_than_seconds is not None
                and age >= dead_older_than_seconds
            ):
                removed_dead += 1
                continue
            kept.append(record)
        self.records = kept
        self.save()
        return {
            "delivered": removed_delivered,
            "dead": removed_dead,
            "removed": removed_delivered + removed_dead,
        }

    def stats(self) -> dict[str, int]:
        counts = {OUTBOX_PENDING: 0, OUTBOX_DELIVERED: 0, OUTBOX_DEAD: 0}
        for record in self.records:
            status = record.get("status")
            if status in counts:
                counts[status] += 1
        return {
            "total": len(self.records),
            "pending": counts[OUTBOX_PENDING],
            "delivered": counts[OUTBOX_DELIVERED],
            "dead": counts[OUTBOX_DEAD],
        }

    def summary(self, *, now: float | None = None) -> dict[str, Any]:
        current = float(self.clock() if now is None else now)
        stats = self.stats()
        pending: list[dict[str, Any]] = []
        dead: list[dict[str, Any]] = []
        due_pending = 0
        next_due: float | None = None
        oldest_pending_age: float | None = None
        oldest_dead_age: float | None = None
        error_counts: dict[str, int] = {}
        for record in self.records:
            status = record.get("status")
            updated_at = float(record.get("updated_at", current))
            if status == OUTBOX_PENDING:
                pending.append(record)
                age = current - updated_at
                oldest_pending_age = age if oldest_pending_age is None else max(oldest_pending_age, age)
                next_attempt = record.get("next_attempt_at")
                if next_attempt is None or float(next_attempt) <= current:
                    due_pending += 1
                else:
                    next_due = float(next_attempt) if next_due is None else min(next_due, float(next_attempt))
                error = str(record.get("last_error") or "unknown")
                error_counts[error] = error_counts.get(error, 0) + 1
            elif status == OUTBOX_DEAD:
                dead.append(record)
                age = current - updated_at
                oldest_dead_age = age if oldest_dead_age is None else max(oldest_dead_age, age)
                error = str(record.get("last_error") or "unknown")
                error_counts[error] = error_counts.get(error, 0) + 1
        top_errors = sorted(error_counts.items(), key=lambda item: (-item[1], item[0]))[:5]
        return {
            **stats,
            "due_pending": due_pending,
            "oldest_pending_age_seconds": oldest_pending_age,
            "next_due_at": _iso(next_due) if next_due is not None else None,
            "next_due_in_seconds": (
                max(0.0, next_due - current) if next_due is not None else None
            ),
            "oldest_dead_age_seconds": oldest_dead_age,
            "top_errors": [{"error": error, "count": count} for error, count in top_errors],
        }

    def get(self, alert_id: str) -> dict[str, Any]:
        record = self._find(alert_id)
        if record is None:
            raise AlertError(f"outbox record not found: {alert_id}")
        return copy.deepcopy(record)

    def export_records(
        self,
        *,
        status: str | None = None,
        since: str | int | float | None = None,
        until: str | int | float | None = None,
        time_field: str = "updated_at",
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        if status is not None and status not in OUTBOX_STATUSES:
            raise AlertError(f"invalid outbox status filter: {status!r}")
        if time_field not in {"created_at", "updated_at", "delivered_at", "next_attempt_at"}:
            raise AlertError(f"invalid time field: {time_field!r}")
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
            raise AlertError("limit must be a non-negative integer")
        since_ts = _parse_time_bound(since, "since")
        until_ts = _parse_time_bound(until, "until")
        if since_ts is not None and until_ts is not None and since_ts > until_ts:
            raise AlertError("since must not be later than until")
        records: list[dict[str, Any]] = []
        for record in self.records:
            if status is not None and record.get("status") != status:
                continue
            value = record.get(time_field)
            if value is None:
                if since_ts is not None or until_ts is not None:
                    continue
                timestamp = None
            else:
                timestamp = float(value)
            if timestamp is not None:
                if since_ts is not None and timestamp < since_ts:
                    continue
                if until_ts is not None and timestamp > until_ts:
                    continue
            records.append(copy.deepcopy(record))
        records.sort(key=lambda item: float(item.get(time_field) or item.get("updated_at", 0.0)))
        if limit is not None:
            records = records[:limit]
        return records

    def prometheus_metrics(self, *, now: float | None = None) -> str:
        summary = self.summary(now=now)
        lines = [
            "# HELP rag_guard_alert_outbox_records Number of alert outbox records by status.",
            "# TYPE rag_guard_alert_outbox_records gauge",
        ]
        for status in (OUTBOX_PENDING, OUTBOX_DELIVERED, OUTBOX_DEAD):
            lines.append(
                f'rag_guard_alert_outbox_records{{status="{status}"}} {summary[status]}'
            )
        lines.extend(
            [
                "# HELP rag_guard_alert_outbox_due_pending Number of pending records ready for retry.",
                "# TYPE rag_guard_alert_outbox_due_pending gauge",
                f"rag_guard_alert_outbox_due_pending {summary['due_pending']}",
                "# HELP rag_guard_alert_outbox_oldest_pending_age_seconds Age of the oldest pending record.",
                "# TYPE rag_guard_alert_outbox_oldest_pending_age_seconds gauge",
                f"rag_guard_alert_outbox_oldest_pending_age_seconds {summary['oldest_pending_age_seconds'] or 0}",
                "# HELP rag_guard_alert_outbox_oldest_dead_age_seconds Age of the oldest dead-letter record.",
                "# TYPE rag_guard_alert_outbox_oldest_dead_age_seconds gauge",
                f"rag_guard_alert_outbox_oldest_dead_age_seconds {summary['oldest_dead_age_seconds'] or 0}",
            ]
        )
        next_due = summary.get("next_due_in_seconds")
        if next_due is not None:
            lines.extend(
                [
                    "# HELP rag_guard_alert_outbox_next_due_in_seconds Seconds until the next pending retry.",
                    "# TYPE rag_guard_alert_outbox_next_due_in_seconds gauge",
                    f"rag_guard_alert_outbox_next_due_in_seconds {next_due}",
                ]
            )
        return "\n".join(lines) + "\n"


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


class WebhookNonceCache:
    """In-memory single-process nonce replay cache.

    Multi-worker or multi-instance receivers should inject a shared cache that
    implements the same ``seen(nonce, ttl)`` contract, for example Redis.
    """

    def __init__(self, ttl: float = 300.0, clock: Callable[[], float] = time.time) -> None:
        if isinstance(ttl, bool) or not isinstance(ttl, int | float) or ttl <= 0:
            raise AlertError("nonce cache ttl must be positive")
        self.ttl = float(ttl)
        self.clock = clock
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen(self, nonce: str, ttl: float | None = None) -> bool:
        """Return True for a new nonce and False for a replay."""
        if not isinstance(nonce, str) or not nonce.strip():
            raise WebhookVerificationError("invalid_nonce", "nonce must be a non-empty string")
        if ttl is None:
            ttl = self.ttl
        if isinstance(ttl, bool) or not isinstance(ttl, int | float) or ttl <= 0:
            raise AlertError("nonce ttl must be positive")
        now = float(self.clock())
        with self._lock:
            self._prune_locked(now)
            if nonce in self._seen:
                return False
            self._seen[nonce] = now + float(ttl)
            return True

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, expires_at in self._seen.items() if expires_at <= now]
        for key in expired:
            self._seen.pop(key, None)


class WebhookAlertIdCache:
    """In-memory business alert_id idempotency cache.

    This cache is intentionally best-effort and single-process. A production
    receiver should use a shared store with atomic compare-and-set and keep
    the alert processing result/transaction tied to the alert_id.
    """

    def __init__(self, ttl: float = 3600.0, clock: Callable[[], float] = time.time) -> None:
        if isinstance(ttl, bool) or not isinstance(ttl, int | float) or ttl <= 0:
            raise AlertError("alert id cache ttl must be positive")
        self.ttl = float(ttl)
        self.clock = clock
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen(self, alert_id: str, ttl: float | None = None) -> bool:
        """Return True for a new alert_id and False for a duplicate."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise AlertError("alert_id must be a non-empty string")
        if ttl is None:
            ttl = self.ttl
        if isinstance(ttl, bool) or not isinstance(ttl, int | float) or ttl <= 0:
            raise AlertError("alert id ttl must be positive")
        now = float(self.clock())
        with self._lock:
            self._prune_locked(now)
            if alert_id in self._seen:
                return False
            self._seen[alert_id] = now + float(ttl)
            return True

    def release(self, alert_id: str) -> None:
        """Remove a reservation after processing failed so a retry can proceed."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise AlertError("alert_id must be a non-empty string")
        with self._lock:
            self._seen.pop(alert_id, None)

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, expires_at in self._seen.items() if expires_at <= now]
        for key in expired:
            self._seen.pop(key, None)


class WebhookVerifier:
    """Verify signed alert webhooks, timestamp freshness and nonce replay."""

    def __init__(
        self,
        secret: str | None = None,
        *,
        secrets: Mapping[str, str] | None = None,
        key_id: str = "default",
        max_age: float = 300.0,
        nonce_ttl: float | None = None,
        nonce_cache: WebhookNonceCache | None = None,
        allow_legacy_v1: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if secret is not None:
            if not isinstance(secret, str) or not secret:
                raise AlertError("webhook secret must be a non-empty string")
            resolved_secrets = {key_id: secret}
        elif secrets is not None:
            if not isinstance(secrets, Mapping) or not secrets:
                raise AlertError("secrets must be a non-empty mapping")
            resolved_secrets = {}
            for kid, value in secrets.items():
                if not isinstance(kid, str) or not kid.strip():
                    raise AlertError("secret key id must be a non-empty string")
                if not isinstance(value, str) or not value:
                    raise AlertError(f"secret for key {kid!r} must be a non-empty string")
                resolved_secrets[kid] = value
        else:
            raise AlertError("webhook verifier requires secret or secrets")
        if isinstance(max_age, bool) or not isinstance(max_age, int | float) or max_age <= 0:
            raise AlertError("max_age must be positive")
        if nonce_ttl is not None and (
            isinstance(nonce_ttl, bool) or not isinstance(nonce_ttl, int | float) or nonce_ttl <= 0
        ):
            raise AlertError("nonce_ttl must be positive")
        if not isinstance(allow_legacy_v1, bool):
            raise AlertError("allow_legacy_v1 must be a boolean")
        self.secrets = resolved_secrets
        self.max_age = float(max_age)
        self.nonce_ttl = float(nonce_ttl if nonce_ttl is not None else max_age)
        self.nonce_cache = nonce_cache or WebhookNonceCache(self.nonce_ttl, clock)
        self.allow_legacy_v1 = allow_legacy_v1
        self.clock = clock

    @staticmethod
    def _normalize_headers(headers: Mapping[str, Any] | Sequence[tuple[str, Any]]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        if hasattr(headers, "items"):
            items = headers.items()
        else:
            items = headers
        for key, value in items:
            if not isinstance(key, str) or not key:
                raise WebhookVerificationError("invalid_header", "header name must be a non-empty string")
            if not isinstance(value, str):
                raise WebhookVerificationError("invalid_header", f"header {key!r} value must be a string")
            lower_key = key.lower()
            if lower_key in normalized:
                raise WebhookVerificationError("duplicate_header", f"duplicate header {key!r}")
            normalized[lower_key] = value
        return normalized

    @staticmethod
    def _parse_signature(value: str) -> str:
        match = re.search(r"(?:^|[,;]\s*)sha256=([A-Fa-f0-9]{64})(?:[,;]|$)", value)
        if not match:
            raise WebhookVerificationError("invalid_signature", "missing or malformed sha256 signature")
        return match.group(1).lower()

    def verify(
        self,
        body: bytes | str,
        headers: Mapping[str, Any] | Sequence[tuple[str, Any]],
    ) -> dict[str, Any]:
        if isinstance(body, str):
            body = body.encode("utf-8")
        if not isinstance(body, bytes):
            raise WebhookVerificationError("invalid_body", "body must be bytes or str")
        normalized = self._normalize_headers(headers)
        timestamp_value = normalized.get("x-rag-guard-timestamp")
        if timestamp_value is None:
            raise WebhookVerificationError("missing_timestamp", "X-Rag-Guard-Timestamp is required")
        try:
            timestamp = int(timestamp_value.strip())
        except (AttributeError, ValueError) as exc:
            raise WebhookVerificationError("invalid_timestamp", "timestamp must be an integer") from exc
        if abs(float(self.clock()) - timestamp) > self.max_age:
            raise WebhookVerificationError("stale_timestamp", "webhook timestamp is outside the allowed window")

        key_id = normalized.get("x-rag-guard-key-id", "default")
        secret = self.secrets.get(key_id)
        if secret is None:
            raise WebhookVerificationError("unknown_key", f"unknown webhook key id {key_id!r}")

        signature_header = normalized.get("x-rag-guard-signature")
        if signature_header is None:
            raise WebhookVerificationError("missing_signature", "X-Rag-Guard-Signature is required")
        expected_signature = self._parse_signature(signature_header)

        nonce = normalized.get("x-rag-guard-nonce")
        if nonce is not None:
            version = "v2"
            try:
                body_text = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WebhookVerificationError("invalid_body", "body must be valid UTF-8") from exc
            signed_content = f"{timestamp}.{nonce}.{body_text}"
        else:
            if not self.allow_legacy_v1:
                raise WebhookVerificationError("missing_nonce", "v2 webhook requires X-Rag-Guard-Nonce")
            version = "v1"
            try:
                body_text = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WebhookVerificationError("invalid_body", "body must be valid UTF-8") from exc
            signed_content = f"{timestamp}.{body_text}"

        digest = hmac.new(secret.encode("utf-8"), signed_content.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, expected_signature):
            raise WebhookVerificationError("invalid_signature", "webhook signature does not match")

        if version == "v2" and not self.nonce_cache.seen(nonce, self.nonce_ttl):
            raise WebhookVerificationError("replayed_nonce", "webhook nonce has already been used")

        return {
            "key_id": key_id,
            "timestamp": timestamp,
            "nonce": nonce,
            "signature_version": version,
        }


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
        retry_max_delay: float | None = None,
        retry_jitter: float = 0.0,
        sleep: Callable[[float], None] = time.sleep,
        key_id: str = "default",
        signing_version: str = "v2",
        nonce_factory: Callable[[], str] | None = None,
        jitter_rng: Callable[[], float] = random.random,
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
        if retry_max_delay is not None and (
            isinstance(retry_max_delay, bool)
            or not isinstance(retry_max_delay, int | float)
            or retry_max_delay < 0
        ):
            raise AlertError("retry_max_delay must be non-negative or None")
        if (
            isinstance(retry_jitter, bool)
            or not isinstance(retry_jitter, int | float)
            or not 0 <= retry_jitter <= 1
        ):
            raise AlertError("retry_jitter must be between 0 and 1")
        if not callable(jitter_rng):
            raise AlertError("jitter_rng must be callable")
        if secret is not None and not isinstance(secret, str):
            raise AlertError("secret must be a string or None")
        if not isinstance(key_id, str) or not key_id.strip() or any(ch in key_id for ch in "\r\n:"):
            raise AlertError("key_id must be a non-empty string without CR/LF/colon")
        if signing_version not in ("v1", "v2"):
            raise AlertError("signing_version must be 'v1' or 'v2'")
        if nonce_factory is not None and not callable(nonce_factory):
            raise AlertError("nonce_factory must be callable")
        self.url = url
        self.secret = secret
        self.key_id = key_id
        self.signing_version = signing_version
        self.nonce_factory = nonce_factory
        self.timeout = float(timeout)
        self.retries = retries
        self.retry_backoff = float(retry_backoff)
        self.retry_max_delay = (
            None if retry_max_delay is None else float(retry_max_delay)
        )
        self.retry_jitter = float(retry_jitter)
        self.jitter_rng = jitter_rng
        self.sleep = sleep
        self.headers: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not key or any(ch in key for ch in "\r\n:"):
                raise AlertError("invalid HTTP header name")
            if not isinstance(value, str) or any(ch in value for ch in "\r\n"):
                raise AlertError("invalid HTTP header value")
            self.headers[key] = value

    def _headers(self, body: bytes, timestamp: str, nonce: str | None = None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "rag-guard-alerts/1.41.0",
            "X-Rag-Guard-Timestamp": timestamp,
        }
        if self.secret:
            headers["X-Rag-Guard-Key-Id"] = self.key_id
            if self.signing_version == "v2":
                if not nonce:
                    raise AlertError("v2 webhook signature requires a nonce")
                headers["X-Rag-Guard-Nonce"] = nonce
                signed_content = f"{timestamp}.{nonce}.{body.decode('utf-8')}"
            else:
                signed_content = f"{timestamp}.{body.decode('utf-8')}"
            digest = hmac.new(
                self.secret.encode("utf-8"), signed_content.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            headers["X-Rag-Guard-Signature"] = f"sha256={digest}"
        headers.update(self.headers)
        return headers

    def send(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        body = json.dumps(alert, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        last_error = "alert_delivery_failed"
        attempt_records: list[dict[str, Any]] = []
        for attempt in range(self.retries + 1):
            timestamp = str(int(time.time()))
            nonce = None
            if self.secret and self.signing_version == "v2":
                nonce = self.nonce_factory() if self.nonce_factory else secrets.token_hex(16)
                if not isinstance(nonce, str) or not nonce.strip():
                    raise AlertError("nonce_factory must return a non-empty string")
            request = urllib.request.Request(
                self.url,
                data=body,
                headers=self._headers(body, timestamp, nonce),
                method="POST",
            )
            retry_after: float | None = None
            attempt_record: dict[str, Any] = {"attempt": attempt + 1}
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                    status = int(getattr(response, "status", 200))
                    response_headers = getattr(response, "headers", None)
                    if response_headers is not None:
                        retry_after = _parse_retry_after(response_headers.get("Retry-After"))
                    with contextlib.suppress(Exception):
                        response.read(65536)
                attempt_record["status"] = status
                if retry_after is not None:
                    attempt_record["retry_after"] = retry_after
                attempt_records.append(attempt_record)
                if 200 <= status < 300:
                    return {
                        "ok": True,
                        "status": status,
                        "attempt": attempt + 1,
                        "attempts": attempt_records,
                    }
                last_error = f"http_status_{status}"
                attempt_record["error"] = last_error
                if status not in _RETRYABLE_STATUS or attempt == self.retries:
                    error = AlertError(last_error)
                    error.attempts = attempt_records
                    error.retry_after = retry_after
                    raise error
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                retry_after = _parse_retry_after(
                    exc.headers.get("Retry-After") if exc.headers is not None else None
                )
                last_error = f"http_status_{status}"
                attempt_record["status"] = status
                if retry_after is not None:
                    attempt_record["retry_after"] = retry_after
                attempt_record["error"] = last_error
                attempt_records.append(attempt_record)
                if status not in _RETRYABLE_STATUS or attempt == self.retries:
                    error = AlertError(last_error)
                    error.attempts = attempt_records
                    error.retry_after = retry_after
                    raise error from exc
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                last_error = "http_unreachable"
                attempt_record["error"] = last_error
                attempt_records.append(attempt_record)
                if attempt == self.retries:
                    error = AlertError(last_error)
                    error.attempts = attempt_records
                    error.retry_after = None
                    raise error from exc
            if attempt < self.retries:
                delay = _retry_delay(
                    attempt,
                    self.retry_backoff,
                    max_delay=self.retry_max_delay,
                    jitter=self.retry_jitter,
                    retry_after=retry_after,
                    rng=self.jitter_rng,
                )
                attempt_record["delay"] = delay
                self.sleep(delay)
        error = AlertError(last_error)
        error.attempts = attempt_records
        error.retry_after = None
        raise error


class AlertManager:
    """Match audit events, aggregate thresholds and deliver alerts."""

    def __init__(
        self,
        policy: AlertPolicy | Mapping[str, Any] | str | Path | None = None,
        *,
        sinks: Sequence[Any] | None = None,
        state_path: str | Path | None = None,
        outbox: AlertOutbox | None = None,
        outbox_path: str | Path | None = None,
        outbox_max_attempts: int = 5,
        outbox_retry_backoff: float = 30.0,
        outbox_retry_max_delay: float | None = None,
        outbox_retry_jitter: float = 0.0,
        clock: Callable[[], float] = time.time,
        outbox_jitter_rng: Callable[[], float] = random.random,
        cluster: Any | None = None,
        leader_name: str = "alert-dispatch",
        leader_ttl: float = 15.0,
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
        if outbox is not None:
            self.outbox = outbox
        elif outbox_path is not None:
            self.outbox = AlertOutbox(
                outbox_path,
                max_attempts=outbox_max_attempts,
                retry_backoff=outbox_retry_backoff,
                retry_max_delay=outbox_retry_max_delay,
                retry_jitter=outbox_retry_jitter,
                clock=clock,
                jitter_rng=outbox_jitter_rng,
            )
        else:
            self.outbox = None
        if cluster is not None and not callable(getattr(cluster, "acquire_leader", None)):
            raise AlertError("cluster must implement acquire_leader")
        if not isinstance(leader_name, str) or not leader_name.strip():
            raise AlertError("leader_name must be a non-empty string")
        if isinstance(leader_ttl, bool) or not isinstance(leader_ttl, int | float) or leader_ttl <= 0:
            raise AlertError("leader_ttl must be a positive number")
        self.cluster = cluster
        self.leader_name = leader_name.strip()
        self.leader_ttl = float(leader_ttl)

    def _acquire_dispatch_leader(self) -> tuple[bool, str | None, dict[str, Any] | None]:
        if self.cluster is None:
            return True, None, None
        try:
            acquired = self.cluster.acquire_leader(self.leader_name, ttl=self.leader_ttl)
        except Exception as exc:  # noqa: BLE001 - fail closed and report the lease error
            return False, f"leader_lease_error: {exc}", None
        if not acquired:
            return False, "not_leader", None
        leader = None
        try:
            leader = self.cluster.get_leader(self.leader_name)
        except Exception:  # noqa: BLE001 - lease already acquired; metadata is best effort
            leader = None
        return True, None, leader

    def process_event(self, event: Mapping[str, Any]) -> list[AlertResult]:
        results: list[AlertResult] = []
        if self.cluster is not None:
            allowed, reason, leader = self._acquire_dispatch_leader()
            if not allowed:
                return [
                    AlertResult(
                        rule_id="*",
                        skipped=True,
                        skip_reason=reason,
                        error=reason if reason and reason.startswith("leader_lease_error") else None,
                    )
                ]
        else:
            leader = None
        for rule in self.policy.enabled_rules():
            key = f"{rule.id}:{_fingerprint(rule, event)}"
            snapshot = json.loads(json.dumps(self.state.entries.get(key, {})))
            result = evaluate_rule(rule, event, self.state, now=self.clock())
            if result.alert is None:
                if self.state.path is not None:
                    self.state.save()
                results.append(result)
                continue

            if leader is not None and isinstance(leader, Mapping):
                result.alert["leader"] = {
                    "node_id": leader.get("holder"),
                    "token": leader.get("token"),
                    "expires_at": leader.get("expires_at"),
                }
            deliveries: list[dict[str, Any]] = []
            errors: list[str] = []
            retry_after: float | None = None
            for sink in self.sinks:
                try:
                    delivery = sink.send(result.alert)
                    if not isinstance(delivery, Mapping):
                        raise AlertError("sink returned a non-object result")
                    deliveries.append(dict(delivery))
                except Exception as exc:  # noqa: BLE001 - aggregate sink failures
                    errors.append(f"{type(exc).__name__}: {exc}")
                    deliveries.append({"ok": False, "error": str(exc)})
                    candidate = getattr(exc, "retry_after", None)
                    if retry_after is None and isinstance(candidate, int | float) and not isinstance(
                        candidate, bool
                    ):
                        retry_after = max(0.0, float(candidate))

            result.deliveries = deliveries
            if errors:
                # At-least-once: roll back threshold/cooldown state so a later
                # event can retry the same alert instead of silently losing it.
                if snapshot:
                    self.state.entries[key] = snapshot
                else:
                    self.state.entries.pop(key, None)
                result.error = "; ".join(errors)
                if self.outbox is not None:
                    try:
                        result.outbox = self.outbox.add(
                            result.alert,
                            error=result.error,
                            retry_after=retry_after,
                        )
                    except Exception as exc:  # noqa: BLE001 - keep scan alive
                        result.error = f"{result.error}; outbox_persist_failed: {exc}"
            else:
                if self.state.path is not None:
                    self.state.save()
                if self.outbox is not None:
                    alert_id = str(result.alert.get("alert_id", ""))
                    existing = self.outbox._find(alert_id) if alert_id else None
                    if existing is not None and existing.get("status") != OUTBOX_DELIVERED:
                        self.outbox.mark_delivered(
                            alert_id, deliveries[-1] if deliveries else {"ok": True}
                        )
            results.append(result)
        return results

    def process_events(self, events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        fired: list[dict[str, Any]] = []
        suppressed = 0
        skipped = 0
        matched = 0
        errors: list[str] = []
        for event in events:
            for result in self.process_event(event):
                if result.matched:
                    matched += 1
                if result.suppressed:
                    suppressed += 1
                if result.skipped:
                    skipped += 1
                if result.alert is not None:
                    fired.append(result.alert)
                if result.error:
                    errors.append(f"{result.rule_id}: {result.error}")
        summary = {
            "events": len(events),
            "matched": matched,
            "fired": len(fired),
            "suppressed": suppressed,
            "skipped_leader": skipped,
            "errors": errors,
            "alerts": fired,
            "ok": not errors,
        }
        if self.outbox is not None:
            summary["outbox"] = self.outbox.stats()
        return summary
