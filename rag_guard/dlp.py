"""Deterministic data-loss-prevention helpers: redact secrets in text and JSON-like objects."""

from __future__ import annotations

import re
from typing import Any, Iterable

# Ordered from most specific to most generic so composite secrets are removed first.
# Boundaries are ASCII identifier lookarounds rather than ``\b`` so a secret directly adjacent
# to CJK text (e.g. "密钥sk-...泄露") is still matched; ``\b`` treats CJK letters as word
# characters and silently missed that common Chinese-document shape.
_LEFT = r"(?<![A-Za-z0-9_])"
_RIGHT = r"(?![A-Za-z0-9_])"
_BUILTIN_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "label",
    ),
    (re.compile(rf"{_LEFT}sk-(?:proj-|ant-|live-)?[A-Za-z0-9][A-Za-z0-9_-]{{5,}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}(?:AKIA|ASIA)[0-9A-Z]{{16}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}github_pat_[A-Za-z0-9_]{{20,}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}xox[abprs]-[A-Za-z0-9-]{{10,}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}AIza[0-9A-Za-z_-]{{35}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}eyJ[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}{_RIGHT}"), "label"),
    (re.compile(rf"{_LEFT}Authorization:\s*Basic\s+[A-Za-z0-9+/=]{{8,}}", re.IGNORECASE), "basic_auth"),
    (re.compile(rf"{_LEFT}Bearer\s+[A-Za-z0-9._~+/=-]{{12,}}", re.IGNORECASE), "bearer"),
    # URL userinfo: keep only the host that follows.
    (re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+@"), "url_userinfo"),
    # Sensitive query parameters in URLs.
    (
        re.compile(
            r"([?&](?:api[_-]?key|token|access[_-]?token|secret|signature|sig|password|passwd|pwd)=)([^&#\s]+)",
            re.IGNORECASE,
        ),
        "query_param",
    ),
)


class Redactor:
    """Redact common secret shapes while preserving surrounding structure."""

    def __init__(self, label: str = "[REDACTED]", extra_patterns: Iterable[str] = ()) -> None:
        if not isinstance(label, str) or not label:
            raise ValueError("redaction label must be a non-empty string")
        self.label = label
        self._extra: list[re.Pattern[str]] = []
        for pattern in extra_patterns:
            try:
                self._extra.append(re.compile(pattern))
            except re.error as exc:
                raise ValueError(f"invalid extra DLP pattern {pattern!r}: {exc}") from exc

    def _apply(self, pattern: re.Pattern[str], text: str, replacement) -> tuple[str, int]:
        return pattern.subn(replacement, text)

    def redact_text(self, text: str) -> tuple[str, int]:
        """Return ``(redacted_text, match_count)``. Non-string input is returned unchanged."""
        if not isinstance(text, str) or not text:
            return text, 0
        label = self.label
        count = 0
        current = text

        for pattern, kind in _BUILTIN_RULES:
            if kind == "query_param":
                def replace_query(match: re.Match[str]) -> str:
                    nonlocal count
                    if match.group(2) == label:
                        return match.group(0)
                    count += 1
                    return f"{match.group(1)}{label}"

                current = pattern.sub(replace_query, current)
                continue
            if kind == "basic_auth":
                replacement = lambda _m: f"Authorization: Basic {label}"
            elif kind == "bearer":
                replacement = lambda _m: f"Bearer {label}"
            elif kind == "url_userinfo":
                replacement = lambda _m: f"{label}@"
            else:
                replacement = label
            current, n = self._apply(pattern, current, replacement)
            count += n

        for pattern in self._extra:
            current, n = self._apply(pattern, current, label)
            count += n
        return current, count

    def has_secret(self, text: str) -> bool:
        return self.redact_text(text)[1] > 0

    def redact_obj(self, value: Any) -> tuple[Any, int]:
        """Recursively redact strings in dict keys/values and list/tuple items.

        Reference cycles are replaced with the redaction label instead of recursing until
        ``RecursionError``; shared acyclic references are still traversed normally. Deep but
        acyclic structures keep their existing behaviour (callers such as the HTTP middleware
        treat ``RecursionError`` as an uninspectable response and fail closed).
        """
        return self._redact_obj(value, set())

    def _redact_obj(self, value: Any, active: set[int]) -> tuple[Any, int]:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, (dict, list, tuple)):
            ident = id(value)
            if ident in active:
                return self.label, 1
            active.add(ident)
            try:
                if isinstance(value, dict):
                    out: dict[Any, Any] = {}
                    total = 0
                    for key, item in value.items():
                        clean_key, key_count = self._redact_obj(key, active)
                        redacted, item_count = self._redact_obj(item, active)
                        out[clean_key] = redacted
                        total += key_count + item_count
                    return out, total
                if isinstance(value, list):
                    items = []
                    total = 0
                    for item in value:
                        redacted, n = self._redact_obj(item, active)
                        items.append(redacted)
                        total += n
                    return items, total
                items = []
                total = 0
                for item in value:
                    redacted, n = self._redact_obj(item, active)
                    items.append(redacted)
                    total += n
                return tuple(items), total
            finally:
                active.discard(ident)
        return value, 0


def redact_text(text: str, label: str = "[REDACTED]") -> tuple[str, int]:
    """Convenience wrapper for one-off redaction."""
    return Redactor(label=label).redact_text(text)