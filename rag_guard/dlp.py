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
# Literal secret shapes shared by output redaction (Redactor) and document scanning
# (scanner RG012_SECRET_LITERAL), so the two surfaces cannot drift apart.
_LITERAL_SECRET_RULES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    re.compile(rf"{_LEFT}sk-(?:proj-|ant-|live-)?[A-Za-z0-9][A-Za-z0-9_-]{{5,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{{16,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}whsec_[A-Za-z0-9_-]{{16,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}hf_[A-Za-z0-9]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}gsk_[A-Za-z0-9]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}npm_[A-Za-z0-9]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}pypi-[A-Za-z0-9_-]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}SG\.[A-Za-z0-9_-]{{16,}}\.[A-Za-z0-9_-]{{16,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}ya29\.[A-Za-z0-9_-]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}(?:AKIA|ASIA)[0-9A-Z]{{16}}{_RIGHT}"),
    re.compile(rf"{_LEFT}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}github_pat_[A-Za-z0-9_]{{20,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}(?:xox[abprs]|xapp)-[A-Za-z0-9-]{{10,}}{_RIGHT}"),
    re.compile(rf"{_LEFT}AIza[0-9A-Za-z_-]{{35}}{_RIGHT}"),
    re.compile(rf"{_LEFT}eyJ[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}{_RIGHT}"),
)

_BUILTIN_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    *((pattern, "label") for pattern in _LITERAL_SECRET_RULES),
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


# Normalized key suffixes treated as credential containers in structured objects. Keys are
# lowercased and stripped of separators/camelCase boundaries, so api_key / apiKey / X-API-Key
# and db_password / old-password all match; token_count / tokens / secretary / public_key do not.
_SENSITIVE_KEY_SUFFIXES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passcode",
        "passphrase",
        "secret",
        "apikey",
        "accesskey",
        "accesskeyid",
        "secretkey",
        "privatekey",
        "signingkey",
        "token",
        "authorization",
        "cookie",
        "sessionid",
    }
)


def _normalize_key_name(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def find_secret_literal_spans(
    text: str, extra_patterns: Iterable[str] = ()
) -> list[tuple[int, int]]:
    """Return deduplicated ``(start, end)`` spans for built-in and policy extra literal secrets."""
    if not isinstance(text, str) or not text:
        return []
    spans: set[tuple[int, int]] = set()
    for pattern in _LITERAL_SECRET_RULES:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                spans.add((match.start(), match.end()))
    for raw in extra_patterns or ():
        try:
            pattern = re.compile(raw)
        except (re.error, TypeError):
            continue
        for match in pattern.finditer(text):
            if match.end() > match.start():
                spans.add((match.start(), match.end()))
    return sorted(spans)


class Redactor:
    """Redact common secret shapes and credential-named fields while preserving structure."""

    def __init__(
        self,
        label: str = "[REDACTED]",
        extra_patterns: Iterable[str] = (),
        extra_sensitive_keys: Iterable[str] = (),
    ) -> None:
        if not isinstance(label, str) or not label:
            raise ValueError("redaction label must be a non-empty string")
        self.label = label
        self._extra: list[re.Pattern[str]] = []
        for pattern in extra_patterns:
            try:
                self._extra.append(re.compile(pattern))
            except re.error as exc:
                raise ValueError(f"invalid extra DLP pattern {pattern!r}: {exc}") from exc
        suffixes = set(_SENSITIVE_KEY_SUFFIXES)
        for key_name in extra_sensitive_keys:
            if not isinstance(key_name, str) or not key_name.strip():
                raise ValueError("extra_sensitive_keys entries must be non-empty strings")
            normalized = _normalize_key_name(key_name)
            if not normalized:
                raise ValueError(f"extra_sensitive_keys entry {key_name!r} has no letters or digits")
            suffixes.add(normalized)
        self._sensitive_key_suffixes = frozenset(suffixes)

    def is_sensitive_key(self, key: Any) -> bool:
        if not isinstance(key, str) or not key:
            return False
        normalized = _normalize_key_name(key)
        return bool(normalized) and any(
            normalized.endswith(suffix) for suffix in self._sensitive_key_suffixes
        )

    def redact_field(self, name: Any, value: Any) -> tuple[Any, int]:
        """Redact a named scalar field (e.g. an HTTP header value) by name and content."""
        if not isinstance(value, str):
            return value, 0
        if value and self.is_sensitive_key(name):
            return self.label, 1
        return self.redact_text(value)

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

    def find_secret_spans(self, text: str) -> list[tuple[int, int]]:
        """Return all built-in, policy-extra and structured-text secret match spans."""
        if not isinstance(text, str) or not text:
            return []
        spans: set[tuple[int, int]] = set()
        for pattern, _kind in _BUILTIN_RULES:
            for match in pattern.finditer(text):
                if match.end() > match.start():
                    spans.add((match.start(), match.end()))
        for pattern in self._extra:
            for match in pattern.finditer(text):
                if match.end() > match.start():
                    spans.add((match.start(), match.end()))
        return sorted(spans)

    def has_secret_across_boundary(self, prefix: str, suffix: str) -> bool:
        """Return True when a secret match starts in ``prefix`` and ends in ``suffix``."""
        if not isinstance(prefix, str) or not isinstance(suffix, str) or not prefix or not suffix:
            return False
        boundary = len(prefix)
        combined = prefix + suffix
        return any(start < boundary < end for start, end in self.find_secret_spans(combined))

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
                        if self.is_sensitive_key(key) and item is not None and item != "":
                            out[clean_key] = self.label
                            total += key_count + 1
                        else:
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