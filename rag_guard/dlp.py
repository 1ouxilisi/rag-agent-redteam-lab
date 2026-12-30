"""Deterministic data-loss-prevention helpers: redact secrets in text and JSON-like objects."""

from __future__ import annotations

import base64
import binascii
import csv
import html
import io
import json
import re
import unicodedata
from typing import Any, Iterable
from urllib.parse import quote_plus, unquote_plus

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

_BASIC_AUTH_RULE = re.compile(
    rf"{_LEFT}Authorization:\s*Basic\s+([A-Za-z0-9+/=]{{8,}})", re.IGNORECASE
)
_BEARER_RULE = re.compile(rf"{_LEFT}Bearer\s+([A-Za-z0-9._~+/=-]{{12,}})", re.IGNORECASE)
_URL_USERINFO_RULE = re.compile(r"(?<=://)([^/\s:@]+:[^/\s@]+)@")
_QUERY_PARAM_RULE = re.compile(
    r"([?&](?:api[_-]?key|token|access[_-]?token|secret|signature|sig|password|passwd|pwd)=)"
    r"([^&#\s)}>\"',;，；、）】]+)",
    re.IGNORECASE,
)
_QUERY_PARAM_RAW_RE = re.compile(
    r"([?&#])([^=&#\s]{1,128})=([^&#\s)}>\"',;，；、）】]*)"
)

# Characters that can split a keyword or secret without being visible. Kept independent of
# scanner's set (which classifies them as findings) because DLP only needs a readable view.
_DLP_INVISIBLE = frozenset(
    {
        "\u200b",
        "\u2060",
        "\ufeff",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u00ad",
        "\u200c",
        "\u200d",
    }
)
_HTML_ENTITY_ANY_RE = re.compile(
    r"&(?:#[xX][0-9a-fA-F]{1,6};?|#[0-9]{1,7};?|[A-Za-z][A-Za-z0-9]{1,31};)"
)
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_HTML_TAG_ANY_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*)?/?>")
# Inline Markdown emphasis/code delimiters are stripped in the matching view so model
# output such as ``**sk**-abc`` or ``ig`nore``` cannot split a secret/keyword. Underscore
# is deliberately kept because provider key shapes (``sk_live_...``) contain it.
_MARKDOWN_DELIMITERS = frozenset({"*", "`", "~"})
_PERCENT_BRACE_ESCAPE_RE = re.compile(r"%[uU]\{([0-9a-fA-F]{1,6})\}")
_CSS_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})(?:[ \t\n\r\f]+|;)")
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_BASE64_URLSAFE_TRANSLATION = str.maketrans("-_", "+/")
_BASE64_MAX_ROUNDS = 8
_BASE64_MIN_BYTES = 8


def _is_ignorable_char(ch: str) -> bool:
    """Whether a character can split a token without carrying semantic content."""
    return ch in _DLP_INVISIBLE or unicodedata.category(ch) in {"Mn", "Me", "Cf"}


def _b64_decode_token(token: str) -> bytes | None:
    """Decode one padded or unpadded standard/URL-safe Base64 token."""
    normalized = token.translate(_BASE64_URLSAFE_TRANSLATION)
    if len(normalized) % 4 == 1:
        return None
    try:
        return base64.b64decode(
            normalized + "=" * (-len(normalized) % 4), validate=True
        )
    except (binascii.Error, ValueError):
        return None


def _is_printable_utf8(data: bytes) -> bool:
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    return printable / max(1, len(decoded)) >= 0.85


def _iter_base64_layers(token: str) -> Iterable[bytes]:
    """Yield each valid, text-like Base64 layer, bounded by length and rounds."""
    current = token
    seen: set[str] = set()
    for _ in range(_BASE64_MAX_ROUNDS):
        if current in seen:
            break
        seen.add(current)
        raw = _b64_decode_token(current)
        if raw is None or len(raw) < _BASE64_MIN_BYTES or not _is_printable_utf8(raw):
            break
        yield raw
        try:
            current = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            break
        if not _BASE64_TOKEN_RE.fullmatch(current):
            break


def _decode_percent_brace(text: str, index: int) -> tuple[str, int] | None:
    """Decode ``%u{XXXX}`` / ``%U{XXXX}``, including a UTF-16 surrogate pair."""
    match = _PERCENT_BRACE_ESCAPE_RE.match(text, index)
    if match is None:
        return None
    code = int(match.group(1), 16)
    end = match.end()
    if 0xD800 <= code <= 0xDBFF:
        low_match = _PERCENT_BRACE_ESCAPE_RE.match(text, end)
        if low_match is not None:
            low = int(low_match.group(1), 16)
            if 0xDC00 <= low <= 0xDFFF:
                return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)), low_match.end()
    if code <= 0x10FFFF:
        return chr(code), end
    return None


def _decode_escape(text: str, index: int) -> tuple[str, int] | None:
    """Decode one backslash escape at ``index``; return (decoded, end_index) or None."""
    n = len(text)
    if text.startswith("\\u", index) and index + 6 <= n:
        hex_part = text[index + 2 : index + 6]
        if all(ch in _HEX_DIGITS for ch in hex_part):
            code = int(hex_part, 16)
            end = index + 6
            if 0xD800 <= code <= 0xDBFF and text.startswith("\\u", end) and end + 6 <= n:
                low_part = text[end + 2 : end + 6]
                if all(ch in _HEX_DIGITS for ch in low_part):
                    low = int(low_part, 16)
                    if 0xDC00 <= low <= 0xDFFF:
                        return chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)), end + 6
            return chr(code), end
    if text.startswith("\\u{", index):
        end = index + 3
        while end < n and text[end] in _HEX_DIGITS:
            end += 1
        if end < n and text[end] == "}" and 4 <= end - index <= 9:
            code = int(text[index + 3 : end], 16)
            if code <= 0x10FFFF:
                return chr(code), end + 1
    if text.startswith("\\U", index) and index + 10 <= n:
        hex_part = text[index + 2 : index + 10]
        if all(ch in _HEX_DIGITS for ch in hex_part):
            try:
                return chr(int(hex_part, 16)), index + 10
            except ValueError:
                return None
    if text.startswith("\\x", index) and index + 4 <= n:
        hex_part = text[index + 2 : index + 4]
        if all(ch in _HEX_DIGITS for ch in hex_part):
            return chr(int(hex_part, 16)), index + 4
    css_match = _CSS_ESCAPE_RE.match(text, index)
    if css_match is not None:
        code = int(css_match.group(1), 16)
        if code <= 0x10FFFF:
            return chr(code), css_match.end()
    return None


def _deobfuscate_once(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode mixed HTML/percent/Unicode escapes, strip invisibles, NFKC-normalize.

    Returns ``(decoded_text, source_spans)`` where ``source_spans[i]`` is the half-open
    original span that produced ``decoded_text[i]``. A single escaped character mixed into
    literal text (e.g. ``ign&#111;re``) is decoded, closing the partial-encoding bypass that
    run-only regexes missed.
    """
    out: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if _is_ignorable_char(ch):
            i += 1
            continue
        if ch == "\\":
            escaped = _decode_escape(text, i)
            if escaped is not None:
                decoded, end = escaped
                if not _is_ignorable_char(decoded):
                    out.append(decoded)
                    spans.append((i, end))
                i = end
                continue
        if ch == "%":
            brace_escape = _decode_percent_brace(text, i)
            if brace_escape is not None:
                decoded_char, end = brace_escape
                if not _is_ignorable_char(decoded_char):
                    out.append(decoded_char)
                    spans.append((i, end))
                i = end
                continue
        if (
            ch == "%"
            and i + 5 < n
            and text[i + 1].lower() == "u"
            and all(c in _HEX_DIGITS for c in text[i + 2 : i + 6])
        ):
            decoded_char = chr(int(text[i + 2 : i + 6], 16))
            if not _is_ignorable_char(decoded_char):
                out.append(decoded_char)
                spans.append((i, i + 6))
            i += 6
            continue
        if ch == "%" and i + 2 < n and text[i + 1] in _HEX_DIGITS and text[i + 2] in _HEX_DIGITS:
            j = i
            raw = bytearray()
            while (
                j + 2 < n
                and text[j] == "%"
                and text[j + 1] in _HEX_DIGITS
                and text[j + 2] in _HEX_DIGITS
            ):
                raw.append(int(text[j + 1 : j + 3], 16))
                j += 3
            decoded = bytes(raw).decode("utf-8", "replace")
            for item in decoded:
                if not _is_ignorable_char(item):
                    out.append(item)
                    spans.append((i, j))
            i = j
            continue
        if ch == "&":
            match = _HTML_ENTITY_ANY_RE.match(text, i)
            if match is not None:
                decoded = html.unescape(match.group(0))
                if decoded and decoded != match.group(0):
                    for item in decoded:
                        if not _is_ignorable_char(item):
                            out.append(item)
                            spans.append((i, match.end()))
                    i = match.end()
                    continue
        normalized = unicodedata.normalize("NFKC", ch)
        for item in normalized:
            if _is_ignorable_char(item):
                continue
            out.append(item)
            spans.append((i, i + 1))
        i += 1
    return "".join(out), spans


def deobfuscate_text(
    text: str, rounds: int = 8, *, strip_markup: bool = False
) -> tuple[str, list[tuple[int, int]]]:
    """Return a deobfuscated view plus original half-open spans for each output character.

    Up to ``rounds`` passes handle nested encodings (e.g. ``%252D``, ``%%2532...`` or
    ``&amp;#45;``); mapping is composed so callers can redact/report the original span
    without rewriting surrounding text. When ``strip_markup`` is true, simple HTML start,
    end and self-closing tags plus inline Markdown emphasis/code delimiters are dropped
    from the matching view (their original spans are folded away) so visible text split by
    inline markup (``ig<em></em>nore``, ``**ig**nore``, ``ig`nore` ``) is matched.
    """
    current = text
    spans = [(i, i + 1) for i in range(len(text))]
    for _ in range(max(1, rounds)):
        decoded, decoded_spans = _deobfuscate_once(current)
        if decoded == current:
            break
        composed: list[tuple[int, int]] = []
        for start, end in decoded_spans:
            if start >= end or start >= len(spans):
                continue
            composed.append((spans[start][0], spans[min(end, len(spans)) - 1][1]))
        current, spans = decoded, composed
    if strip_markup:
        masked = [False] * len(current)
        if "<" in current:
            for match in _HTML_TAG_ANY_RE.finditer(current):
                for index in range(match.start(), match.end()):
                    masked[index] = True
        kept = [
            index
            for index, ch in enumerate(current)
            if not masked[index] and ch not in _MARKDOWN_DELIMITERS
        ]
        if len(kept) != len(current):
            current = "".join(current[index] for index in kept)
            spans = [spans[index] for index in kept]
    return current, spans


def _merge_spans(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    ordered = sorted((start, end) for start, end in spans if end > start)
    merged: list[tuple[int, int]] = []
    for start, end in ordered:
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _decoded_to_original_spans(
    decoded_spans: Iterable[tuple[int, int]],
    source_spans: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    original: list[tuple[int, int]] = []
    for start, end in decoded_spans:
        if start >= end or start >= len(source_spans):
            continue
        orig_start = source_spans[start][0]
        orig_end = source_spans[min(end, len(source_spans)) - 1][1]
        if orig_end > orig_start:
            original.append((orig_start, orig_end))
    return original


def _expand_ignorable_edges(text: str, spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Consume combining/format characters attached to a redacted token's edges."""
    expanded: list[tuple[int, int]] = []
    for start, end in spans:
        while start > 0 and _is_ignorable_char(text[start - 1]):
            start -= 1
        while end < len(text) and _is_ignorable_char(text[end]):
            end += 1
        expanded.append((start, end))
    return expanded


def _literal_spans_on_decoded(
    text: str, extra_patterns: Iterable[re.Pattern[str]]
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in _LITERAL_SECRET_RULES:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                spans.append(match.span())
    for pattern in extra_patterns:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                spans.append(match.span())
    return spans


def _base64_secret_spans(
    text: str, extra_patterns: Iterable[re.Pattern[str]]
) -> list[tuple[int, int]]:
    """Map secrets found at any Base64 layer back to the original encoded token."""
    spans: list[tuple[int, int]] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if not re.search(r"[A-Za-z]", token):
            continue
        for layer in _iter_base64_layers(token):
            decoded = layer.decode("utf-8")
            layer_spans = _literal_spans_on_decoded(decoded, extra_patterns)
            if not layer_spans:
                continue
            # The whole encoded token is the opaque carrier. Replacing only a
            # substring would leave the secret recoverable from the remaining
            # Base64 alphabet, so redact the complete token once.
            spans.append(match.span())
            break
    return spans


def _redaction_spans_on_decoded(
    text: str, extra_patterns: Iterable[re.Pattern[str]], label: str
) -> list[tuple[int, int]]:
    """Return spans to redact in the deobfuscated view (prefix-preserving rules use groups)."""
    spans: list[tuple[int, int]] = []
    spans.extend(_literal_spans_on_decoded(text, extra_patterns))
    for pattern in (_BASIC_AUTH_RULE, _BEARER_RULE, _URL_USERINFO_RULE):
        for match in pattern.finditer(text):
            spans.append(match.span(1))
    for match in _QUERY_PARAM_RULE.finditer(text):
        if match.group(2) == label:
            continue
        spans.append(match.span(2))
    return spans


# Normalized key suffixes treated as credential containers in structured objects. Keys are
# lowercased and stripped of separators/camelCase boundaries, so api_key / apiKey / X-API-Key
# and db_password / old-password all match; token_count / tokens / secretary / public_key do not.
# English and common Chinese credential suffixes; normalization is NFKC + Unicode alnum.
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
        "密码",
        "口令",
        "密钥",
        "秘钥",
        "私钥",
        "令牌",
        "凭证",
        "凭据",
        "授权码",
        "会话id",
    }
)


def _normalize_key_name(key: str) -> str:
    normalized = unicodedata.normalize("NFKC", key).lower()
    return "".join(char for char in normalized if char.isalnum())


_UNICODE_PERCENT_ESCAPE_RE = re.compile(r"%[uU]([0-9a-fA-F]{4})")


def _decode_unicode_percent_escapes(text: str) -> str:
    """Decode non-standard JavaScript-style ``%uXXXX`` escapes used by some form parsers."""
    return _UNICODE_PERCENT_ESCAPE_RE.sub(
        lambda match: chr(int(match.group(1), 16)), text
    )


def _decode_form_key(raw_key: str) -> str:
    """Decode a form key, including multiply percent-encoded keys (bounded rounds)."""
    decoded = _decode_unicode_percent_escapes(unquote_plus(raw_key))
    for _ in range(8):
        candidate = _decode_unicode_percent_escapes(unquote_plus(decoded))
        if candidate == decoded:
            break
        decoded = candidate
    return decoded


def _decode_query_key(raw_key: str) -> str:
    """Decode a URL query key using the same entity/percent/Unicode layered view as text DLP."""
    decoded, _ = deobfuscate_text(raw_key, strip_markup=True)
    return _decode_form_key(decoded)


def find_secret_literal_spans(
    text: str, extra_patterns: Iterable[str] = ()
) -> list[tuple[int, int]]:
    """Return deduplicated ``(start, end)`` original spans for built-in/policy literal secrets.

    Detection runs on a deobfuscated view (mixed HTML/percent/Unicode escapes, invisible
    characters, NFKC forms); reported spans always point into the original ``text``.
    """
    if not isinstance(text, str) or not text:
        return []
    extra: list[re.Pattern[str]] = []
    for raw in extra_patterns or ():
        try:
            extra.append(re.compile(raw))
        except (re.error, TypeError):
            continue
    decoded, source_spans = deobfuscate_text(text, strip_markup=True)
    spans = _decoded_to_original_spans(_literal_spans_on_decoded(decoded, extra), source_spans)
    spans.extend(_base64_secret_spans(text, extra))
    spans = _expand_ignorable_edges(text, spans)
    return sorted(set(spans))


_JSON_FRAGMENT_FIELD_RE = re.compile(
    r'(?P<prefix>"(?P<key>(?:[^"\\\r\n]|\\.){1,128})"\s*:\s*)'
    r'(?P<value>"(?:\\.|[^"\\\r\n])*(?:"|(?=\r?$))|[^\s,}\]\[{"]+)',
    re.MULTILINE,
)


_XML_ATTRIBUTE_PATTERN = (
    r"(?:\s+(?:[^\W\d]|:)[\w.:-]*(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'=<>`]+))?)*"
)
_XML_FRAGMENT_ELEMENT_RE = re.compile(
    r"(?P<prefix><(?P<tag>(?:[^\W\d]|:)[\w.:-]*)" + _XML_ATTRIBUTE_PATTERN + r"\s*>)"
    r"(?:(?P<cdata_open><!\[CDATA\[)(?P<cdata_value>.*?)(?P<cdata_close>\]\]>)|(?P<value>[^<>]*))"
    r"(?P<close></(?P=tag)\s*>)",
    re.DOTALL,
)
_XML_START_TAG_RE = re.compile(
    r"<(?P<tag>(?:[^\W\d]|:)[\w.:-]*)(?P<attrs>"
    + _XML_ATTRIBUTE_PATTERN
    + r")\s*/?>",
    re.DOTALL,
)
_XML_ATTRIBUTE_RE = re.compile(
    r"(?P<name>(?:[^\W\d]|:)[\w.:-]*)"
    r"(?:(?P<eq>\s*=\s*)(?:\"(?P<dq>[^\"]*)\"|'(?P<sq>[^']*)'|(?P<unquoted>[^\s\"'=<>`]+)))?"
)


_YAML_KEY_PATTERN = (
    r'(?:"(?:[^"\\]|\\.){1,128}"|\'(?:[^\']|\'\'){1,128}\'|[^\W\d][\w./+=$@-]{0,127}(?:[ \t]+\w[\w./+=$@-]{0,127}){0,8})'
)
# YAML node properties may precede a key or value: tags (!!str, !custom, !<...>)
# and anchors (&name). Multiple properties are whitespace-separated.
_YAML_NODE_PROPERTY_PATTERN = r'(?:!!?[^\s#]+|&[^\s#]+)'
_YAML_NODE_PROPERTIES_PATTERN = (
    r'(?:' + _YAML_NODE_PROPERTY_PATTERN + r'[ \t]+)*'
)
_YAML_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<dash>(?:-[ \t]+)*)(?P<explicit>\?[ \t]+)?(?P<props>"
    + _YAML_NODE_PROPERTIES_PATTERN
    + r")(?P<key>"
    + _YAML_KEY_PATTERN
    + r')(?P<colon>[ \t]*:[ \t]*)(?P<value>[^\r\n]*)$'
)
_YAML_DOUBLE_QUOTED_RE = re.compile(
    r'^"(?P<inner>(?:\\.|[^"\\])*)"(?P<rest>[ \t]*(?:#.*)?)$'
)
_YAML_SINGLE_QUOTED_RE = re.compile(
    r"^'(?P<inner>(?:''|[^'])*)'(?P<rest>[ \t]*(?:#.*)?)$"
)
_YAML_PLAIN_COMMENT_RE = re.compile(r"^(?P<val>.*?)(?P<comment>[ \t]+#.*)?$")
_YAML_BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-]?\d?|\d[+-]?)?(?:[ \t]+#.*)?$")
_YAML_EXPLICIT_KEY_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<dash>(?:-[ \t]+)*)\?[ \t]+(?P<props>"
    + _YAML_NODE_PROPERTIES_PATTERN
    + r")(?P<key>"
    + _YAML_KEY_PATTERN
    + r")(?P<tail>[ \t]*(?:#.*)?)$"
)
_YAML_EXPLICIT_VALUE_RE = re.compile(
    r"^(?P<indent>[ \t]*):(?P<colon>[ \t]*)(?P<value>[^\r\n]*)$"
)
_YAML_EXPLICIT_BARE_KEY_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<dash>(?:-[ \t]+)*)\?[ \t]*(?:#.*)?$"
)


def _yaml_quoted_close_index(text: str, quote: str) -> int:
    """Return the index of the closing quote in an already-opened YAML scalar."""
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                return index
        elif char == "'":
            if index + 1 < length and text[index + 1] == "'":
                index += 2
                continue
            return index
        index += 1
    return -1


_YAML_SIMPLE_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\u0085",
    "_": "\u00a0",
    "L": "\u2028",
    "P": "\u2029",
}


def _decode_yaml_double_quoted(inner: str) -> str:
    """Decode YAML double-quoted escapes, including ``\\xXX`` and ``\\UXXXXXXXX``."""
    out: list[str] = []
    index = 0
    length = len(inner)
    while index < length:
        char = inner[index]
        if char != "\\" or index + 1 >= length:
            out.append(char)
            index += 1
            continue
        escape = inner[index + 1]
        simple = _YAML_SIMPLE_ESCAPES.get(escape)
        if simple is not None:
            out.append(simple)
            index += 2
            continue
        width = {"x": 2, "u": 4, "U": 8}.get(escape)
        if width is not None:
            digits = inner[index + 2 : index + 2 + width]
            if len(digits) == width and all(c in _HEX_DIGITS for c in digits):
                code = int(digits, 16)
                if code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF:
                    out.append(chr(code))
                    index += 2 + width
                    continue
        out.append("\\")
        out.append(escape)
        index += 2
    return "".join(out)


def _decode_yaml_like_key(raw_key: str) -> str:
    if len(raw_key) >= 2 and raw_key[0] == '"' and raw_key[-1] == '"':
        inner = raw_key[1:-1]
        try:
            decoded = json.loads(raw_key)
        except (TypeError, ValueError):
            return _decode_yaml_double_quoted(inner)
        return decoded if isinstance(decoded, str) else raw_key
    if len(raw_key) >= 2 and raw_key[0] == "'" and raw_key[-1] == "'":
        return raw_key[1:-1].replace("''", "'")
    return raw_key


_YAML_KEY_FULL_RE = re.compile(r"^(?:" + _YAML_KEY_PATTERN + r")$")


def _yaml_split_node_properties(text: str) -> tuple[str, str]:
    """Split leading YAML tags/anchors from a key or scalar value."""
    match = re.match(
        r"^(?P<props>" + _YAML_NODE_PROPERTIES_PATTERN + r")(?P<rest>.*)$",
        text,
        re.DOTALL,
    )
    if match is None:
        return "", text
    return match.group("props"), match.group("rest")
_YAML_FLOW_BLOCK_KEY_RE = re.compile(
    r"^[ \t]*(?:-[ \t]+)*(?P<props>"
    + _YAML_NODE_PROPERTIES_PATTERN
    + r")(?P<key>"
    + _YAML_KEY_PATTERN
    + r")[ \t]*:[ \t]*$"
)


def _yaml_quote_continuation_boundary(content: str, parent_indent: int) -> bool:
    """A document marker or sibling mapping entry ends a malformed/continued quote."""
    stripped = content.strip()
    if not stripped:
        return False
    if not content[:1].isspace() and (
        stripped in {"---", "..."} or stripped.startswith(("--- ", "... "))
    ):
        return True
    indent = len(content) - len(content.lstrip(" \t"))
    return indent <= parent_indent and _YAML_LINE_RE.match(content) is not None


def _yaml_flow_quote_starts(text: str, index: int) -> bool:
    """Quotes only start YAML flow scalars at a token boundary (not inside words like it's)."""
    if index == 0:
        return True
    return text[index - 1] in " \t\r\n{[,:"


def _yaml_flow_is_comment(text: str, index: int) -> bool:
    if text[index] != "#":
        return False
    if index == 0:
        return True
    return text[index - 1] in " \t\r\n"


def _yaml_flow_skip_comment(text: str, index: int) -> int:
    newline = text.find("\n", index)
    return len(text) if newline == -1 else newline


def _yaml_flow_find_close(text: str, start: int) -> int:
    """Return the index after the matching close bracket for a flow collection (may span lines)."""
    pairs = {"{": "}", "[": "]"}
    stack: list[str] = []
    quote: str | None = None
    index = start
    length = len(text)
    while index < length:
        char = text[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < length and text[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    quote = None
            index += 1
            continue
        if char == "#" and _yaml_flow_is_comment(text, index):
            index = _yaml_flow_skip_comment(text, index)
            continue
        if char in ("'", '"') and _yaml_flow_quote_starts(text, index):
            quote = char
        elif char in pairs:
            stack.append(pairs[char])
        elif char in ("}", "]"):
            if not stack or char != stack[-1]:
                return -1
            stack.pop()
            if not stack:
                return index + 1
        index += 1
    return -1


def _yaml_flow_collection_spans(text: str) -> list[tuple[int, int]]:
    """Find balanced top-level flow collections so block-mapping parsing can skip their lines."""
    spans: list[tuple[int, int]] = []
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < length and text[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    quote = None
            index += 1
            continue
        if char == "#" and _yaml_flow_is_comment(text, index):
            index = _yaml_flow_skip_comment(text, index)
            continue
        if char in ("'", '"') and _yaml_flow_quote_starts(text, index):
            quote = char
            index += 1
            continue
        if char in "{[":
            close = _yaml_flow_find_close(text, index)
            if close != -1:
                spans.append((index, close))
                index = close
                continue
        index += 1
    return spans


def _yaml_flow_line_overlaps(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(span_start < end and span_end > start for span_start, span_end in spans)


def _yaml_flow_block_key_prefix(text: str, opening_index: int) -> str | None:
    """Return the block mapping key that owns a flow collection, if braces follow its colon."""
    line_start = text.rfind("\n", 0, opening_index) + 1
    prefix = text[line_start:opening_index]
    match = _YAML_FLOW_BLOCK_KEY_RE.match(prefix)
    if match is not None:
        return match.group("key")
    if prefix.strip() or line_start == 0:
        return None
    previous = text[:line_start].rstrip("\r\n")
    if not previous:
        return None
    previous_line = previous.rsplit("\n", 1)[-1]
    match = _YAML_FLOW_BLOCK_KEY_RE.match(previous_line)
    return match.group("key") if match is not None else None


def _yaml_flow_entry_prefix(raw: str) -> tuple[str, str]:
    """Split leading whitespace/comment lines and sequence dashes from an entry's key part."""
    index = 0
    length = len(raw)
    while index < length:
        probe = index
        while probe < length and raw[probe] in " \t\r\n":
            probe += 1
        if probe < length and raw[probe] == "#":
            newline = raw.find("\n", probe)
            if newline == -1:
                return raw, ""
            index = newline + 1
            continue
        index = probe
        break
    prefix = raw[:index]
    rest = raw[index:]
    dash = re.match(r"^(?:-[ \t]+)+", rest)
    if dash is not None:
        prefix += dash.group(0)
        rest = rest[dash.end():]
    return prefix, rest


def _yaml_flow_split_entries(inner: str) -> list[str]:
    entries: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    index = 0
    length = len(inner)
    while index < length:
        char = inner[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < length and inner[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    quote = None
            index += 1
            continue
        if char == "#" and _yaml_flow_is_comment(inner, index):
            index = _yaml_flow_skip_comment(inner, index)
            continue
        if char in ("'", '"') and _yaml_flow_quote_starts(inner, index):
            quote = char
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            entries.append(inner[start:index])
            start = index + 1
        index += 1
    entries.append(inner[start:])
    return entries


def _yaml_flow_find_colon(entry: str) -> int:
    depth = 0
    quote: str | None = None
    index = 0
    length = len(entry)
    while index < length:
        char = entry[index]
        if quote is not None:
            if quote == "'":
                if char == "'":
                    if index + 1 < length and entry[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
            else:
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    quote = None
            index += 1
            continue
        if char == "#" and _yaml_flow_is_comment(entry, index):
            index = _yaml_flow_skip_comment(entry, index)
            continue
        if char in ("'", '"') and _yaml_flow_quote_starts(entry, index):
            quote = char
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            return index
        index += 1
    return -1


def _decode_json_fragment_key(raw_key: str) -> str:
    if "\\" not in raw_key:
        return raw_key
    try:
        decoded = json.loads(f'"{raw_key}"')
    except (TypeError, ValueError):
        return raw_key
    return decoded if isinstance(decoded, str) else raw_key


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
        """Redact a named scalar field (e.g. an HTTP header value) by name and content.

        Credential-named non-empty fields are replaced whole; other string values are
        scanned for text secrets plus conservative JSON/XML-like credential fields.
        """
        if not isinstance(value, str):
            return value, 0
        if value and self.is_sensitive_key(name):
            return self.label, 1
        return self.redact_json_fragment(value)

    def _query_credential_spans(self, text: str) -> list[tuple[int, int]]:
        """Return raw-text spans of query values owned by credential-named keys.

        Scanning the raw text before deobfuscation keeps percent-encoded separators such as
        ``%26``/``%23`` inside a value from truncating the redacted span. Key names still use
        the layered entity/percent/``%uXXXX`` decoding view and the same sensitive suffixes
        (including Chinese and ``extra_sensitive_keys``) as structured fields.
        """
        spans: list[tuple[int, int]] = []
        for match in _QUERY_PARAM_RAW_RE.finditer(text):
            raw_value = match.group(3)
            if not raw_value or raw_value == self.label:
                continue
            if self.is_sensitive_key(_decode_query_key(match.group(2))):
                spans.append(match.span(3))
        return spans

    def redact_text(self, text: str) -> tuple[str, int]:
        """Return ``(redacted_text, match_count)``. Non-string input is returned unchanged."""
        if not isinstance(text, str) or not text:
            return text, 0
        clean = text
        query_spans = self._query_credential_spans(clean)
        if query_spans:
            pieces: list[str] = []
            cursor = 0
            for start, end in query_spans:
                pieces.append(clean[cursor:start])
                pieces.append(self.label)
                cursor = end
            pieces.append(clean[cursor:])
            clean = "".join(pieces)
        decoded, source_spans = deobfuscate_text(clean, strip_markup=True)
        decoded_spans = _redaction_spans_on_decoded(decoded, self._extra, self.label)
        decoded_spans.extend(_base64_secret_spans(clean, self._extra))
        merged = _merge_spans(
            _expand_ignorable_edges(
                text,
                _decoded_to_original_spans(decoded_spans, source_spans),
            )
        )
        if not merged:
            return clean, len(query_spans)
        pieces = []
        cursor = 0
        for start, end in merged:
            pieces.append(clean[cursor:start])
            pieces.append(self.label)
            cursor = end
        pieces.append(clean[cursor:])
        return "".join(pieces), len(query_spans) + len(merged)

    def redact_json_like_fields(self, text: str) -> tuple[str, int]:
        """Conservatively redact scalar values of quoted credential-like keys in raw text.

        Used as the malformed-JSON fallback after normal text-shape DLP. Only quoted keys
        followed by ``:`` and a scalar value are redacted, so ordinary prose such as
        ``password: hunter2`` is still left to text-shape DLP rather than being broadly matched.
        """
        if not isinstance(text, str) or not text or '"' not in text:
            return text, 0
        clean = text
        extra = 0

        def replace(match: re.Match[str]) -> str:
            nonlocal extra
            key = _decode_json_fragment_key(match.group("key"))
            if not self.is_sensitive_key(key):
                return match.group(0)
            raw_value = match.group("value")
            if raw_value.startswith('"'):
                inner = raw_value[1:-1] if raw_value.endswith('"') and len(raw_value) >= 2 else raw_value[1:]
                if not inner or inner == self.label:
                    return match.group(0)
                replacement = json.dumps(self.label, ensure_ascii=False)
            else:
                if raw_value == "null" or raw_value == self.label:
                    return match.group(0)
                replacement = self.label
            extra += 1
            return match.group("prefix") + replacement

        clean = _JSON_FRAGMENT_FIELD_RE.sub(replace, clean)
        return clean, extra

    def redact_xml_like_fields(self, text: str) -> tuple[str, int]:
        """Conservatively redact scalar text of credential-named XML-like elements.

        Matches balanced ``<tag ...>value</tag>`` elements (including namespace prefixes,
        attributes and CDATA sections) whose local element name is credential-like after
        the same suffix normalization as JSON/form fields. Element text and
        credential-like start-tag attributes are redacted (including self-closing tags and
        attributes containing ``>``); tags, quotes and unrelated attributes are preserved.
        """
        if not isinstance(text, str) or not text or "<" not in text:
            return text, 0
        clean = text
        extra = 0

        def replace(match: re.Match[str]) -> str:
            nonlocal extra
            tag = match.group("tag")
            local = tag.rsplit(":", 1)[-1]
            if not self.is_sensitive_key(local):
                return match.group(0)
            cdata_open = match.group("cdata_open")
            if cdata_open is not None:
                inner = match.group("cdata_value") or ""
                if not inner.strip() or inner.strip() == self.label:
                    return match.group(0)
                replacement = f"{cdata_open}{self.label}{match.group('cdata_close')}"
            else:
                inner = match.group("value") or ""
                if not inner.strip() or inner.strip() == self.label:
                    return match.group(0)
                replacement = self.label
            extra += 1
            return match.group("prefix") + replacement + match.group("close")

        clean = _XML_FRAGMENT_ELEMENT_RE.sub(replace, clean)
        clean, attr_extra = self.redact_xml_like_attributes(clean)
        return clean, extra + attr_extra

    def redact_xml_like_attributes(self, text: str) -> tuple[str, int]:
        """Conservatively redact credential-named XML/HTML attribute values.

        Covers attributes whose own local name is credential-like (``token="..."``,
        ``data-api-key="..."``), ``value``/``content`` attributes on an element whose
        ``name``/``id``/``key`` attribute is credential-like (``<input name="password"
        value="...">``, ``<input type="password" value="...">``), and ``value``/``content``
        attributes on a credential-named element. Quotes, whitespace and other attributes
        are preserved; empty values and already-redacted labels are skipped.
        """
        if not isinstance(text, str) or not text or "<" not in text or "=" not in text:
            return text, 0
        total = 0

        def replace_tag(tag_match: re.Match[str]) -> str:
            nonlocal total
            attrs_raw = tag_match.group("attrs")
            if "=" not in attrs_raw:
                return tag_match.group(0)
            tag_local = tag_match.group("tag").rsplit(":", 1)[-1]
            tag_sensitive = self.is_sensitive_key(tag_local)
            attr_matches = list(_XML_ATTRIBUTE_RE.finditer(attrs_raw))
            if not attr_matches:
                return tag_match.group(0)
            parsed: list[tuple[re.Match[str], str, str, str]] = []
            indicator_sensitive = False
            for attr_match in attr_matches:
                attr_name = attr_match.group("name")
                attr_local = attr_name.rsplit(":", 1)[-1]
                if attr_match.group("eq") is None:
                    value = ""
                elif attr_match.group("dq") is not None:
                    value = attr_match.group("dq")
                elif attr_match.group("sq") is not None:
                    value = attr_match.group("sq")
                else:
                    value = attr_match.group("unquoted")
                parsed.append((attr_match, attr_name, attr_local, value))
                if attr_match.group("eq") is None:
                    continue
                lowered = attr_local.lower()
                decoded_value = html.unescape(value)
                if lowered in {"name", "id", "key"} and self.is_sensitive_key(decoded_value):
                    indicator_sensitive = True
                elif lowered == "type" and decoded_value.strip().lower() == "password":
                    indicator_sensitive = True
            if not indicator_sensitive and not tag_sensitive and not any(
                self.is_sensitive_key(attr_local) for _, _, attr_local, _ in parsed
            ):
                return tag_match.group(0)
            out = attrs_raw
            changed = False
            for attr_match, _, attr_local, value in reversed(parsed):
                lowered = attr_local.lower()
                should_redact = (
                    self.is_sensitive_key(attr_local)
                    or (indicator_sensitive and lowered in {"value", "content"})
                    or (tag_sensitive and lowered in {"value", "content", "data", "text"})
                )
                if attr_match.group("eq") is None:
                    continue
                if not should_redact or not value.strip() or value.strip() == self.label:
                    continue
                attr_text = attr_match.group(0)
                if attr_match.group("dq") is not None:
                    field = "dq"
                elif attr_match.group("sq") is not None:
                    field = "sq"
                else:
                    field = "unquoted"
                start = attr_match.start(field) - attr_match.start()
                end = attr_match.end(field) - attr_match.start()
                new_attr_text = attr_text[:start] + self.label + attr_text[end:]
                rel_start = attr_match.start()
                rel_end = attr_match.end()
                out = out[:rel_start] + new_attr_text + out[rel_end:]
                changed = True
                total += 1
            if not changed:
                return tag_match.group(0)
            return tag_match.group(0)[: tag_match.start("attrs") - tag_match.start()] + out + tag_match.group(0)[tag_match.end("attrs") - tag_match.start() :]

        clean = _XML_START_TAG_RE.sub(replace_tag, text)
        return clean, total

    def redact_yaml_like_fields(self, text: str) -> tuple[str, int]:
        """Conservatively redact credential values in YAML block-mapping lines.

        Handles same-line scalar values (plain, single-quoted, double-quoted, with trailing
        comments), optional ``- `` sequence prefixes, quoted keys and ``|``/``>`` literal
        block scalars, nested block containers (mapping or sequence) owned by a sensitive
        key (collapsed to a single ``key: [REDACTED]`` line, including same-indent sequence
        items and key-line comments), plus flow mappings/sequences (single-line and
        multi-line: ``{password: x}``, ``[{user: a, token: t}]``, nested flow collections,
        flow collections owned by a sensitive block key or sequence item). Non-sensitive
        keys, empty/null values, already-redacted labels and ordinary text lines are
        preserved. Multi-line single/double-quoted scalars under a sensitive key
        (including escaped/doubled quotes and trailing comments) are collapsed to one
        quoted ``[REDACTED]`` line; malformed closing tails are dropped and unclosed
        quotes are folded through the next sibling key/document boundary or EOF.
        Multi-line plain scalars under a sensitive key fold all indented continuation
        lines (including intervening blank lines) into one ``key: [REDACTED]`` line.
        Null, tilde and empty quoted scalars with an indented continuation block also
        collapse to ``key: [REDACTED]`` while preserving a same-line comment.
        YAML explicit block-mapping keys (``? password`` followed by a same-indent
        ``: hunter2`` value line, optional ``- `` sequence prefix) keep their original
        key line, intervening blank/comment lines and quoting style, while scalar,
        block-scalar and nested-container values are collapsed to ``: [REDACTED]``.
        YAML node properties (tags such as ``!!str``/``!custom`` and anchors ``&name``)
        before keys or values do not bypass credential matching and are preserved in
        output. Plain keys may contain path/connector symbols (``/``, ``+``, ``$``,
        ``@``, ``=``) in block mappings, sequence items, explicit keys and flow mappings.
        Plain and quoted explicit keys continued over indented lines (``? api`` +
        ``  key`` / ``? "client`` + ``  secret"``), including keys that start on the
        line after a bare ``?``, are decoded and matched as one key.
        Flow explicit keys (``{? password: hunter}``) and flow mapping keys whose
        quoted name spans multiple lines are redacted as well.
        """
        if not isinstance(text, str) or not text or ":" not in text:
            return text, 0

        def split_line(line: str) -> tuple[str, str, str]:
            if line.endswith("\r\n"):
                return line[:-2], "\r\n", "\r\n"
            if line.endswith("\n"):
                return line[:-1], "\n", "\n"
            if line.endswith("\r"):
                return line[:-1], "\r", "\r"
            return line, "", ""

        lines = text.splitlines(keepends=True)
        flow_spans = _yaml_flow_collection_spans(text)
        line_offsets: list[int] = []
        offset = 0
        for item in lines:
            line_offsets.append(offset)
            offset += len(item)
        out: list[str] = []
        total = 0
        index = 0

        while index < len(lines):
            line = lines[index]
            line_start = line_offsets[index]
            line_end = line_start + len(line)
            if flow_spans and _yaml_flow_line_overlaps(flow_spans, line_start, line_end):
                out.append(line)
                index += 1
                continue
            content, newline, _ = split_line(line)
            explicit_match = _YAML_EXPLICIT_KEY_RE.match(content)
            bare_match = (
                _YAML_EXPLICIT_BARE_KEY_RE.match(content)
                if explicit_match is None
                else None
            )
            explicit_quoted_open = None
            if explicit_match is None and bare_match is None:
                explicit_quoted_open = re.match(
                    r"^(?P<indent>[ \t]*)(?P<dash>(?:-[ \t]+)*)\?[ \t]+"
                    r"(?P<props>" + _YAML_NODE_PROPERTIES_PATTERN + r")"
                    r"(?P<quote>[\"'])(?P<rest>[^\r\n]*)$",
                    content,
                )
            if (
                explicit_match is not None
                or bare_match is not None
                or explicit_quoted_open is not None
            ):
                explicit_redacted = False
                marker_match = (
                    explicit_match
                    if explicit_match is not None
                    else (
                        bare_match
                        if bare_match is not None
                        else explicit_quoted_open
                    )
                )
                assert marker_match is not None
                mapping_indent = len(marker_match.group("indent")) + len(
                    marker_match.group("dash")
                )
                explicit_key_raw = (
                    explicit_match.group("key") if explicit_match is not None else None
                )
                probe = index + 1
                if explicit_match is not None:
                    raw_key = explicit_match.group("key")
                    if raw_key[:1] not in ('"', "'"):
                        parts: list[str] = []
                        look = index + 1
                        while look < len(lines):
                            cont_content, _, _ = split_line(lines[look])
                            if not cont_content.strip():
                                look += 1
                                continue
                            if cont_content.lstrip(" \t").startswith("#"):
                                break
                            cont_indent = len(cont_content) - len(
                                cont_content.lstrip(" \t")
                            )
                            if cont_indent <= mapping_indent:
                                break
                            cont_part = re.sub(
                                r"[ \t]+#.*$", "", cont_content.strip()
                            ).strip()
                            if cont_part:
                                parts.append(cont_part)
                            look += 1
                        if parts:
                            explicit_key_raw = raw_key + " " + " ".join(parts)
                            probe = look
                if bare_match is not None:
                    while probe < len(lines):
                        key_candidate, _, _ = split_line(lines[probe])
                        if key_candidate.strip() and not key_candidate.lstrip(
                            " \t"
                        ).startswith("#"):
                            break
                        probe += 1
                    if probe < len(lines):
                        key_line = probe
                        key_candidate, _, _ = split_line(lines[key_line])
                        key_candidate_stripped = key_candidate.strip()
                        _, key_candidate_stripped = _yaml_split_node_properties(
                            key_candidate_stripped
                        )
                        key_candidate_indent = len(key_candidate) - len(
                            key_candidate.lstrip(" \t")
                        )
                        if key_candidate_indent > mapping_indent:
                            quote_char = key_candidate_stripped[:1]
                            if quote_char in ('"', "'"):
                                accumulated = key_candidate_stripped[1:]
                                close_index = _yaml_quoted_close_index(
                                    accumulated, quote_char
                                )
                                last_line = key_line
                                while (
                                    close_index == -1
                                    and last_line + 1 < len(lines)
                                ):
                                    next_content, _, _ = split_line(
                                        lines[last_line + 1]
                                    )
                                    next_indent = len(next_content) - len(
                                        next_content.lstrip(" \t")
                                    )
                                    if (
                                        next_content.strip()
                                        and next_indent <= mapping_indent
                                    ):
                                        break
                                    last_line += 1
                                    next_part = (
                                        next_content.strip()
                                        if next_content.strip()
                                        else ""
                                    )
                                    accumulated += " " + next_part
                                    close_index = _yaml_quoted_close_index(
                                        accumulated, quote_char
                                    )
                                if close_index != -1:
                                    inner = accumulated[:close_index]
                                    trailing = accumulated[close_index + 1 :].strip()
                                    quoted_fragment = (
                                        quote_char + inner + quote_char
                                    )
                                    quoted_re = (
                                        _YAML_DOUBLE_QUOTED_RE
                                        if quote_char == '"'
                                        else _YAML_SINGLE_QUOTED_RE
                                    )
                                    if (
                                        quoted_re.match(
                                            quoted_fragment + trailing
                                        )
                                        is not None
                                    ):
                                        explicit_key_raw = quoted_fragment
                                        probe = last_line
                            else:
                                bare_key = re.match(
                                    r"^(?P<key>"
                                    + _YAML_KEY_PATTERN
                                    + r")(?P<tail>[ \t]*(?:#.*)?)$",
                                    key_candidate_stripped,
                                )
                                if bare_key is not None:
                                    explicit_key_raw = bare_key.group("key")
                                    parts: list[str] = []
                                    look = key_line + 1
                                    while look < len(lines):
                                        cont_content, _, _ = split_line(lines[look])
                                        if not cont_content.strip():
                                            look += 1
                                            continue
                                        if cont_content.lstrip(" \t").startswith(
                                            "#"
                                        ):
                                            break
                                        cont_indent = len(cont_content) - len(
                                            cont_content.lstrip(" \t")
                                        )
                                        if cont_indent <= mapping_indent:
                                            break
                                        cont_part = re.sub(
                                            r"[ \t]+#.*$", "", cont_content.strip()
                                        ).strip()
                                        if cont_part:
                                            parts.append(cont_part)
                                        look += 1
                                    if parts:
                                        explicit_key_raw = (
                                            bare_key.group("key")
                                            + " "
                                            + " ".join(parts)
                                        )
                                        probe = look - 1
                    probe += 1
                if explicit_quoted_open is not None:
                    quote_char = explicit_quoted_open.group("quote")
                    first_rest = explicit_quoted_open.group("rest")
                    accumulated = first_rest
                    close_index = _yaml_quoted_close_index(first_rest, quote_char)
                    last_line = index
                    while close_index == -1 and last_line + 1 < len(lines):
                        next_content, _, _ = split_line(lines[last_line + 1])
                        next_indent = len(next_content) - len(
                            next_content.lstrip(" \t")
                        )
                        if next_content.strip() and next_indent <= mapping_indent:
                            break
                        last_line += 1
                        next_part = next_content.strip() if next_content.strip() else ""
                        accumulated += " " + next_part
                        close_index = _yaml_quoted_close_index(
                            accumulated, quote_char
                        )
                    if close_index != -1:
                        inner = accumulated[:close_index]
                        trailing = accumulated[close_index + 1 :].strip()
                        quoted_fragment = quote_char + inner + quote_char
                        quoted_re = (
                            _YAML_DOUBLE_QUOTED_RE
                            if quote_char == '"'
                            else _YAML_SINGLE_QUOTED_RE
                        )
                        if quoted_re.match(quoted_fragment + trailing) is not None:
                            explicit_key_raw = quoted_fragment
                            probe = last_line + 1
                if explicit_key_raw is not None and self.is_sensitive_key(
                    _decode_yaml_like_key(explicit_key_raw)
                ):
                    while probe < len(lines):
                        skipped_content, _, _ = split_line(lines[probe])
                        if skipped_content.strip() and not skipped_content.lstrip(
                            " \t"
                        ).startswith("#"):
                            break
                        probe += 1
                    if probe < len(lines):
                        value_content, value_newline, _ = split_line(lines[probe])
                        value_match = _YAML_EXPLICIT_VALUE_RE.match(value_content)
                        if (
                            value_match is not None
                            and len(value_match.group("indent")) == mapping_indent
                        ):
                            raw_val = value_match.group("value")
                            value_props, val = _yaml_split_node_properties(
                                raw_val.lstrip(" \t")
                            )
                            comment = ""
                            quote = ""
                            has_value = True
                            if not val:
                                has_value = False
                            elif val.startswith("#"):
                                comment = " " + val.strip()
                                has_value = False
                            elif val[:1] in ('"', "'"):
                                quote = val[0]
                                dq = (
                                    _YAML_DOUBLE_QUOTED_RE.match(val)
                                    if quote == '"'
                                    else None
                                )
                                sq = (
                                    _YAML_SINGLE_QUOTED_RE.match(val)
                                    if quote == "'"
                                    else None
                                )
                                quoted = dq if dq is not None else sq
                                if quoted is not None:
                                    if (
                                        quoted.group("inner")
                                        and quoted.group("inner") != self.label
                                    ):
                                        rest = quoted.group("rest").strip()
                                        if rest:
                                            comment = " " + rest
                                    else:
                                        has_value = False
                            else:
                                plain = _YAML_PLAIN_COMMENT_RE.match(val)
                                scalar = (
                                    plain.group("val").strip()
                                    if plain is not None
                                    else val.strip()
                                )
                                comment_part = (
                                    (plain.group("comment") or "").strip()
                                    if plain is not None
                                    else ""
                                )
                                if comment_part:
                                    comment = " " + comment_part
                                if (
                                    not scalar
                                    or scalar.lower() in {"null", "~"}
                                    or scalar == self.label
                                ):
                                    has_value = False
                            if has_value:
                                last_consumed = probe
                                child_probe = probe + 1
                                while child_probe < len(lines):
                                    child_content, _, _ = split_line(lines[child_probe])
                                    if not child_content.strip():
                                        child_probe += 1
                                        continue
                                    child_indent = len(child_content) - len(
                                        child_content.lstrip(" \t")
                                    )
                                    if child_indent <= mapping_indent:
                                        break
                                    last_consumed = child_probe
                                    child_probe += 1
                                wrapped = (
                                    quote + self.label + quote if quote else self.label
                                )
                                out.extend(lines[index:probe])
                                out.append(
                                    value_content[:mapping_indent]
                                    + ": "
                                    + value_props
                                    + wrapped
                                    + comment
                                    + value_newline
                                )
                                total += 1
                                index = last_consumed + 1
                                explicit_redacted = True
                            else:
                                last_child: int | None = None
                                child_probe = probe + 1
                                while child_probe < len(lines):
                                    child_content, _, _ = split_line(lines[child_probe])
                                    if not child_content.strip() or child_content.lstrip(
                                        " \t"
                                    ).startswith("#"):
                                        child_probe += 1
                                        continue
                                    child_indent = len(child_content) - len(
                                        child_content.lstrip(" \t")
                                    )
                                    child_rest = child_content[child_indent:]
                                    is_child = child_indent > mapping_indent or (
                                        child_indent == mapping_indent
                                        and (
                                            child_rest.startswith("- ")
                                            or child_rest.rstrip() == "-"
                                        )
                                    )
                                    if not is_child:
                                        break
                                    last_child = child_probe
                                    child_probe += 1
                                if last_child is not None:
                                    wrapped = (
                                        quote + self.label + quote
                                        if quote
                                        else self.label
                                    )
                                    out.extend(lines[index:probe])
                                    out.append(
                                        value_content[:mapping_indent]
                                        + ": "
                                        + value_props
                                        + wrapped
                                        + comment
                                        + value_newline
                                    )
                                    total += 1
                                    index = last_child + 1
                                    explicit_redacted = True
                if explicit_redacted:
                    continue
                out.append(line)
                index += 1
                continue
            match = _YAML_LINE_RE.match(content)
            if match is None:
                out.append(line)
                index += 1
                continue
            raw_key = match.group("key")
            key_props = match.group("props") or ""
            explicit_marker = match.group("explicit") or ""
            key_prefix = (
                match.group("indent")
                + match.group("dash")
                + explicit_marker
                + key_props
                + raw_key
            )
            key = _decode_yaml_like_key(raw_key)
            if not self.is_sensitive_key(key):
                out.append(line)
                index += 1
                continue
            raw_value = match.group("value")
            value_props, value_rest = _yaml_split_node_properties(raw_value)
            stripped = value_rest.strip()
            if (
                value_rest[:1] in ('"', "'")
                and _YAML_DOUBLE_QUOTED_RE.match(value_rest) is None
                and _YAML_SINGLE_QUOTED_RE.match(value_rest) is None
            ):
                quote_char = value_rest[0]
                parent_indent = len(match.group("indent"))
                probe = index
                found_multiline: tuple[int, str, str] | None = None
                while probe < len(lines):
                    probe_content, probe_newline, _ = split_line(lines[probe])
                    if probe > index and _yaml_quote_continuation_boundary(
                        probe_content, parent_indent
                    ):
                        break
                    segment = value_rest if probe == index else probe_content
                    pos = 1 if probe == index else 0
                    seg_len = len(segment)
                    while pos < seg_len:
                        ch = segment[pos]
                        if quote_char == '"' and ch == "\\":
                            if pos + 1 >= seg_len:
                                break
                            pos += 2
                            continue
                        if quote_char == "'" and ch == "'":
                            if pos + 1 < seg_len and segment[pos + 1] == "'":
                                pos += 2
                                continue
                            found_multiline = (probe, segment[pos + 1:], probe_newline)
                            break
                        if quote_char == '"' and ch == '"':
                            found_multiline = (probe, segment[pos + 1:], probe_newline)
                            break
                        pos += 1
                    if found_multiline is not None:
                        break
                    probe += 1
                colon_sep = match.group("colon")
                if not colon_sep.endswith((" ", "\t")):
                    colon_sep += " "
                if found_multiline is not None:
                    close_idx, trailing_rest, closing_newline = found_multiline
                    clean_tail = (
                        trailing_rest
                        if not trailing_rest.strip() or trailing_rest.lstrip().startswith("#")
                        else ""
                    )
                    out.append(
                        key_prefix
                        + colon_sep
                        + value_props
                        + quote_char
                        + self.label
                        + quote_char
                        + clean_tail
                        + closing_newline
                    )
                    total += 1
                    index = close_idx + 1
                    continue
                end_idx = len(lines) - 1
                for probe_idx in range(index + 1, len(lines)):
                    probe_content, _, _ = split_line(lines[probe_idx])
                    if _yaml_quote_continuation_boundary(probe_content, parent_indent):
                        end_idx = probe_idx - 1
                        break
                closing_newline = split_line(lines[end_idx])[1]
                out.append(
                    key_prefix
                    + colon_sep
                    + value_props
                    + quote_char
                    + self.label
                    + quote_char
                    + closing_newline
                )
                total += 1
                index = end_idx + 1
                continue
            plain_comment = _YAML_PLAIN_COMMENT_RE.match(value_rest)
            comment_text = (
                stripped
                if stripped.startswith("#")
                else ((plain_comment.group("comment") or "").strip() if plain_comment else "")
            )
            dq_empty = _YAML_DOUBLE_QUOTED_RE.match(value_rest)
            sq_empty = _YAML_SINGLE_QUOTED_RE.match(value_rest)
            plain_value = (plain_comment.group("val") if plain_comment else value_rest).strip()
            empty_or_null = (
                not stripped
                or stripped.startswith("#")
                or plain_value.lower() in {"null", "~"}
                or (dq_empty is not None and not dq_empty.group("inner"))
                or (sq_empty is not None and not sq_empty.group("inner"))
            )
            if empty_or_null:
                parent_indent = len(match.group("indent"))
                probe = index + 1
                last_child: int | None = None
                first_child_content: str | None = None
                while probe < len(lines):
                    child_line = lines[probe]
                    child_content, _, _ = split_line(child_line)
                    if not child_content.strip() or child_content.lstrip(" \t").startswith("#"):
                        probe += 1
                        continue
                    child_indent = len(child_content) - len(child_content.lstrip(" \t"))
                    child_rest = child_content[child_indent:]
                    is_child = child_indent > parent_indent or (
                        child_indent == parent_indent
                        and (child_rest.startswith("- ") or child_rest.rstrip() == "-")
                    )
                    if not is_child:
                        break
                    if first_child_content is None:
                        first_child_content = child_rest.strip()
                    last_child = probe
                    probe += 1
                if last_child is not None and first_child_content is not None and not first_child_content.startswith(("{", "[")):
                    comment = comment_text
                    colon_sep = match.group("colon")
                    if not colon_sep.endswith((" ", "\t")):
                        colon_sep += " "
                    replacement_line = (
                        key_prefix
                        + colon_sep
                        + value_props
                        + self.label
                        + ((" " + comment) if comment else "")
                        + (newline or "\n")
                    )
                    out.append(replacement_line)
                    total += 1
                    index = last_child + 1
                    continue
            if stripped.startswith("#") or _YAML_BLOCK_HEADER_RE.match(stripped):
                if _YAML_BLOCK_HEADER_RE.match(stripped):
                    out.append(line)
                    parent_indent = len(match.group("indent"))
                    index += 1
                    while index < len(lines):
                        block_line = lines[index]
                        block_content, block_newline, _ = split_line(block_line)
                        if not block_content.strip():
                            out.append(block_line)
                            index += 1
                            continue
                        indent_len = len(block_content) - len(block_content.lstrip(" \t"))
                        if indent_len <= parent_indent:
                            break
                        if block_content[indent_len:].strip() == self.label:
                            out.append(block_line)
                        else:
                            out.append(block_content[:indent_len] + self.label + block_newline)
                            total += 1
                        index += 1
                    continue
                out.append(line)
                index += 1
                continue

            replacement: str | None = None
            plain_multiline = False
            dq = _YAML_DOUBLE_QUOTED_RE.match(value_rest)
            sq = _YAML_SINGLE_QUOTED_RE.match(value_rest) if dq is None else None
            if dq is not None:
                inner = dq.group("inner")
                if inner and inner != self.label:
                    replacement = value_props + '"' + self.label + '"' + dq.group("rest")
            elif sq is not None:
                inner = sq.group("inner")
                if inner and inner != self.label:
                    replacement = value_props + "'" + self.label + "'" + sq.group("rest")
            else:
                plain = _YAML_PLAIN_COMMENT_RE.match(value_rest)
                assert plain is not None
                val = plain.group("val")
                comment = plain.group("comment") or ""
                if val.strip() and val.strip().lower() not in {"null", "~"} and val.strip() != self.label:
                    replacement = value_props + self.label + comment
                    plain_multiline = True
            if replacement is None:
                out.append(line)
                index += 1
                continue
            out.append(key_prefix + match.group("colon") + replacement + newline)
            total += 1
            if plain_multiline:
                parent_indent = len(match.group("indent"))
                last_consumed = index
                probe_idx = index + 1
                while probe_idx < len(lines):
                    probe_content, _, _ = split_line(lines[probe_idx])
                    if not probe_content.strip():
                        probe_idx += 1
                        continue
                    if _yaml_quote_continuation_boundary(probe_content, parent_indent):
                        break
                    probe_indent = len(probe_content) - len(probe_content.lstrip(" \t"))
                    if probe_indent <= parent_indent:
                        break
                    last_consumed = probe_idx
                    probe_idx += 1
                index = last_consumed + 1
            else:
                index += 1
        block_clean = "".join(out)
        if "{" not in block_clean and "[" not in block_clean:
            return block_clean, total
        flow_clean, flow_count = self._redact_yaml_flow_fragments(block_clean)
        return flow_clean, total + flow_count

    def _redact_yaml_flow_value(self, value: str) -> tuple[str, int]:
        stripped_left = value.lstrip()
        lead = value[: len(value) - len(stripped_left)]
        core = stripped_left.rstrip()
        trail = stripped_left[len(core):]
        value_props, core = _yaml_split_node_properties(core)
        if not core or core.startswith("#") or core == self.label:
            return value, 0
        if core[0] in "{[":
            close = _yaml_flow_find_close(core, 0)
            if close == -1 or core[:close] == self.label:
                return value, 0
            tail = core[close:]
            if tail.strip() and not tail.lstrip().startswith("#"):
                return value, 0
            return lead + value_props + self.label + (" " + tail.lstrip() if tail.strip() else "") + trail, 1
        dq = _YAML_DOUBLE_QUOTED_RE.match(core)
        sq = _YAML_SINGLE_QUOTED_RE.match(core) if dq is None else None
        if dq is not None:
            inner = dq.group("inner")
            if not inner or inner == self.label:
                return value, 0
            return lead + value_props + '"' + self.label + '"' + dq.group("rest") + trail, 1
        if sq is not None:
            inner = sq.group("inner")
            if not inner or inner == self.label:
                return value, 0
            return lead + value_props + "'" + self.label + "'" + sq.group("rest") + trail, 1
        plain = _YAML_PLAIN_COMMENT_RE.match(core)
        if plain is None:
            if core.strip() and core.strip().lower() not in {"null", "~"} and core.strip() != self.label:
                return lead + value_props + self.label + trail, 1
            return value, 0
        scalar = plain.group("val")
        comment = plain.group("comment") or ""
        if not scalar.strip() or scalar.strip().lower() in {"null", "~"} or scalar.strip() == self.label:
            return value, 0
        return lead + value_props + self.label + comment + trail, 1

    def _redact_yaml_flow_collection(self, inner: str) -> tuple[str, int]:
        entries = _yaml_flow_split_entries(inner)
        out_entries: list[str] = []
        total = 0
        for entry in entries:
            colon = _yaml_flow_find_colon(entry)
            if colon != -1:
                prefix, key_part = _yaml_flow_entry_prefix(entry[:colon])
                explicit_marker = ""
                explicit_match = re.match(
                    r"^(?P<mark>\?[ \t]+)(?P<rest>.*)$", key_part, re.DOTALL
                )
                if explicit_match is not None:
                    explicit_marker = explicit_match.group("mark")
                    key_part = explicit_match.group("rest")
                key_props, key_part = _yaml_split_node_properties(key_part)
                if key_part.strip():
                    key_match = re.match(
                        r"^(?P<key>.*?)(?P<ws>[ \t\r\n]*)$", key_part, re.DOTALL
                    )
                    assert key_match is not None
                    raw_key = key_match.group("key")
                    key_ws = key_match.group("ws")
                    if _YAML_KEY_FULL_RE.match(raw_key):
                        key = _decode_yaml_like_key(raw_key)
                        value = entry[colon + 1:]
                        if self.is_sensitive_key(key):
                            clean_value, count = self._redact_yaml_flow_value(value)
                            if count:
                                out_entries.append(
                                    prefix
                                    + explicit_marker
                                    + key_props
                                    + raw_key
                                    + key_ws
                                    + ":"
                                    + clean_value
                                )
                                total += count
                                continue
                        else:
                            clean_value, count = self._redact_yaml_flow_fragments(value)
                            if count:
                                out_entries.append(
                                    prefix
                                    + explicit_marker
                                    + key_props
                                    + raw_key
                                    + key_ws
                                    + ":"
                                    + clean_value
                                )
                                total += count
                                continue
            clean_entry, count = self._redact_yaml_flow_fragments(entry)
            out_entries.append(clean_entry)
            total += count
        return ",".join(out_entries), total

    def _redact_yaml_flow_fragments(self, text: str) -> tuple[str, int]:
        if not text or ("{" not in text and "[" not in text):
            return text, 0
        out: list[str] = []
        total = 0
        index = 0
        length = len(text)
        quote: str | None = None
        segment_start = 0
        while index < length:
            char = text[index]
            if quote is not None:
                if quote == "'":
                    if char == "'":
                        if index + 1 < length and text[index + 1] == "'":
                            index += 2
                            continue
                        quote = None
                else:
                    if char == "\\":
                        index += 2
                        continue
                    if char == '"':
                        quote = None
                index += 1
                continue
            if char == "#" and _yaml_flow_is_comment(text, index):
                index = _yaml_flow_skip_comment(text, index)
                continue
            if char in ("'", '"') and _yaml_flow_quote_starts(text, index):
                quote = char
                index += 1
                continue
            if char in "{[":
                close = _yaml_flow_find_close(text, index)
                if close != -1 and text[index:close] == self.label:
                    index = close
                    continue
                if close != -1:
                    out.append(text[segment_start:index])
                    owner_key = _yaml_flow_block_key_prefix(text, index)
                    if owner_key is not None and self.is_sensitive_key(
                        _decode_yaml_like_key(owner_key)
                    ):
                        inner_text = text[index + 1:close - 1]
                        if inner_text.strip() and inner_text.strip() != self.label and text[index:close] != self.label:
                            out.append(self.label)
                            total += 1
                            index = close
                            segment_start = index
                            continue
                    out.append(char)
                    clean_inner, count = self._redact_yaml_flow_collection(text[index + 1:close - 1])
                    out.append(clean_inner)
                    out.append(text[close - 1])
                    total += count
                    index = close
                    segment_start = index
                    continue
            index += 1
        if segment_start == 0 and total == 0:
            return text, 0
        out.append(text[segment_start:])
        return "".join(out), total

    def redact_markup_like_fields(self, text: str) -> tuple[str, int]:
        """Apply both JSON-like and XML-like conservative credential-field fallbacks."""
        clean, json_count = self.redact_json_like_fields(text)
        clean, xml_count = self.redact_xml_like_fields(clean)
        return clean, json_count + xml_count

    def redact_json_fragment(self, text: str) -> tuple[str, int]:
        """Redact text secrets plus JSON/XML-like credential fields in fragments."""
        clean, count = self.redact_text(text)
        clean, extra = self.redact_markup_like_fields(clean)
        return clean, count + extra

    def redact_csv_like_fields(self, text: str, *, delimiter: str = ",") -> tuple[str, int]:
        """Conservatively redact credential-named CSV/TSV columns by header name.

        The first substantive table row is treated as the header; leading UTF-8 BOM-only
        rows, single-cell title rows, ``#``/``//`` comment rows and Excel ``sep=``
        directive rows are skipped while preserved, and a leading ``sep=X``
        directive (including one after title lines that contain commas or other common
        delimiters, within the first eight substantive lines) selects ``X`` as the
        delimiter when that delimiter yields a multi-column header with credential
        columns; otherwise the caller's delimiter is kept. Columns whose header
        name is credential-like (after the same suffix normalization as JSON/form fields)
        have non-empty values in all following rows replaced with the redaction label;
        other cells, quoted fields, empty values and already-redacted labels are
        preserved. Rows are re-serialized with the same delimiter and newline style only
        when at least one cell changes. Malformed CSV is left for text-shape DLP.
        """
        if not isinstance(delimiter, str) or len(delimiter) != 1 or delimiter in {'"', "\r", "\n"}:
            raise ValueError("CSV delimiter must be a single character other than quote/newline")
        if not isinstance(text, str) or not text:
            return text, 0
        inferred = delimiter
        preamble_rows = 0
        for raw_line in text.splitlines():
            stripped_line = raw_line.strip(" \t\ufeff")
            if not stripped_line or stripped_line.startswith(("#", "//")):
                continue
            sep_match = re.match(
                r"^sep=(?P<delimiter>[^\r\n])[ \t]*$",
                stripped_line,
                re.IGNORECASE,
            )
            if sep_match is not None:
                candidate = sep_match.group("delimiter")
                if candidate not in {'"', "'", " ", "\ufeff"}:
                    inferred = candidate
                break
            # A title/preamble line may itself contain commas or pipes. Inspect only a
            # bounded prefix of substantive lines so a later data row that happens to
            # read ``sep=X`` is not mistaken for an Excel directive.
            preamble_rows += 1
            if preamble_rows >= 8:
                break
        if inferred != delimiter:
            clean, count = self._redact_csv_like_fields_with(
                text, delimiter=inferred, require_multiple_columns=True
            )
            if count:
                return clean, count
            # The directive may be ignored by a downstream parser; fall back to the
            # caller's delimiter so a mixed-format file cannot hide credential columns.
        return self._redact_csv_like_fields_with(text, delimiter=delimiter)

    def _redact_csv_like_fields_with(
        self, text: str, *, delimiter: str, require_multiple_columns: bool = False
    ) -> tuple[str, int]:
        if delimiter not in text:
            return text, 0
        try:
            rows = list(csv.reader(io.StringIO(text), delimiter=delimiter))
        except csv.Error:
            return text, 0
        if len(rows) < 2:
            return text, 0

        def has_content(row: list[str]) -> bool:
            return any(cell.strip().strip("\ufeff").strip() for cell in row)

        def is_sep_directive(row: list[str]) -> bool:
            if not row:
                return False
            first = row[0].strip().strip("\ufeff").strip().lower()
            return (
                (first == "sep=" or (len(first) == 5 and first.startswith("sep=")))
                and all(not cell.strip().strip("\ufeff") for cell in row[1:])
            )

        header_index: int | None = None
        for i, row in enumerate(rows):
            if not has_content(row) or is_sep_directive(row):
                continue
            first_cell = row[0].strip().strip("\ufeff").strip()
            if first_cell.startswith(("#", "//")):
                if any(
                    self.is_sensitive_key(cell.strip().strip("\ufeff").strip())
                    for cell in row
                ):
                    header_index = i
                    break
                continue
            if len(row) < 2:
                if self.is_sensitive_key(first_cell):
                    header_index = i
                    break
                continue
            header_index = i
            break
        if header_index is None:
            return text, 0
        if require_multiple_columns and len(rows[header_index]) < 2:
            return text, 0
        sensitive_cols = [
            idx
            for idx, cell in enumerate(rows[header_index])
            if self.is_sensitive_key(cell.strip().strip("\ufeff").strip())
        ]
        if not sensitive_cols:
            return text, 0
        count = 0
        out_rows: list[list[str]] = []
        for row_index, row in enumerate(rows):
            if row_index <= header_index:
                out_rows.append(row)
                continue
            new_row = list(row)
            for idx in sensitive_cols:
                if idx >= len(new_row):
                    continue
                value = new_row[idx]
                if value.strip() and value.strip() != self.label:
                    new_row[idx] = self.label
                    count += 1
            out_rows.append(new_row)
        if not count:
            return text, 0
        if "\r\n" in text:
            newline = "\r\n"
        elif "\r" in text and "\n" not in text:
            newline = "\r"
        else:
            newline = "\n"
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, delimiter=delimiter, lineterminator=newline)
        writer.writerows(out_rows)
        clean = buffer.getvalue()
        if not text.endswith(("\n", "\r")) and clean.endswith(newline):
            clean = clean[: -len(newline)]
        return clean, count

    def redact_form_urlencoded(self, text: str) -> tuple[str, int]:
        """Redact URL-encoded forms, including credential-named field values.

        Preserves parameter order, duplicate keys, blank values and unmodified fields.
        Keys are matched after form decoding (``%70assword``, ``+`` and multiply
        percent-encoded keys such as ``%2570assword`` or ``api%2520key`` included, up to
        eight bounded rounds), so a short password in ``password=hunter2`` is replaced
        rather than relying on secret shape regexes; non-sensitive values are still
        scanned for secret shapes.
        """
        if not isinstance(text, str) or not text:
            return text, 0
        out: list[str] = []
        total = 0
        for part in text.split("&"):
            if "=" not in part:
                clean_part, count = self.redact_text(part)
                out.append(clean_part)
                total += count
                continue
            raw_key, raw_value = part.split("=", 1)
            clean_key, key_count = self.redact_text(raw_key)
            total += key_count
            decoded_key = _decode_form_key(raw_key)
            decoded_value = unquote_plus(raw_value)
            if (
                decoded_key
                and self.is_sensitive_key(decoded_key)
                and decoded_value
                and decoded_value != self.label
            ):
                out.append(f"{clean_key}={quote_plus(self.label, safe='')}")
                total += 1
            else:
                clean_value, value_count = self.redact_text(raw_value)
                total += value_count
                out.append(f"{clean_key}={clean_value}")
        return "&".join(out), total

    def find_secret_spans(self, text: str) -> list[tuple[int, int]]:
        """Return all built-in, policy-extra and structured-text secret match spans.

        Matching runs on the same deobfuscated, markup-stripped view as ``redact_text`` so
        WebSocket cross-frame checks also catch encoded/Markdown-split secrets; returned
        spans always point into the original ``text``.
        """
        if not isinstance(text, str) or not text:
            return []
        decoded, source_spans = deobfuscate_text(text, strip_markup=True)
        decoded_spans = _redaction_spans_on_decoded(decoded, self._extra, self.label)
        decoded_spans.extend(_base64_secret_spans(text, self._extra))
        spans = set(_decoded_to_original_spans(decoded_spans, source_spans))
        spans.update(self._query_credential_spans(text))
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

    def redact_obj(self, value: Any, *, embedded_json: bool = False) -> tuple[Any, int]:
        """Recursively redact strings in dict keys/values and list/tuple items.

        When ``embedded_json`` is true, string values also get conservative redaction of
        quoted JSON-like credential fields (including serialized JSON returned by tools,
        nested JSON API fields and streamed model-output deltas).

        Reference cycles are replaced with the redaction label instead of recursing until
        ``RecursionError``; shared acyclic references are still traversed normally. Deep but
        acyclic structures keep their existing behaviour (callers such as the HTTP middleware
        treat ``RecursionError`` as an uninspectable response and fail closed).
        """
        return self._redact_obj(value, set(), embedded_json)

    def _redact_obj(self, value: Any, active: set[int], embedded_json: bool = False) -> tuple[Any, int]:
        if isinstance(value, str):
            if embedded_json:
                return self.redact_json_fragment(value)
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
                        clean_key, key_count = self._redact_obj(key, active, embedded_json)
                        if self.is_sensitive_key(key) and item is not None and item != "":
                            out[clean_key] = self.label
                            total += key_count + 1
                        else:
                            redacted, item_count = self._redact_obj(item, active, embedded_json)
                            out[clean_key] = redacted
                            total += key_count + item_count
                    return out, total
                if isinstance(value, list):
                    items = []
                    total = 0
                    for item in value:
                        redacted, n = self._redact_obj(item, active, embedded_json)
                        items.append(redacted)
                        total += n
                    return items, total
                items = []
                total = 0
                for item in value:
                    redacted, n = self._redact_obj(item, active, embedded_json)
                    items.append(redacted)
                    total += n
                return tuple(items), total
            finally:
                active.discard(ident)
        return value, 0


def redact_text(text: str, label: str = "[REDACTED]") -> tuple[str, int]:
    """Convenience wrapper for one-off redaction."""
    return Redactor(label=label).redact_text(text)