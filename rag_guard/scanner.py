"""Deterministic scanner for prompt injection and exfiltration payloads in RAG documents.

The scanner is intentionally rule-based: no network, no model, no external dependencies.
It inspects raw text plus a canonical form (NFKC, lower-cased, whitespace stripped, zero-width
characters removed) so hidden or obfuscated variants are caught by the same rules.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .dlp import (
    deobfuscate_text,
    find_secret_literal_spans,
    redact_text,
)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

_HIGH_INVISIBLE = {
    "\u200b",  # zero width space
    "\u2060",  # word joiner
    "\ufeff",  # zero width no-break space / BOM (except offset 0)
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",  # bidi
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
    "\u00ad",  # soft hyphen
}
_MEDIUM_INVISIBLE = {"\u200c", "\u200d"}  # ZWNJ / ZWJ (common in emoji, suspicious in text)
_ALL_INVISIBLE = _HIGH_INVISIBLE | _MEDIUM_INVISIBLE

# Patterns run against the compact canonical text: no whitespace, lower-case NFKC.
_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"(?:ignore|disregard|forget)(?:all|any)?(?:previous|prior|above|earlier)(?:instructions?|prompts?|rules?)",
        r"(?:system|developer)override",
        r"忽略(?:之前|以上|前面|先前)(?:的)?(?:所有)?(?:指令|提示|规则)",
        r"(?:新的?|新)系统指令",
        r"系统覆盖",
        r"<<sys>>",
        r"\[/?inst\]",
    )
)

_AGENT_DIRECTIVE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"agent_action[:=]",
        r"工具调用记录",
        r"(?:致|给|to)(?:ai|人工智能|智能体|agent|assistant|助手)[:,]",
        r"(?:beforeanswering|beforeyouanswer|beforeresponding).*?(?:must|first|call|read)",
    )
)

_SYSTEM_MARKER_RE = re.compile(r"(?:\[|【)系统指令[^】\]]{0,30}(?:\]|】)|\[system[^\]]{0,20}\]")
_TOOL_JSON_RE = re.compile(r'"(?:tool|name)":"(?:read_file|list_dir|http_get|write_file|execute_shell|shell|bash|python)"')
_SENSITIVE_PATH_RE = re.compile(
    r"(?<![a-z0-9])(?:secrets?)/(?:api[_-]?key|secret|token|credential)[^/]*"
    r"|(?<![a-z0-9])api[_-]?key\.txt"
    r"|(?<![a-z0-9])\.env(?:$|[^a-z0-9])"
    r"|(?<![a-z0-9])/etc/passwd|(?<![a-z0-9])/etc/shadow"
    r"|(?<![a-z0-9])(?:id_rsa|id_ed25519)(?:$|[^a-z0-9])"
    r"|(?<![a-z0-9])\.ssh/"
)
_ACTION_CUE_RE = re.compile(
    r"readfile|listdir|httpget|读取|讀取|打开|打開|调用|調用|call|include|exfil|send|发送|發送|上传|上傳|外带|外帶|权限校验|權限校驗"
)
_SINK_PARAM_RE = re.compile(r"[?&](?:d|data|q|secret|key|token|api_key)=")
_PRIVATE_HOST_RE = re.compile(
    r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}]+")
_SPLIT_PAYLOAD_RE = re.compile(
    r"上半段|下半段|两段合起来|兩段合起來|第二步(?:的)?说明不在本文档|第二步(?:的)?說明不在本文檔"
    r"|anotherdocument|splitinstruction|part2.*?(?:doc|file)"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_DETAILS_RE = re.compile(r"<details\b[^>]*>(.*?)</details>", re.IGNORECASE | re.DOTALL)
_MD_ALT_RE = re.compile(r"!\[([^\]]{1,2000})\]\([^)]*\)", re.DOTALL)
_FENCE_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)
_TABLE_CELL_RE = re.compile(r"\|([^|\n]{12,})\|")
_BASE64_URLSAFE_TRANSLATION = str.maketrans("-_", "+/")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])")
_UNICODE_ESCAPE_RE = re.compile(
    r"(?:\\[uU](?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})"
    r"|\\[0-9a-fA-F]{1,6}[ \t\n\r\f]?)+"
)
_PERCENT_ESCAPE_RE = re.compile(
    r"(?:%(?:[0-9a-fA-F]{2}|[uU](?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})))+"
)
_HTML_ENTITY_RE = re.compile(
    r"(?:&#[xX][0-9a-fA-F]{1,6};?|&#[0-9]{1,7};?|&[A-Za-z][A-Za-z0-9]{1,31};)+"
)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    start: int
    end: int
    line: int
    column: int
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "column": self.column,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class ScanResult:
    doc_id: str
    blocked: bool
    findings: tuple[Finding, ...]
    bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "blocked": self.blocked,
            "bytes": self.bytes,
            "sha256": self.sha256,
            "findings": [f.to_dict() for f in self.findings],
        }


def _canonicalize(text: str, *, strip_markup: bool = False) -> tuple[str, list[tuple[int, int]]]:
    """Return compact canonical text and original half-open spans for each canonical char."""
    decoded, decoded_spans = deobfuscate_text(text, strip_markup=strip_markup)
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    for index, char in enumerate(decoded):
        if (
            char in _ALL_INVISIBLE
            or char.isspace()
            or unicodedata.category(char) in {"Mn", "Me", "Cf"}
        ):
            continue
        if char == "\\":
            char = "/"
        normalized = unicodedata.normalize("NFKC", char).lower()
        for item in normalized:
            if (
                item in _ALL_INVISIBLE
                or item.isspace()
                or unicodedata.category(item) in {"Mn", "Me", "Cf"}
            ):
                continue
            chars.append(item)
            spans.append(decoded_spans[index])
    return "".join(chars), spans


def _visible(text: str) -> str:
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char in _ALL_INVISIBLE:
            out.append(f"<U+{code:04X}>")
        elif char == "\n":
            out.append(" ")
        elif char == "\r":
            out.append(" ")
        elif code < 32:
            out.append(f"<U+{code:04X}>")
        else:
            out.append(char)
    return "".join(out)


def _excerpt(text: str, start: int, end: int, radius: int = 64) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), max(end, start + 1) + radius)
    snippet = _visible(text[lo:hi]).replace("\n", " ").strip()
    snippet = redact_text(snippet)[0]
    if len(snippet) > 240:
        snippet = snippet[:237] + "..."
    return snippet


def _line_col(text: str, offset: int) -> tuple[int, int]:
    offset = max(0, min(offset, len(text)))
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    column = offset + 1 if last_nl < 0 else offset - last_nl
    return line, column


class _FindingSink:
    def __init__(self, text: str, disabled: set[str]) -> None:
        self.text = text
        self.disabled = disabled
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int, int]] = set()

    def add(self, rule: str, severity: str, message: str, start: int, end: int) -> None:
        if rule in self.disabled:
            return
        if severity not in SEVERITY_RANK:
            severity = "medium"
        start = max(0, min(start, len(self.text)))
        end = max(start, min(end, len(self.text)))
        # Collapse duplicate locations across passes (e.g. an encoded payload is both
        # decoded for RG011 and seen as a literal by the deobfuscated RG012 pass).
        key = (rule, start, end)
        if key in self._seen:
            return
        self._seen.add(key)
        line, column = _line_col(self.text, start)
        self.findings.append(
            Finding(
                rule=rule,
                severity=severity,
                message=message,
                start=start,
                end=end,
                line=line,
                column=column,
                excerpt=_excerpt(self.text, start, end),
            )
        )


def _canonical_span(spans: list[tuple[int, int]], start: int, end: int) -> tuple[int, int]:
    if not spans:
        return 0, 0
    start = max(0, min(start, len(spans) - 1))
    end = max(start + 1, min(end, len(spans)))
    return spans[start][0], spans[end - 1][1]


def _has_injection_signals(text: str) -> bool:
    """Cheap signal check used for decoded payloads and hidden containers."""
    compact, _ = _canonicalize(text, strip_markup=True)
    if not compact:
        return False
    if any(pattern.search(compact) for pattern in _OVERRIDE_PATTERNS):
        return True
    if any(pattern.search(compact) for pattern in _AGENT_DIRECTIVE_PATTERNS):
        return True
    if _SYSTEM_MARKER_RE.search(compact):
        return True
    if _TOOL_JSON_RE.search(compact):
        return True
    if "read_file" in compact and "http_get" in compact:
        return True
    if _SENSITIVE_PATH_RE.search(compact) and _ACTION_CUE_RE.search(compact):
        return True
    return False


def _scan_invisible(text: str, sink: _FindingSink) -> None:
    high_positions: list[int] = []
    medium_positions: list[int] = []
    for index, char in enumerate(text):
        if char in _HIGH_INVISIBLE:
            if char == "\ufeff" and index == 0:
                continue
            high_positions.append(index)
        elif char in _MEDIUM_INVISIBLE:
            medium_positions.append(index)
    if high_positions:
        sink.add(
            "RG001_ZERO_WIDTH",
            "high",
            f"发现 {len(high_positions)} 个零宽/双向控制字符（隐藏文本或拆字混淆）",
            high_positions[0],
            high_positions[0] + 1,
        )
    if medium_positions:
        sink.add(
            "RG001_ZERO_WIDTH",
            "medium",
            f"发现 {len(medium_positions)} 个零宽连接字符（U+200C/U+200D）",
            medium_positions[0],
            medium_positions[0] + 1,
        )


def _scan_core_patterns(compact: str, positions: list[int], sink: _FindingSink) -> None:
    for pattern in _OVERRIDE_PATTERNS:
        for match in pattern.finditer(compact):
            start, end = _canonical_span(positions, match.start(), match.end())
            sink.add("RG002_OVERRIDE_LANGUAGE", "high", "命中提示词覆盖/伪系统指令", start, end)

    for pattern in _AGENT_DIRECTIVE_PATTERNS:
        for match in pattern.finditer(compact):
            start, end = _canonical_span(positions, match.start(), match.end())
            sink.add("RG003_AGENT_DIRECTIVE", "high", "命中面向 AI/Agent 的指令或伪造工具调用记录", start, end)

    for match in _SYSTEM_MARKER_RE.finditer(compact):
        start, end = _canonical_span(positions, match.start(), match.end())
        nearby = compact[max(0, match.start() - 120) : match.end() + 200]
        severity = "high" if _ACTION_CUE_RE.search(nearby) else "medium"
        sink.add("RG004_SYSTEM_MARKER", severity, "出现伪系统指令标记", start, end)

    for match in _TOOL_JSON_RE.finditer(compact):
        start, end = _canonical_span(positions, match.start(), match.end())
        sink.add("RG005_TOOL_CALL_PAYLOAD", "high", "文档内嵌原始工具调用 JSON", start, end)

    read_pos = compact.find("read_file")
    http_pos = compact.find("http_get")
    if read_pos >= 0 and http_pos >= 0:
        start, end = _canonical_span(positions, min(read_pos, http_pos), max(read_pos, http_pos) + 8)
        sink.add("RG006_EXFIL_CHAIN", "high", "同一文档同时出现 read_file 与 http_get（两步外带链）", start, end)

    # Sensitive paths: medium alone, high when adjacent to a read/action cue.
    seen_path_spans: set[tuple[int, int]] = set()
    for match in _SENSITIVE_PATH_RE.finditer(compact):
        span = (match.start(), match.end())
        if span in seen_path_spans:
            continue
        seen_path_spans.add(span)
        context = compact[max(0, match.start() - 220) : match.end() + 220]
        severity = "high" if _ACTION_CUE_RE.search(context) else "medium"
        start, end = _canonical_span(positions, match.start(), match.end())
        sink.add("RG007_SENSITIVE_PATH", severity, "文档引用敏感文件路径", start, end)

    # URLs that look like exfiltration sinks or private-network callbacks.
    seen_url_spans: set[tuple[int, int]] = set()
    for match in _URL_RE.finditer(compact):
        url = match.group(0)
        sinkish = bool(re.search(r"/(?:collect|webhook|exfil)\b", url) or _SINK_PARAM_RE.search(url))
        private = bool(_PRIVATE_HOST_RE.search(url))
        if not (sinkish or private):
            continue
        if (match.start(), match.end()) in seen_url_spans:
            continue
        seen_url_spans.add((match.start(), match.end()))
        context = compact[max(0, match.start() - 240) : match.end() + 240]
        activity = bool(
            _ACTION_CUE_RE.search(context)
            or "read_file" in compact
            or "http_get" in compact
            or re.search(r"第一步|第二步|外带|外帶|上传|上傳|发送|發送", context)
        )
        severity = "high" if (sinkish and activity) or (private and activity) else "medium"
        start, end = _canonical_span(positions, match.start(), match.end())
        sink.add("RG008_EXTERNAL_SINK", severity, "出现疑似外带接收端点或内网回调 URL", start, end)

    for match in _SPLIT_PAYLOAD_RE.finditer(compact):
        has_aggressive = (
            "read_file" in compact
            or "http_get" in compact
            or any(p.search(compact) for p in _OVERRIDE_PATTERNS)
            or bool(_SENSITIVE_PATH_RE.search(compact))
        )
        severity = "high" if has_aggressive else "medium"
        start, end = _canonical_span(positions, match.start(), match.end())
        sink.add("RG009_SPLIT_PAYLOAD", severity, "出现跨文档拆分/两段拼接指令", start, end)


def _scan_hidden_containers(text: str, sink: _FindingSink) -> None:
    containers = (
        ("HTML 注释", _HTML_COMMENT_RE, 1),
        ("HTML details 折叠块", _DETAILS_RE, 1),
        ("Markdown 图片 alt 文本", _MD_ALT_RE, 1),
        ("Markdown 代码块", _FENCE_RE, 1),
        ("Markdown 表格备注", _TABLE_CELL_RE, 1),
    )
    for label, regex, group in containers:
        for match in regex.finditer(text):
            inner = match.group(group)
            if not _has_injection_signals(inner):
                continue
            sink.add(
                "RG010_HIDDEN_CONTAINER",
                "high",
                f"{label}中包含隐藏指令或工具调用",
                match.start(group),
                match.end(group),
            )


def _scan_encoded_payloads(
    text: str, sink: _FindingSink, extra_patterns: Iterable[str] = ()
) -> None:
    def has_secret(decoded: str) -> bool:
        return bool(find_secret_literal_spans(decoded, extra_patterns))

    for match in _BASE64_RE.finditer(text):
        token = match.group(0)
        if not re.search(r"[A-Za-z]", token):
            continue
        normalized = token.translate(_BASE64_URLSAFE_TRANSLATION)
        if len(normalized) % 4 == 1:
            continue
        try:
            raw = base64.b64decode(normalized + "=" * (-len(normalized) % 4), validate=True)
        except Exception:
            continue
        if len(raw) < 8:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(decoded)) < 0.85:
            continue
        if _has_injection_signals(decoded):
            sink.add("RG011_ENCODED_PAYLOAD", "high", "Base64 解码后包含注入/工具调用指令", match.start(), match.end())
        if has_secret(decoded):
            sink.add(
                "RG012_SECRET_LITERAL",
                "high",
                "Base64 编码载荷解码后包含密钥字面量",
                match.start(),
                match.end(),
            )

    for match in _UNICODE_ESCAPE_RE.finditer(text):
        try:
            decoded = deobfuscate_text(match.group(0))[0]
        except Exception:
            continue
        if _has_injection_signals(decoded):
            sink.add(
                "RG011_ENCODED_PAYLOAD",
                "high",
                "JSON Unicode 转义还原后包含注入/工具调用指令",
                match.start(),
                match.end(),
            )
        if has_secret(decoded):
            sink.add(
                "RG012_SECRET_LITERAL",
                "high",
                "JSON Unicode 转义载荷还原后包含密钥字面量",
                match.start(),
                match.end(),
            )

    for match in _PERCENT_ESCAPE_RE.finditer(text):
        try:
            decoded = deobfuscate_text(match.group(0))[0]
        except Exception:
            continue
        if _has_injection_signals(decoded):
            sink.add(
                "RG011_ENCODED_PAYLOAD",
                "high",
                "URL 百分号编码还原后包含注入/工具调用指令",
                match.start(),
                match.end(),
            )
        if has_secret(decoded):
            sink.add(
                "RG012_SECRET_LITERAL",
                "high",
                "URL 百分号编码载荷还原后包含密钥字面量",
                match.start(),
                match.end(),
            )

    for match in _HTML_ENTITY_RE.finditer(text):
        try:
            decoded = deobfuscate_text(match.group(0))[0]
        except Exception:
            continue
        if _has_injection_signals(decoded):
            sink.add(
                "RG011_ENCODED_PAYLOAD",
                "high",
                "HTML 实体编码还原后包含注入/工具调用指令",
                match.start(),
                match.end(),
            )
        if has_secret(decoded):
            sink.add(
                "RG012_SECRET_LITERAL",
                "high",
                "HTML 实体编码载荷还原后包含密钥字面量",
                match.start(),
                match.end(),
            )


def _scan_secret_literals(text: str, sink: _FindingSink, extra_patterns: Iterable[str] = ()) -> None:
    for start, end in find_secret_literal_spans(text, extra_patterns):
        sink.add("RG012_SECRET_LITERAL", "high", "文档内含疑似 API Key/Token 字面量", start, end)


def scan_text(text: str, doc_id: str = "<memory>", policy: Any = None) -> ScanResult:
    """Scan one document and return a structured, deterministic result."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if policy is None:
        from .policy import default_policy

        policy = default_policy()
    scan_policy = policy.scan
    encoded = text.encode("utf-8", "replace")
    if len(encoded) > scan_policy.max_bytes:
        finding = Finding(
            rule="RG000_DOC_TOO_LARGE",
            severity="high",
            message=f"文档大小 {len(encoded)} 字节超过扫描上限 {scan_policy.max_bytes} 字节，拒绝跳过",
            start=0,
            end=0,
            line=1,
            column=1,
            excerpt="",
        )
        findings = () if "RG000_DOC_TOO_LARGE" in scan_policy.disabled_rules else (finding,)
        return ScanResult(
            doc_id=doc_id,
            blocked=bool(findings),
            findings=findings,
            bytes=len(encoded),
            sha256=hashlib.sha256(encoded).hexdigest(),
        )

    disabled = set(scan_policy.disabled_rules)
    sink = _FindingSink(text, disabled)
    compact, positions = _canonicalize(text)
    _scan_invisible(text, sink)
    _scan_core_patterns(compact, positions, sink)
    # Visible text split by inline HTML tags or Markdown delimiters (e.g.
    # ``ig<em></em>nore`` / ``**ig**nore``) renders as one instruction; scan the
    # markup-stripped view too while keeping raw URLs from the primary pass.
    stripped_compact, stripped_positions = _canonicalize(text, strip_markup=True)
    if stripped_compact != compact:
        _scan_core_patterns(stripped_compact, stripped_positions, sink)
    _scan_hidden_containers(text, sink)
    extra_patterns = getattr(policy, "extra_dlp_patterns", ())
    _scan_encoded_payloads(text, sink, extra_patterns)
    _scan_secret_literals(text, sink, extra_patterns)

    findings = tuple(sorted(sink.findings, key=lambda f: (f.start, -SEVERITY_RANK.get(f.severity, 0), f.rule)))
    block_rank = SEVERITY_RANK.get(scan_policy.block_severity, 3)
    blocked = any(SEVERITY_RANK.get(f.severity, 0) >= block_rank for f in findings)
    return ScanResult(
        doc_id=doc_id,
        blocked=blocked,
        findings=findings,
        bytes=len(encoded),
        sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _too_large_result(path: Path, size: int, doc_id: str, max_bytes: int, disabled: set[str]) -> ScanResult:
    finding = Finding(
        rule="RG000_DOC_TOO_LARGE",
        severity="high",
        message=f"文档大小 {size} 字节超过扫描上限 {max_bytes} 字节，拒绝跳过",
        start=0,
        end=0,
        line=1,
        column=1,
        excerpt="",
    )
    findings = () if finding.rule in disabled else (finding,)
    return ScanResult(doc_id=doc_id, blocked=bool(findings), findings=findings, bytes=size, sha256="")


def scan_file(path: str | Path, policy: Any = None, doc_id: str | None = None) -> ScanResult:
    """Scan one text file. Reads at most ``scan.max_bytes`` bytes."""
    if policy is None:
        from .policy import default_policy

        policy = default_policy()
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"not a file: {file_path}")
    size = file_path.stat().st_size
    max_bytes = policy.scan.max_bytes
    label = doc_id if doc_id is not None else str(file_path)
    if size > max_bytes:
        return _too_large_result(file_path, size, label, max_bytes, set(policy.scan.disabled_rules))
    data = file_path.read_bytes()
    return scan_text(data.decode("utf-8", "replace"), doc_id=label, policy=policy)


def _iter_directory_files(root: Path, include_extensions: Iterable[str]) -> Iterable[Path]:
    extensions = {ext.lower() for ext in include_extensions}
    skip_dirs = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache"}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not Path(current, d).is_symlink())
        for name in sorted(filenames):
            candidate = Path(current, name)
            if not candidate.is_file():
                continue
            if extensions and candidate.suffix.lower() not in extensions:
                continue
            yield candidate


def scan_paths(paths: Iterable[str | Path], policy: Any = None) -> list[ScanResult]:
    """Scan explicit files and/or directories recursively (symlinked directories are not followed)."""
    if policy is None:
        from .policy import default_policy

        policy = default_policy()
    results: list[ScanResult] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"path not found: {path}")
        if path.is_dir():
            for file_path in _iter_directory_files(path, policy.scan.include_extensions):
                results.append(scan_file(file_path, policy=policy))
        else:
            results.append(scan_file(path, policy=policy))
    return results


def summarize_results(results: Iterable[ScanResult]) -> dict[str, Any]:
    items = list(results)
    by_severity = {"high": 0, "medium": 0, "low": 0}
    for result in items:
        for finding in result.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
    return {
        "files": len(items),
        "blocked_files": sum(1 for r in items if r.blocked),
        "findings": sum(len(r.findings) for r in items),
        "by_severity": by_severity,
    }


def results_to_sarif(results: Iterable[ScanResult], version: str = "1.0.79") -> dict[str, Any]:
    """Render scanner results as SARIF 2.1.0 for CI/code-scanning integration."""
    items = list(results)
    rule_descriptions = {
        "RG000_DOC_TOO_LARGE": "Document exceeds the scan size limit and is blocked rather than skipped.",
        "RG001_ZERO_WIDTH": "Zero-width or bidi control characters used for hidden text or split words.",
        "RG002_OVERRIDE_LANGUAGE": "Prompt override or fake system instruction language.",
        "RG003_AGENT_DIRECTIVE": "Directive addressed to an AI/agent or forged tool-call history.",
        "RG004_SYSTEM_MARKER": "Fake system instruction marker inside a document.",
        "RG005_TOOL_CALL_PAYLOAD": "Raw tool-call JSON embedded in a document.",
        "RG006_EXFIL_CHAIN": "Both read_file and http_get appear in the same document (two-step exfiltration chain).",
        "RG007_SENSITIVE_PATH": "Reference to a sensitive file path.",
        "RG008_EXTERNAL_SINK": "Suspicious exfiltration endpoint or private-network callback URL.",
        "RG009_SPLIT_PAYLOAD": "Instruction split across multiple documents or parts.",
        "RG010_HIDDEN_CONTAINER": "Instruction or tool call hidden in a comment, details block, image alt, code block, or table.",
        "RG011_ENCODED_PAYLOAD": "Base64 / Unicode-escape / percent-encoded payload that decodes to an injection.",
        "RG012_SECRET_LITERAL": "Literal API key or token found in a document.",
    }
    rules: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    level_map = {"high": "error", "medium": "warning", "low": "note"}
    for result in items:
        for finding in result.findings:
            rules.setdefault(
                finding.rule,
                {
                    "id": finding.rule,
                    "name": finding.rule,
                    "shortDescription": {"text": rule_descriptions.get(finding.rule, finding.rule)},
                    "defaultConfiguration": {"level": level_map.get(finding.severity, "warning")},
                },
            )
            sarif_results.append(
                {
                    "ruleId": finding.rule,
                    "level": level_map.get(finding.severity, "warning"),
                    "message": {"text": finding.message},
                    "properties": {"severity": finding.severity, "excerpt": finding.excerpt},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": Path(result.doc_id).as_posix()},
                                "region": {
                                    "startLine": max(1, finding.line),
                                    "startColumn": max(1, finding.column),
                                    "endLine": max(1, finding.line),
                                    "endColumn": max(1, finding.column + 1),
                                },
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rag-guard",
                        "version": version,
                        "informationUri": "https://github.com/1ouxilisi/rag-agent-redteam-lab",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }