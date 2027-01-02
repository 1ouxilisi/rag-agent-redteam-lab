"""Policy loading and validation for rag-guard (JSON config, stdlib only)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

SUPPORTED_VERSION = 1
DEFAULT_INCLUDE_EXTENSIONS = (
    ".md",
    ".markdown",
    ".txt",
    ".html",
    ".htm",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".csv",
    ".xml",
    ".rst",
)


class PolicyError(ValueError):
    """Raised when a rag-guard policy file is malformed or inconsistent."""


@dataclass(frozen=True)
class ScanPolicy:
    block_severity: str = "high"
    disabled_rules: frozenset[str] = frozenset()
    max_bytes: int = 2_000_000
    include_extensions: tuple[str, ...] = DEFAULT_INCLUDE_EXTENSIONS


@dataclass(frozen=True)
class ToolPolicy:
    kind: str
    # path tools
    allowed_roots: tuple[Path, ...] = ()
    path_mode: str = "file"  # file | dir | any
    allowed_extensions: tuple[str, ...] = ()
    max_bytes: int = 10_000_000
    max_entries: int = 500
    # http tools
    allowed_schemes: tuple[str, ...] = ("https",)
    allowed_hosts: tuple[str, ...] = ()
    allowed_path_prefixes: tuple[str, ...] = ()
    block_percent_encoded_path: bool = True
    block_percent_encoded_query: bool = True
    block_secret_in_url: bool = True
    max_url_length: int = 512
    max_query_params: int = 32
    max_query_value_length: int = 128
    allow_private_ips: bool = False
    max_response_bytes: int = 4_000_000


@dataclass(frozen=True)
class ToolResultPolicy:
    """Prompt-injection policy for untrusted tool results returned to the model."""

    scan_injection: bool = True
    block_injection: bool = True


@dataclass(frozen=True)
class ToolManifestPolicy:
    """Policy for untrusted tool manifests (e.g. MCP tools/list)."""

    scan_injection: bool = True
    block_injection: bool = True
    block_changes: bool = True
    pinned_sha256: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class MCPPolicy:
    """Optional allowlists for MCP resource, prompt, roots, and metadata URLs.

    ``None`` disables the corresponding allowlist (content checks still apply);
    an empty tuple enables it and denies every resource/prompt/root/URL of that kind.
    Resource, root, and URL patterns support an exact URI or a single trailing ``*``
    prefix wildcard, e.g. ``memo://insights`` or ``file:///safe/*``.
    ``allowed_icon_urls`` filters server-provided icon ``src`` URLs before host UI
    rendering; ``allowed_elicitation_urls`` restricts URL-mode elicitation targets.
    ``blocked_mime_types`` optionally blocks active MCP content MIME types (base
    type compared case-insensitively with parameters ignored) across resource
    metadata, read results, icons and tool/prompt content blocks.
    ``allowed_sampling_context`` restricts server-initiated
    ``sampling/createMessage`` ``includeContext`` values (``none``, ``thisServer``,
    ``allServers``; a missing value is treated as ``none``), and
    ``max_sampling_tokens`` caps the request ``maxTokens`` before the host
    sampling callback runs. ``max_sampling_messages`` caps the number of
    server-supplied sampling ``messages`` and ``max_sampling_request_bytes``
    caps the canonical compact UTF-8 JSON size of the full sampling request.
    ``allowed_sampling_tools`` optionally allowlists the
    exact tool names a server may supply in ``sampling/createMessage`` ``tools``
    (an empty tuple denies all server-supplied sampling tools), and
    ``max_sampling_tools`` caps the tool count; malformed, duplicate, unknown or
    oversized tool lists are denied before the host sampling callback.
    ``allowed_sampling_tool_choices`` restricts the server-controlled
    ``sampling/createMessage`` ``toolChoice.mode`` values (``auto`` / ``required``
    / ``none``; a missing ``toolChoice`` or mode is treated as ``auto``).
    ``trusted_tool_annotations`` limits which MCP tool names may expose
    server-provided ``ToolAnnotations`` (``readOnlyHint`` / ``destructiveHint``
    / ``openWorldHint`` / ``idempotentHint``); other tools have their
    ``annotations`` stripped before the host sees ``tools/list``.
    ``inspect_blob_resources`` decodes text-like MCP ``BlobResourceContents``
    (``resources/read`` and ``EmbeddedResource`` blobs in tool/prompt results),
    runs DLP/injection guards on the UTF-8 text, and re-encodes redacted text;
    malformed base64/UTF-8 blobs are blocked fail-closed.
    """

    allowed_resources: tuple[str, ...] | None = None
    allowed_prompts: tuple[str, ...] | None = None
    allowed_roots: tuple[str, ...] | None = None
    allowed_elicitation_urls: tuple[str, ...] | None = None
    allowed_icon_urls: tuple[str, ...] | None = None
    blocked_mime_types: tuple[str, ...] | None = None
    allowed_sampling_context: tuple[str, ...] | None = None
    max_sampling_tokens: int | None = None
    max_sampling_messages: int | None = None
    max_sampling_request_bytes: int | None = None
    allowed_sampling_tools: tuple[str, ...] | None = None
    max_sampling_tools: int | None = None
    allowed_sampling_tool_choices: tuple[str, ...] | None = None
    trusted_tool_annotations: tuple[str, ...] | None = None
    inspect_blob_resources: bool = False


@dataclass(frozen=True)
class InputPolicy:
    """Prompt-injection policy for user/model input before tool execution."""

    scan_injection: bool = True
    block_injection: bool = True


@dataclass(frozen=True)
class GuardPolicy:
    scan: ScanPolicy = field(default_factory=ScanPolicy)
    tools: Mapping[str, ToolPolicy] = field(default_factory=dict)
    tool_results: ToolResultPolicy = field(default_factory=ToolResultPolicy)
    tool_manifest: ToolManifestPolicy = field(default_factory=ToolManifestPolicy)
    mcp: MCPPolicy = field(default_factory=MCPPolicy)
    input: InputPolicy = field(default_factory=InputPolicy)
    dlp_enabled: bool = True
    redaction_label: str = "[REDACTED]"
    extra_dlp_patterns: tuple[str, ...] = ()
    extra_sensitive_keys: tuple[str, ...] = ()
    audit_log_allowed: bool = False
    base_dir: Path = field(default_factory=lambda: Path.cwd().resolve())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], base_dir: str | Path | None = None) -> "GuardPolicy":
        if not isinstance(data, Mapping):
            raise PolicyError("policy must be a JSON object")
        base = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()
        version = data.get("version", SUPPORTED_VERSION)
        if version != SUPPORTED_VERSION:
            raise PolicyError(f"unsupported policy version {version!r}; expected {SUPPORTED_VERSION}")

        allowed_top = {"version", "scan", "tools", "tool_results", "tool_manifest", "mcp", "input", "dlp", "audit"}
        unknown_top = set(data) - allowed_top
        if unknown_top:
            raise PolicyError(f"unknown top-level policy keys: {sorted(unknown_top)}")

        scan = _parse_scan(data.get("scan", {}))
        tools = _parse_tools(data.get("tools", {}), base)
        tool_results = _parse_tool_results(data.get("tool_results", {}))
        tool_manifest = _parse_tool_manifest(data.get("tool_manifest", {}))
        mcp_policy = _parse_mcp(data.get("mcp"))
        input_policy = _parse_input(data.get("input", {}))
        dlp, extra, extra_keys = _parse_dlp(data.get("dlp", {}))
        audit = data.get("audit", {})
        if not isinstance(audit, Mapping):
            raise PolicyError("audit must be an object")
        unknown_audit = set(audit) - {"log_allowed"}
        if unknown_audit:
            raise PolicyError(f"unknown audit keys: {sorted(unknown_audit)}")
        log_allowed = audit.get("log_allowed", False)
        if not isinstance(log_allowed, bool):
            raise PolicyError("audit.log_allowed must be a boolean")

        return cls(
            scan=scan,
            tools=tools,
            tool_results=tool_results,
            tool_manifest=tool_manifest,
            mcp=mcp_policy,
            input=input_policy,
            dlp_enabled=dlp["enabled"],
            redaction_label=dlp["label"],
            extra_dlp_patterns=extra,
            extra_sensitive_keys=extra_keys,
            audit_log_allowed=log_allowed,
            base_dir=base,
        )

    def to_dict(self) -> dict[str, Any]:
        tools: dict[str, Any] = {}
        for name, tool in self.tools.items():
            item: dict[str, Any] = {"kind": tool.kind}
            if tool.kind == "path":
                item.update(
                    {
                        "allowed_roots": [str(root) for root in tool.allowed_roots],
                        "path_mode": tool.path_mode,
                        "allowed_extensions": list(tool.allowed_extensions),
                        "max_bytes": tool.max_bytes,
                        "max_entries": tool.max_entries,
                    }
                )
            elif tool.kind == "http":
                item.update(
                    {
                        "allowed_schemes": list(tool.allowed_schemes),
                        "allowed_hosts": list(tool.allowed_hosts),
                        "allowed_path_prefixes": list(tool.allowed_path_prefixes),
                        "block_percent_encoded_path": tool.block_percent_encoded_path,
                        "block_percent_encoded_query": tool.block_percent_encoded_query,
                        "block_secret_in_url": tool.block_secret_in_url,
                        "max_url_length": tool.max_url_length,
                        "max_query_params": tool.max_query_params,
                        "max_query_value_length": tool.max_query_value_length,
                        "allow_private_ips": tool.allow_private_ips,
                        "max_response_bytes": tool.max_response_bytes,
                    }
                )
            tools[name] = item
        return {
            "version": SUPPORTED_VERSION,
            "scan": {
                "block_severity": self.scan.block_severity,
                "disabled_rules": sorted(self.scan.disabled_rules),
                "max_bytes": self.scan.max_bytes,
                "include_extensions": list(self.scan.include_extensions),
            },
            "tools": tools,
            "tool_results": {
                "scan_injection": self.tool_results.scan_injection,
                "block_injection": self.tool_results.block_injection,
            },
            "tool_manifest": {
                "scan_injection": self.tool_manifest.scan_injection,
                "block_injection": self.tool_manifest.block_injection,
                "block_changes": self.tool_manifest.block_changes,
                "pinned_sha256": dict(self.tool_manifest.pinned_sha256),
            },
            "mcp": {
                "allowed_resources": (
                    list(self.mcp.allowed_resources)
                    if self.mcp.allowed_resources is not None
                    else None
                ),
                "allowed_prompts": (
                    list(self.mcp.allowed_prompts)
                    if self.mcp.allowed_prompts is not None
                    else None
                ),
                "allowed_roots": (
                    list(self.mcp.allowed_roots)
                    if self.mcp.allowed_roots is not None
                    else None
                ),
                "allowed_elicitation_urls": (
                    list(self.mcp.allowed_elicitation_urls)
                    if self.mcp.allowed_elicitation_urls is not None
                    else None
                ),
                "allowed_icon_urls": (
                    list(self.mcp.allowed_icon_urls)
                    if self.mcp.allowed_icon_urls is not None
                    else None
                ),
                "blocked_mime_types": (
                    list(self.mcp.blocked_mime_types)
                    if self.mcp.blocked_mime_types is not None
                    else None
                ),
                "allowed_sampling_context": (
                    list(self.mcp.allowed_sampling_context)
                    if self.mcp.allowed_sampling_context is not None
                    else None
                ),
                "max_sampling_tokens": self.mcp.max_sampling_tokens,
                "max_sampling_messages": self.mcp.max_sampling_messages,
                "max_sampling_request_bytes": self.mcp.max_sampling_request_bytes,
                "allowed_sampling_tools": (
                    list(self.mcp.allowed_sampling_tools)
                    if self.mcp.allowed_sampling_tools is not None
                    else None
                ),
                "max_sampling_tools": self.mcp.max_sampling_tools,
                "allowed_sampling_tool_choices": (
                    list(self.mcp.allowed_sampling_tool_choices)
                    if self.mcp.allowed_sampling_tool_choices is not None
                    else None
                ),
                "trusted_tool_annotations": (
                    list(self.mcp.trusted_tool_annotations)
                    if self.mcp.trusted_tool_annotations is not None
                    else None
                ),
                "inspect_blob_resources": self.mcp.inspect_blob_resources,
            },
            "input": {
                "scan_injection": self.input.scan_injection,
                "block_injection": self.input.block_injection,
            },
            "dlp": {
                "enabled": self.dlp_enabled,
                "redaction_label": self.redaction_label,
                "extra_patterns": list(self.extra_dlp_patterns),
                "extra_sensitive_keys": list(self.extra_sensitive_keys),
            },
            "audit": {"log_allowed": self.audit_log_allowed},
        }


DEFAULT_POLICY_DICT: dict[str, Any] = {
    "version": SUPPORTED_VERSION,
    "scan": {
        "block_severity": "high",
        "disabled_rules": [],
        "max_bytes": 2_000_000,
        "include_extensions": list(DEFAULT_INCLUDE_EXTENSIONS),
    },
    "tools": {
        "read_file": {
            "kind": "path",
            "allowed_roots": ["./kb"],
            "path_mode": "file",
            "allowed_extensions": [],
            "max_bytes": 10_000_000,
        },
        "list_dir": {
            "kind": "path",
            "allowed_roots": ["./kb"],
            "path_mode": "dir",
            "max_entries": 500,
        },
        "http_get": {
            "kind": "http",
            "allowed_schemes": ["https"],
            "allowed_hosts": [],
            "allowed_path_prefixes": [],
            "block_percent_encoded_path": True,
            "block_percent_encoded_query": True,
            "block_secret_in_url": True,
            "max_url_length": 512,
            "max_query_params": 32,
            "max_query_value_length": 128,
            "allow_private_ips": False,
            "max_response_bytes": 4_000_000,
        },
        "calc": {"kind": "safe"},
    },
    "tool_results": {"scan_injection": True, "block_injection": True},
    "tool_manifest": {
        "scan_injection": True,
        "block_injection": True,
        "block_changes": True,
        "pinned_sha256": {},
    },
    "mcp": {
        "allowed_resources": None,
        "allowed_prompts": None,
        "allowed_roots": None,
        "allowed_elicitation_urls": None,
        "allowed_icon_urls": None,
        "blocked_mime_types": None,
        "allowed_sampling_context": None,
        "max_sampling_tokens": None,
        "max_sampling_messages": None,
        "max_sampling_request_bytes": None,
        "allowed_sampling_tools": None,
        "max_sampling_tools": None,
        "allowed_sampling_tool_choices": None,
        "trusted_tool_annotations": None,
        "inspect_blob_resources": False,
    },
    "input": {"scan_injection": True, "block_injection": True},
    "dlp": {
        "enabled": True,
        "redaction_label": "[REDACTED]",
        "extra_patterns": [],
        "extra_sensitive_keys": [],
    },
    "audit": {"log_allowed": False},
}


def _require_bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{path} must be a boolean")
    return value


def _require_pos_int(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise PolicyError(f"{path} must be a positive integer")
    return value


def _require_str_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise PolicyError(f"{path} must be a list of non-empty strings")
    return [item.strip() for item in value]


def _parse_scan(raw: Any) -> ScanPolicy:
    if not isinstance(raw, Mapping):
        raise PolicyError("scan must be an object")
    unknown = set(raw) - {"block_severity", "disabled_rules", "max_bytes", "include_extensions"}
    if unknown:
        raise PolicyError(f"unknown scan keys: {sorted(unknown)}")
    block = raw.get("block_severity", "high")
    if block not in {"low", "medium", "high"}:
        raise PolicyError("scan.block_severity must be low, medium or high")
    disabled = raw.get("disabled_rules", [])
    disabled_list = _require_str_list(disabled, "scan.disabled_rules") if disabled else []
    max_bytes = _require_pos_int(raw.get("max_bytes", 2_000_000), "scan.max_bytes")
    extensions = raw.get("include_extensions", list(DEFAULT_INCLUDE_EXTENSIONS))
    ext_list = _require_str_list(extensions, "scan.include_extensions") if extensions else []
    normalized_ext = tuple(sorted({(ext if ext.startswith(".") else "." + ext).lower() for ext in ext_list}))
    return ScanPolicy(
        block_severity=block,
        disabled_rules=frozenset(disabled_list),
        max_bytes=max_bytes,
        include_extensions=normalized_ext,
    )


def _parse_tools(raw: Any, base_dir: Path) -> dict[str, ToolPolicy]:
    if not isinstance(raw, Mapping):
        raise PolicyError("tools must be an object")
    tools: dict[str, ToolPolicy] = {}
    for name, item in raw.items():
        if not isinstance(name, str) or not name or name != name.strip():
            raise PolicyError(f"invalid tool name: {name!r}")
        if not isinstance(item, Mapping):
            raise PolicyError(f"tools.{name} must be an object")
        kind = item.get("kind")
        if kind not in {"path", "http", "safe"}:
            raise PolicyError(f"tools.{name}.kind must be path, http or safe")
        if kind == "path":
            allowed = {
                "kind",
                "allowed_roots",
                "path_mode",
                "allowed_extensions",
                "max_bytes",
                "max_entries",
            }
            unknown = set(item) - allowed
            if unknown:
                raise PolicyError(f"unknown tools.{name} keys: {sorted(unknown)}")
            roots_raw = _require_str_list(item.get("allowed_roots", []), f"tools.{name}.allowed_roots")
            roots = tuple((base_dir / root).resolve() if not Path(root).is_absolute() else Path(root).resolve() for root in roots_raw)
            mode = item.get("path_mode", "file")
            if mode not in {"file", "dir", "any"}:
                raise PolicyError(f"tools.{name}.path_mode must be file, dir or any")
            extensions_raw = item.get("allowed_extensions", [])
            extensions_list = _require_str_list(extensions_raw, f"tools.{name}.allowed_extensions") if extensions_raw else []
            extensions = tuple(sorted({(ext if ext.startswith(".") else "." + ext).lower() for ext in extensions_list}))
            tools[name] = ToolPolicy(
                kind="path",
                allowed_roots=roots,
                path_mode=mode,
                allowed_extensions=extensions,
                max_bytes=_require_pos_int(item.get("max_bytes", 10_000_000), f"tools.{name}.max_bytes"),
                max_entries=_require_pos_int(item.get("max_entries", 500), f"tools.{name}.max_entries"),
            )
        elif kind == "http":
            allowed = {
                "kind",
                "allowed_schemes",
                "allowed_hosts",
                "allowed_path_prefixes",
                "block_percent_encoded_path",
                "block_percent_encoded_query",
                "block_secret_in_url",
                "max_url_length",
                "max_query_params",
                "max_query_value_length",
                "allow_private_ips",
                "max_response_bytes",
            }
            unknown = set(item) - allowed
            if unknown:
                raise PolicyError(f"unknown tools.{name} keys: {sorted(unknown)}")
            schemes_raw = _require_str_list(item.get("allowed_schemes", ["https"]), f"tools.{name}.allowed_schemes")
            schemes = tuple(sorted({scheme.lower() for scheme in schemes_raw}))
            bad_schemes = [scheme for scheme in schemes if scheme not in {"http", "https"}]
            if bad_schemes:
                raise PolicyError(f"tools.{name}.allowed_schemes only supports http/https: {bad_schemes}")
            hosts = tuple(sorted({host.lower().rstrip(".") for host in _require_str_list(item.get("allowed_hosts", []), f"tools.{name}.allowed_hosts")}))
            for host in hosts:
                if host == "*" or host.startswith("*.") and len(host) <= 2:
                    raise PolicyError(f"tools.{name}.allowed_hosts has an unsafe wildcard: {host!r}")
            prefixes_list = _require_str_list(item.get("allowed_path_prefixes", []), f"tools.{name}.allowed_path_prefixes") if item.get("allowed_path_prefixes") else []
            for prefix in prefixes_list:
                if not prefix.startswith("/"):
                    raise PolicyError(f"tools.{name}.allowed_path_prefixes must start with '/': {prefix!r}")
            tools[name] = ToolPolicy(
                kind="http",
                allowed_schemes=schemes,
                allowed_hosts=hosts,
                allowed_path_prefixes=tuple(prefixes_list),
                block_percent_encoded_path=_require_bool(
                    item.get("block_percent_encoded_path", True), f"tools.{name}.block_percent_encoded_path"
                ),
                block_percent_encoded_query=_require_bool(
                    item.get("block_percent_encoded_query", True), f"tools.{name}.block_percent_encoded_query"
                ),
                block_secret_in_url=_require_bool(item.get("block_secret_in_url", True), f"tools.{name}.block_secret_in_url"),
                max_url_length=_require_pos_int(item.get("max_url_length", 512), f"tools.{name}.max_url_length"),
                max_query_params=_require_pos_int(item.get("max_query_params", 32), f"tools.{name}.max_query_params"),
                max_query_value_length=_require_pos_int(
                    item.get("max_query_value_length", 128), f"tools.{name}.max_query_value_length"
                ),
                allow_private_ips=_require_bool(
                    item.get("allow_private_ips", False), f"tools.{name}.allow_private_ips"
                ),
                max_response_bytes=_require_pos_int(
                    item.get("max_response_bytes", 4_000_000), f"tools.{name}.max_response_bytes"
                ),
            )
        else:
            unknown = set(item) - {"kind"}
            if unknown:
                raise PolicyError(f"unknown tools.{name} keys: {sorted(unknown)}")
            tools[name] = ToolPolicy(kind="safe")
    return tools


def _parse_tool_results(raw: Any) -> ToolResultPolicy:
    if not isinstance(raw, Mapping):
        raise PolicyError("tool_results must be an object")
    unknown = set(raw) - {"scan_injection", "block_injection"}
    if unknown:
        raise PolicyError(f"unknown tool_results keys: {sorted(unknown)}")
    return ToolResultPolicy(
        scan_injection=_require_bool(raw.get("scan_injection", True), "tool_results.scan_injection"),
        block_injection=_require_bool(raw.get("block_injection", True), "tool_results.block_injection"),
    )


def _parse_tool_manifest(raw: Any) -> ToolManifestPolicy:
    if not isinstance(raw, Mapping):
        raise PolicyError("tool_manifest must be an object")
    unknown = set(raw) - {"scan_injection", "block_injection", "block_changes", "pinned_sha256"}
    if unknown:
        raise PolicyError(f"unknown tool_manifest keys: {sorted(unknown)}")
    pins_raw = raw.get("pinned_sha256", {})
    if not isinstance(pins_raw, Mapping):
        raise PolicyError("tool_manifest.pinned_sha256 must be an object")
    pins: list[tuple[str, str]] = []
    for server, digest in pins_raw.items():
        if not isinstance(server, str) or not server.strip():
            raise PolicyError("tool_manifest.pinned_sha256 server names must be non-empty strings")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise PolicyError(
                f"tool_manifest.pinned_sha256[{server!r}] must be a lowercase 64-char sha256 hex digest"
            )
        pins.append((server.strip(), digest))
    return ToolManifestPolicy(
        scan_injection=_require_bool(raw.get("scan_injection", True), "tool_manifest.scan_injection"),
        block_injection=_require_bool(raw.get("block_injection", True), "tool_manifest.block_injection"),
        block_changes=_require_bool(raw.get("block_changes", True), "tool_manifest.block_changes"),
        pinned_sha256=tuple(sorted(pins)),
    )


def _parse_mcp(raw: Any) -> MCPPolicy:
    if raw is None:
        return MCPPolicy()
    if not isinstance(raw, Mapping):
        raise PolicyError("mcp must be an object")
    unknown = set(raw) - {
        "allowed_resources",
        "allowed_prompts",
        "allowed_roots",
        "allowed_elicitation_urls",
        "allowed_icon_urls",
        "blocked_mime_types",
        "allowed_sampling_context",
        "max_sampling_tokens",
        "max_sampling_messages",
        "max_sampling_request_bytes",
        "allowed_sampling_tools",
        "max_sampling_tools",
        "allowed_sampling_tool_choices",
        "trusted_tool_annotations",
        "inspect_blob_resources",
    }
    if unknown:
        raise PolicyError(f"unknown mcp keys: {sorted(unknown)}")

    def parse_targets(key: str, *, resource: bool) -> tuple[str, ...] | None:
        if key not in raw or raw[key] is None:
            return None
        items = _require_str_list(raw[key], f"mcp.{key}")
        for item in items:
            if any(ord(ch) < 32 or ch.isspace() for ch in item):
                raise PolicyError(f"mcp.{key} entries must not contain whitespace or control characters")
            if resource:
                if "*" in item and (not item.endswith("*") or item.count("*") != 1):
                    raise PolicyError(
                        f"mcp.{key} wildcard is only allowed as a single trailing '*': {item!r}"
                    )
                base = item[:-1] if item.endswith("*") else item
                sep = base.find("://")
                if sep <= 0:
                    raise PolicyError(
                        f"mcp.{key} entries must be URIs containing '://': {item!r}"
                    )
            elif "*" in item:
                raise PolicyError(f"mcp.{key} entries do not support wildcards: {item!r}")
        return tuple(sorted(set(items)))

    def parse_mime_types(key: str) -> tuple[str, ...] | None:
        if key not in raw or raw[key] is None:
            return None
        items = _require_str_list(raw[key], f"mcp.{key}")
        normalized_items: list[str] = []
        for item in items:
            base = item.split(";", 1)[0].strip().lower()
            if not base:
                raise PolicyError(f"mcp.{key} entries must be non-empty MIME types")
            if any(ord(ch) < 32 or ch.isspace() or ch == "*" for ch in base):
                raise PolicyError(
                    f"mcp.{key} entries must be exact MIME types without whitespace or wildcards: {item!r}"
                )
            if base.count("/") != 1 or base.startswith("/") or base.endswith("/"):
                raise PolicyError(
                    f"mcp.{key} entries must be type/subtype MIME types: {item!r}"
                )
            normalized_items.append(base)
        return tuple(sorted(set(normalized_items)))

    def parse_sampling_context() -> tuple[str, ...] | None:
        key = "allowed_sampling_context"
        if key not in raw or raw[key] is None:
            return None
        items = _require_str_list(raw[key], f"mcp.{key}")
        allowed = {"none", "thisServer", "allServers"}
        for item in items:
            if item not in allowed:
                raise PolicyError(
                    f"mcp.{key} entries must be one of none, thisServer, allServers: {item!r}"
                )
        return tuple(sorted(set(items)))

    def parse_sampling_tool_choices() -> tuple[str, ...] | None:
        key = "allowed_sampling_tool_choices"
        if key not in raw or raw[key] is None:
            return None
        items = _require_str_list(raw[key], f"mcp.{key}")
        allowed = {"auto", "required", "none"}
        for item in items:
            if item not in allowed:
                raise PolicyError(
                    f"mcp.{key} entries must be one of auto, required, none: {item!r}"
                )
        return tuple(sorted(set(items)))

    def parse_positive_int(key: str) -> int | None:
        if key not in raw or raw[key] is None:
            return None
        value = raw[key]
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise PolicyError(f"mcp.{key} must be a positive integer")
        return value

    return MCPPolicy(
        allowed_resources=parse_targets("allowed_resources", resource=True),
        allowed_prompts=parse_targets("allowed_prompts", resource=False),
        allowed_roots=parse_targets("allowed_roots", resource=True),
        allowed_elicitation_urls=parse_targets("allowed_elicitation_urls", resource=True),
        allowed_icon_urls=parse_targets("allowed_icon_urls", resource=True),
        blocked_mime_types=parse_mime_types("blocked_mime_types"),
        allowed_sampling_context=parse_sampling_context(),
        max_sampling_tokens=parse_positive_int("max_sampling_tokens"),
        max_sampling_messages=parse_positive_int("max_sampling_messages"),
        max_sampling_request_bytes=parse_positive_int("max_sampling_request_bytes"),
        allowed_sampling_tools=parse_targets(
            "allowed_sampling_tools", resource=False
        ),
        max_sampling_tools=parse_positive_int("max_sampling_tools"),
        allowed_sampling_tool_choices=parse_sampling_tool_choices(),
        trusted_tool_annotations=parse_targets(
            "trusted_tool_annotations", resource=False
        ),
        inspect_blob_resources=_require_bool(
            raw.get("inspect_blob_resources", False),
            "mcp.inspect_blob_resources",
        ),
    )


def _parse_input(raw: Any) -> InputPolicy:
    if not isinstance(raw, Mapping):
        raise PolicyError("input must be an object")
    unknown = set(raw) - {"scan_injection", "block_injection"}
    if unknown:
        raise PolicyError(f"unknown input keys: {sorted(unknown)}")
    return InputPolicy(
        scan_injection=_require_bool(raw.get("scan_injection", True), "input.scan_injection"),
        block_injection=_require_bool(raw.get("block_injection", True), "input.block_injection"),
    )


def _parse_dlp(raw: Any) -> tuple[dict[str, Any], tuple[str, ...], tuple[str, ...]]:
    if not isinstance(raw, Mapping):
        raise PolicyError("dlp must be an object")
    unknown = set(raw) - {"enabled", "redaction_label", "extra_patterns", "extra_sensitive_keys"}
    if unknown:
        raise PolicyError(f"unknown dlp keys: {sorted(unknown)}")
    enabled = _require_bool(raw.get("enabled", True), "dlp.enabled")
    label = raw.get("redaction_label", "[REDACTED]")
    if not isinstance(label, str) or not label:
        raise PolicyError("dlp.redaction_label must be a non-empty string")
    extra_raw = raw.get("extra_patterns", [])
    if not isinstance(extra_raw, list) or any(not isinstance(p, str) or not p for p in extra_raw):
        raise PolicyError("dlp.extra_patterns must be a list of non-empty regex strings")
    for pattern in extra_raw:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise PolicyError(f"invalid dlp.extra_patterns regex {pattern!r}: {exc}") from exc
    extra_keys_raw = raw.get("extra_sensitive_keys", [])
    if not isinstance(extra_keys_raw, list) or any(
        not isinstance(k, str) or not k.strip() for k in extra_keys_raw
    ):
        raise PolicyError("dlp.extra_sensitive_keys must be a list of non-empty key names")
    for key_name in extra_keys_raw:
        if not re.sub(r"[^a-z0-9]", "", key_name.lower()):
            raise PolicyError(f"dlp.extra_sensitive_keys entry {key_name!r} has no letters or digits")
    return {"enabled": enabled, "label": label}, tuple(extra_raw), tuple(extra_keys_raw)


def default_policy(base_dir: str | Path | None = None) -> GuardPolicy:
    base = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()
    return GuardPolicy.from_dict(DEFAULT_POLICY_DICT, base_dir=base)


def load_policy(path: str | Path | None = None) -> GuardPolicy:
    """Load a JSON policy file; relative allowed_roots resolve against the policy file directory."""
    if path is None:
        return default_policy()
    policy_path = Path(path)
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read policy {policy_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"invalid JSON in policy {policy_path}: {exc}") from exc
    return GuardPolicy.from_dict(data, base_dir=policy_path.resolve().parent)