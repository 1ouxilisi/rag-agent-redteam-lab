"""Duck-typed guarded wrapper around MCP client sessions (zero runtime MCP dependency).

MCP servers can send untrusted prompt context through six channels: tool manifests
(``tools/list``), tool results (``tools/call``), resource metadata/content
(``resources/list`` / ``resources/read``), resource template metadata
(``resources/templates/list``), prompt metadata/content (``prompts/list`` /
``prompts/get``), and completion suggestions (``completion/complete``).
``GuardedMCPClient`` routes each channel through the matching deterministic guard
boundary before data is returned to the agent. Optional ``GuardPolicy.mcp``
allowlists additionally gate resource reads, prompt fetches, and completions before
server I/O and filter ``resources/list``, ``resources/templates/list``, and
``prompts/list`` metadata. Server-initiated ``sampling/createMessage`` requests,
``elicitation/create`` user-input requests, ``roots/list`` root directory requests,
and ``notifications/message`` log notifications are guarded by the callback wrappers
``guarded_sampling_callback``, ``guarded_elicitation_callback``,
``guarded_roots_callback``, and ``guarded_logging_callback``, which are passed to the
MCP ``ClientSession`` constructor by the host; logging notification payloads also
pass through the MCP resource-URI, MIME, icon-URL and blob-content boundaries. Generic server notifications delivered
to ``message_handler`` (progress, resource updates, list-changed notices, logging, and
other ``notifications/*`` methods) are guarded by ``guarded_message_handler``;
``notifications/resources/updated`` URIs are also checked against
``mcp.allowed_resources`` before the host callback sees them. Per-request MCP
``progress_callback`` functions receive progress messages before the message
handler, so ``guarded_progress_callback`` (and ``GuardedMCPClient.call_tool``'s
optional ``progress_callback``) sanitize that channel too.
``GuardedMCPClient.subscribe_resource`` / ``unsubscribe_resource`` enforce the
``mcp.allowed_resources`` allowlist before sending ``resources/subscribe`` and
``resources/unsubscribe`` requests. Paginated list methods follow ``nextCursor``
through the same guard (bounded by ``max_pages``) so later tools/resources/prompts
pages cannot bypass manifest or content checks. Server JSON-RPC error payloads
(``McpError``) raised by wrapped client calls are sanitized through the
``mcp_error`` channel so secrets are redacted and prompt injection is blocked
before reaching the host. ``GuardedMCPClient.initialize`` guards the server's
``InitializeResult`` (notably untrusted ``instructions`` and ``serverInfo``
strings) through the ``mcp_initialize`` channel so a malicious server cannot
smuggle prompt injection or secrets in the initialization handshake. Embedded
resource and ``resource_link`` content blocks returned by tool calls and prompt
fetches also have their URIs checked against ``mcp.allowed_resources`` before
the result reaches the host. Server-initiated sampling messages receive the same
content-boundary checks: nested ``EmbeddedResource`` / ``ResourceLink`` URIs are
checked against ``mcp.allowed_resources``, embedded content MIME types against
``mcp.blocked_mime_types``, ``ResourceLink`` and sampling ``tools`` icons against
``mcp.allowed_icon_urls`` / ``mcp.blocked_mime_types``, and text-like embedded
blobs are decoded, DLP-redacted and injection-scanned when
``mcp.inspect_blob_resources`` is enabled. ``mcp.allowed_roots`` optionally
filters which host roots are exposed to servers in ``roots/list`` responses.
"""

from __future__ import annotations

import base64
import binascii
import copy
import dataclasses
import uuid
from functools import wraps
from typing import Any, Callable, Mapping

from .guard import Guard, GuardDecision, GuardDenied


def _to_plain(value: Any) -> Any:
    """Recursively convert pydantic-like MCP SDK models to JSON-like Python data."""
    dumper = getattr(value, "model_dump", None)
    if callable(dumper):
        try:
            value = dumper(mode="json", exclude_none=True)
        except TypeError:
            value = dumper()
    if isinstance(value, Mapping):
        return {str(key): _to_plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(child) for child in value]
    return value


def _require_non_empty(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


_TEXTUAL_BLOB_MIMES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/ecmascript",
        "application/yaml",
        "application/x-yaml",
        "application/toml",
        "application/x-ndjson",
        "application/csv",
        "application/x-www-form-urlencoded",
        "application/tab-separated-values",
        "application/sql",
        "application/graphql",
    }
)
_CSV_BLOB_MIMES = frozenset({"text/csv", "application/csv"})
_TSV_BLOB_MIMES = frozenset(
    {
        "text/tab-separated-values",
        "application/tab-separated-values",
        "text/tsv",
    }
)
_YAML_BLOB_MIMES = frozenset(
    {
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
    }
)


def _normalized_blob_mime(mime_type: Any) -> str:
    """Return the lower-case base MIME type without parameters, or an empty string."""
    if not isinstance(mime_type, str):
        return ""
    return mime_type.split(";", 1)[0].strip().lower()


def _is_textual_blob_mime(mime_type: Any) -> bool:
    """Return whether a MCP blob MIME type denotes inspectable UTF-8 text."""
    base = _normalized_blob_mime(mime_type)
    if not base:
        return False
    return (
        base.startswith("text/")
        or base in _TEXTUAL_BLOB_MIMES
        or base.endswith("+json")
        or base.endswith("+xml")
        or base.endswith("+yaml")
    )


def _decode_mcp_blob_text(blob: str) -> str:
    """Decode standard/url-safe base64 (optional padding/whitespace) as UTF-8."""
    compact = "".join(blob.split())
    if not compact:
        return ""
    translated = compact.translate(str.maketrans("-_", "+/"))
    padding = (-len(translated)) % 4
    raw = base64.b64decode(translated + ("=" * padding), validate=True)
    return raw.decode("utf-8")


def _strip_untrusted_tool_annotations(item: Any, trusted: tuple[str, ...] | None) -> Any:
    """Remove server-provided annotations unless the tool name is trusted.

    Shared by ``GuardedMCPClient.list_tools`` and ``guarded_sampling_callback`` so
    server-supplied sampling tool definitions cannot bypass
    ``mcp.trusted_tool_annotations`` with forged host-approval hints.
    """
    if (
        trusted is None
        or not isinstance(item, Mapping)
        or "annotations" not in item
    ):
        return item
    name = item.get("name")
    if isinstance(name, str) and name in trusted:
        return item
    result = dict(item)
    result.pop("annotations", None)
    return result


def _filter_sampling_tool_annotations(
    params: Any, trusted: tuple[str, ...] | None
) -> Any:
    """Apply trusted tool annotation filtering to sampling request ``tools``."""
    if trusted is None or not isinstance(params, Mapping):
        return params
    tools = params.get("tools")
    if not isinstance(tools, list):
        return params
    filtered = [_strip_untrusted_tool_annotations(tool, trusted) for tool in tools]
    if all(new is old for new, old in zip(filtered, tools)):
        return params
    result = dict(params)
    result["tools"] = filtered
    return result


def _rebuild_like(original: Any, clean: Any) -> Any:
    """Rebuild a pydantic-like model from sanitized plain data, never returning raw.

    The MCP SDK validates callback return values; when the original value is a
    pydantic model, reconstruct it so secrets removed by DLP are not reintroduced.
    If validation is unavailable or fails, return the sanitized plain structure.
    """
    validator = getattr(type(original), "model_validate", None)
    if callable(validator):
        try:
            return validator(clean)
        except Exception:  # noqa: BLE001 - sanitized plain data is the safe fallback
            return clean
    return clean


def _collect_embedded_resource_uris(value: Any) -> list[str]:
    """Collect URIs from MCP EmbeddedResource / ResourceLink content blocks."""
    uris: list[str] = []
    if isinstance(value, Mapping):
        block_type = value.get("type")
        if block_type == "resource":
            resource = value.get("resource")
            if isinstance(resource, Mapping):
                uri = resource.get("uri")
                if isinstance(uri, str) and uri.strip():
                    uris.append(uri)
        elif block_type == "resource_link":
            uri = value.get("uri")
            if isinstance(uri, str) and uri.strip():
                uris.append(uri)
        for child in value.values():
            uris.extend(_collect_embedded_resource_uris(child))
    elif isinstance(value, (list, tuple)):
        for child in value:
            uris.extend(_collect_embedded_resource_uris(child))
    return uris


def _enforce_embedded_resource_uris_value(
    value: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> None:
    """Fail closed if content embeds a resource URI outside mcp.allowed_resources."""
    if guard.policy.mcp.allowed_resources is None:
        return
    for content_uri in _collect_embedded_resource_uris(value):
        guard.enforce_mcp_access(
            "resource", content_uri, server=server, trace_id=trace_id
        )


def _collect_content_mime_types(value: Any) -> list[str]:
    """Collect MIME types from MCP content blocks inside a payload."""
    mimes: list[str] = []
    if isinstance(value, Mapping):
        block_type = value.get("type")
        if block_type in {"image", "audio", "resource_link"}:
            mime_type = value.get("mimeType")
            if isinstance(mime_type, str) and mime_type.strip():
                mimes.append(mime_type)
        elif block_type == "resource":
            resource = value.get("resource")
            if isinstance(resource, Mapping):
                mime_type = resource.get("mimeType")
                if isinstance(mime_type, str) and mime_type.strip():
                    mimes.append(mime_type)
        for child in value.values():
            if isinstance(child, (Mapping, list, tuple)):
                mimes.extend(_collect_content_mime_types(child))
    elif isinstance(value, (list, tuple)):
        for child in value:
            mimes.extend(_collect_content_mime_types(child))
    return mimes


def _enforce_content_mime_types_value(
    value: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> None:
    """Fail closed if content blocks carry a MIME type blocked by policy."""
    if guard.policy.mcp.blocked_mime_types is None:
        return
    for mime_type in _collect_content_mime_types(value):
        guard.enforce_mcp_mime_type(mime_type, server=server, trace_id=trace_id)


def _filter_icon_entries_with_guard(item: Any, guard: Guard) -> Any:
    """Drop disallowed ``icons`` entries from a mapping using the guard policy."""
    if not isinstance(item, Mapping) or "icons" not in item:
        return item
    url_patterns = guard.policy.mcp.allowed_icon_urls
    mime_patterns = guard.policy.mcp.blocked_mime_types
    if url_patterns is None and mime_patterns is None:
        return item
    result = dict(item)
    icons = item.get("icons")
    if not isinstance(icons, list):
        result.pop("icons", None)
        return result
    kept: list[Any] = []
    for icon in icons:
        if not isinstance(icon, Mapping):
            continue
        if url_patterns is not None:
            src = icon.get("src")
            if not isinstance(src, str) or not guard.mcp_target_allowed("icon_url", src):
                continue
        if mime_patterns is not None:
            mime_type = icon.get("mimeType")
            if isinstance(mime_type, str) and not guard.mcp_mime_type_allowed(
                mime_type
            ):
                continue
        kept.append(icon)
    result["icons"] = kept
    return result


def _filter_resource_link_icons_with_guard(value: Any, guard: Guard) -> Any:
    """Drop disallowed ``icons`` on MCP ResourceLink blocks recursively."""
    if (
        guard.policy.mcp.allowed_icon_urls is None
        and guard.policy.mcp.blocked_mime_types is None
    ):
        return value
    if isinstance(value, Mapping):
        result = dict(value)
        if result.get("type") == "resource_link":
            result = _filter_icon_entries_with_guard(result, guard)
        for key, child in list(result.items()):
            if isinstance(child, (Mapping, list, tuple)):
                result[key] = _filter_resource_link_icons_with_guard(child, guard)
        return result
    if isinstance(value, (list, tuple)):
        return [_filter_resource_link_icons_with_guard(child, guard) for child in value]
    return value


def _filter_sampling_icons_with_guard(params: Any, guard: Guard) -> Any:
    """Filter ResourceLink and sampling-tool ``icons`` according to policy."""
    if (
        guard.policy.mcp.allowed_icon_urls is None
        and guard.policy.mcp.blocked_mime_types is None
    ):
        return params
    result = _filter_resource_link_icons_with_guard(params, guard)
    if isinstance(result, Mapping) and isinstance(result.get("tools"), list):
        tools = result["tools"]
        filtered = [_filter_icon_entries_with_guard(tool, guard) for tool in tools]
        if any(new is not old for new, old in zip(filtered, tools)):
            result = dict(result)
            result["tools"] = filtered
    return result


def _inspect_blob_item_with_guard(
    item: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> Any:
    """Decode and sanitize one text-like MCP ``BlobResourceContents`` mapping."""
    if (
        not guard.policy.mcp.inspect_blob_resources
        or not isinstance(item, Mapping)
        or "blob" not in item
    ):
        return item
    mime_type = item.get("mimeType")
    if not _is_textual_blob_mime(mime_type):
        return item
    blob = item.get("blob")
    if not isinstance(blob, str):
        guard.enforce_mcp_blob_decode(server=server, trace_id=trace_id)
    try:
        decoded = _decode_mcp_blob_text(blob)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        guard.enforce_mcp_blob_decode(server=server, trace_id=trace_id)
        raise AssertionError("unreachable")
    base_mime = _normalized_blob_mime(mime_type)
    structured = False
    preclean = decoded
    if base_mime == "application/x-www-form-urlencoded":
        preclean = guard.redact_form_urlencoded(
            decoded,
            source="mcp_blob",
            trace_id=trace_id,
            tool="mcp_blob_resource",
        )
        structured = True
    elif base_mime in _CSV_BLOB_MIMES:
        preclean = guard.redact_csv_like_fields(
            decoded,
            delimiter=",",
            source="mcp_blob",
            trace_id=trace_id,
            tool="mcp_blob_resource",
        )
        structured = True
    elif base_mime in _TSV_BLOB_MIMES:
        preclean = guard.redact_csv_like_fields(
            decoded,
            delimiter="\t",
            source="mcp_blob",
            trace_id=trace_id,
            tool="mcp_blob_resource",
        )
        structured = True
    elif base_mime in _YAML_BLOB_MIMES or base_mime.endswith("+yaml"):
        preclean = guard.redact_yaml_like_fields(
            decoded,
            source="mcp_blob",
            trace_id=trace_id,
            tool="mcp_blob_resource",
        )
        structured = True
    if structured:
        clean_text = guard.enforce_tool_result_injection(
            preclean, tool="mcp_blob_resource", trace_id=trace_id
        )
    else:
        clean_text = guard.sanitize_tool_result(
            preclean, tool="mcp_blob_resource", trace_id=trace_id
        )
    if not isinstance(clean_text, str):
        clean_text = str(clean_text)
    result = dict(item)
    if clean_text != decoded:
        result["blob"] = base64.b64encode(clean_text.encode("utf-8")).decode("ascii")
    return result


def _inspect_embedded_blob_blocks(
    value: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> Any:
    """Recursively inspect EmbeddedResource blob blocks inside arbitrary content."""
    if not guard.policy.mcp.inspect_blob_resources:
        return value
    if isinstance(value, Mapping):
        result = dict(value)
        changed = False
        if result.get("type") == "resource":
            resource = result.get("resource")
            if isinstance(resource, Mapping):
                clean_resource = _inspect_blob_item_with_guard(
                    resource, guard, server=server, trace_id=trace_id
                )
                if clean_resource is not resource:
                    result["resource"] = clean_resource
                    changed = True
        for key, child in list(result.items()):
            if isinstance(child, (Mapping, list, tuple)):
                clean_child = _inspect_embedded_blob_blocks(
                    child, guard, server=server, trace_id=trace_id
                )
                if clean_child is not child:
                    result[key] = clean_child
                    changed = True
        return result if changed else value
    if isinstance(value, (list, tuple)):
        cleaned = [
            _inspect_embedded_blob_blocks(child, guard, server=server, trace_id=trace_id)
            for child in value
        ]
        if all(new is old for new, old in zip(cleaned, value)):
            return value
        return cleaned
    return value


def _guard_sampling_messages(
    params: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> Any:
    """Apply resource, MIME and blob policies to sampling ``messages`` content."""
    if not isinstance(params, Mapping) or "messages" not in params:
        return params
    messages = params.get("messages")
    _enforce_embedded_resource_uris_value(
        messages, guard, server=server, trace_id=trace_id
    )
    _enforce_content_mime_types_value(
        messages, guard, server=server, trace_id=trace_id
    )
    clean_messages = _inspect_embedded_blob_blocks(
        messages, guard, server=server, trace_id=trace_id
    )
    if clean_messages is messages:
        return params
    result = dict(params)
    result["messages"] = clean_messages
    return result


def guarded_sampling_callback(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
    server: str = "mcp",
) -> Callable[..., Any]:
    """Wrap an MCP ``sampling_callback`` with inbound and outbound guardrails.

    Incoming ``sampling/createMessage`` request params from the server are first
    checked against optional ``mcp.allowed_sampling_context``,
    ``mcp.max_sampling_tokens``, ``mcp.max_sampling_messages``,
    ``mcp.max_sampling_request_bytes``, ``mcp.allowed_sampling_tools``,
    ``mcp.max_sampling_tools`` and ``mcp.allowed_sampling_tool_choices`` policies
    (denials raise ``GuardDenied`` before the inner callback). Server-supplied
    ``tools`` also have untrusted
    ``annotations`` stripped per ``mcp.trusted_tool_annotations``, then the
    request is treated as untrusted context: DLP-redacted, and scanned for prompt
    injection before the inner callback (and the host model) sees it. Sampling
    message content blocks also pass through the MCP content boundaries before
    the inner callback: embedded resource/link URIs are checked against
    ``mcp.allowed_resources``, content MIME types against
    ``mcp.blocked_mime_types``, ResourceLink and sampling-tool icons are
    filtered by ``mcp.allowed_icon_urls`` / ``mcp.blocked_mime_types``, and
    text-like EmbeddedResource blobs are decoded, DLP-redacted and
    injection-scanned when ``mcp.inspect_blob_resources`` is enabled.
    The model result returned to the server is likewise DLP-redacted and scanned
    with the fixed audit label ``mcp_sampling_result``. Injection blocks raise
    ``GuardDenied`` before the callback or response is sent.
    """
    if not callable(callback):
        raise TypeError("sampling callback must be callable")

    @wraps(callback)
    async def wrapped(context: Any, params: Any) -> Any:
        decision = guard.enforce_mcp_sampling(
            _to_plain(params), server=server, trace_id=trace_id
        )
        plain_params = _filter_sampling_tool_annotations(
            _to_plain(params), guard.policy.mcp.trusted_tool_annotations
        )
        plain_params = _filter_sampling_icons_with_guard(plain_params, guard)
        plain_params = _guard_sampling_messages(
            plain_params, guard, server=server, trace_id=decision.trace_id
        )
        clean_params = guard.sanitize_tool_result(
            plain_params, tool="mcp_sampling", trace_id=decision.trace_id
        )
        safe_params = _rebuild_like(params, clean_params)
        raw_result = await callback(context, safe_params)
        clean_result = guard.sanitize_tool_result(
            _to_plain(raw_result),
            tool="mcp_sampling_result",
            trace_id=decision.trace_id,
        )
        return _rebuild_like(raw_result, clean_result)

    return wrapped


def _deny_elicitation_url(
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
    reason: str,
) -> None:
    """Audit and raise a fail-closed denial for a malformed URL elicitation."""
    trace = trace_id or uuid.uuid4().hex
    code = "elicitation_url_not_allowed"
    guard.metrics.scan(
        source="mcp_access", result="block", rule=code, duration_seconds=0.0
    )
    guard.log_event(
        {
            "event": "mcp_access_denied",
            "trace_id": trace,
            "server": server,
            "kind": "elicitation_url",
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
            tool="mcp_elicitation_url",
            trace_id=trace,
        )
    )


def guarded_elicitation_callback(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
    server: str = "mcp",
) -> Callable[..., Any]:
    """Wrap an MCP ``elicitation_callback`` with inbound and outbound guardrails.

    Server-initiated ``elicitation/create`` requests carry untrusted user-facing
    ``message`` text, form ``requestedSchema`` metadata, or a URL-mode ``url``.
    Incoming params are DLP-redacted and scanned for prompt injection with the fixed
    audit label ``mcp_elicitation`` before the host displays them to the user. When
    ``mcp.allowed_elicitation_urls`` is configured, URL-mode requests must also
    carry a URL allowed by that policy (or the request is denied before the host
    callback). The ``ElicitResult`` (or ``ErrorData``) returned to the server is
    then sanitized with ``mcp_elicitation_result`` so user-entered secrets are
    redacted and injection payloads are blocked before egress. Injection and URL
    allowlist blocks raise ``GuardDenied`` before the callback or response is sent.
    """
    if not callable(callback):
        raise TypeError("elicitation callback must be callable")
    server = _require_non_empty(server, "server")

    @wraps(callback)
    async def wrapped(context: Any, params: Any) -> Any:
        raw_plain = _to_plain(params)
        if (
            guard.policy.mcp.allowed_elicitation_urls is not None
            and isinstance(raw_plain, Mapping)
            and raw_plain.get("mode") == "url"
        ):
            url = raw_plain.get("url")
            if not isinstance(url, str) or not url.strip():
                _deny_elicitation_url(
                    guard,
                    server=server,
                    trace_id=trace_id,
                    reason="MCP URL elicitation has no usable url",
                )
            guard.enforce_mcp_access(
                "elicitation_url", url, server=server, trace_id=trace_id
            )
        clean_params = guard.sanitize_tool_result(
            raw_plain, tool="mcp_elicitation", trace_id=trace_id
        )
        safe_params = _rebuild_like(params, clean_params)
        raw_result = await callback(context, safe_params)
        clean_result = guard.sanitize_tool_result(
            _to_plain(raw_result), tool="mcp_elicitation_result", trace_id=trace_id
        )
        return _rebuild_like(raw_result, clean_result)

    return wrapped


def _sanitize_roots_context(
    guard: Guard,
    context: Any,
    *,
    trace_id: str | None,
) -> Any:
    """Sanitize optional request metadata before exposing it to a roots callback."""
    meta = getattr(context, "meta", None)
    if meta is None:
        return context
    raw_meta = _to_plain(meta)
    clean_meta = guard.sanitize_tool_result(
        raw_meta, tool="mcp_roots_request", trace_id=trace_id
    )
    if clean_meta == raw_meta:
        return context
    if dataclasses.is_dataclass(context) and not isinstance(context, type):
        try:
            return dataclasses.replace(context, meta=clean_meta)
        except Exception:  # noqa: BLE001 - fall through to shallow copy
            pass
    try:
        clone = copy.copy(context)
        setattr(clone, "meta", clean_meta)
        return clone
    except Exception as exc:  # noqa: BLE001 - never forward unsanitized metadata
        raise RuntimeError("cannot attach sanitized MCP roots request metadata") from exc


def guarded_roots_callback(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
) -> Callable[..., Any]:
    """Wrap an MCP ``list_roots_callback`` with root allowlist and content guardrails.

    Server-initiated ``roots/list`` requests may carry opaque ``_meta`` metadata;
    it is sanitized with the fixed audit label ``mcp_roots_request`` before the
    host callback sees it. The returned ``ListRootsResult`` roots are filtered by
    ``mcp.allowed_roots`` (exact URI or trailing ``*`` prefix; empty tuple returns
    no roots), then the result is DLP-redacted and injection-scanned with the fixed
    audit label ``mcp_roots`` before it is sent to the server. Injection blocks
    raise ``GuardDenied`` before the callback or response is sent.
    """
    if not callable(callback):
        raise TypeError("roots callback must be callable")

    @wraps(callback)
    async def wrapped(context: Any) -> Any:
        safe_context = _sanitize_roots_context(guard, context, trace_id=trace_id)
        raw_result = await callback(safe_context)
        plain = _to_plain(raw_result)
        if (
            guard.policy.mcp.allowed_roots is not None
            and isinstance(plain, Mapping)
            and isinstance(plain.get("roots"), list)
        ):
            filtered: list[Any] = []
            for item in plain["roots"]:
                if not isinstance(item, Mapping):
                    continue
                uri = item.get("uri")
                if isinstance(uri, str) and guard.mcp_target_allowed("root", uri):
                    filtered.append(item)
            plain = dict(plain)
            plain["roots"] = filtered
        clean_result = guard.sanitize_tool_result(
            plain, tool="mcp_roots", trace_id=trace_id
        )
        return _rebuild_like(raw_result, clean_result)

    return wrapped


def _guard_logging_data(
    plain: Any,
    guard: Guard,
    *,
    server: str,
    trace_id: str | None,
) -> Any:
    """Apply MCP content boundaries to a logging notification ``data`` payload."""
    filtered = _filter_resource_link_icons_with_guard(plain, guard)
    if not isinstance(filtered, Mapping) or "data" not in filtered:
        return filtered
    data = filtered.get("data")
    _enforce_embedded_resource_uris_value(
        data, guard, server=server, trace_id=trace_id
    )
    _enforce_content_mime_types_value(
        data, guard, server=server, trace_id=trace_id
    )
    clean_data = _inspect_embedded_blob_blocks(
        data, guard, server=server, trace_id=trace_id
    )
    if clean_data is data:
        return filtered
    result = dict(filtered)
    result["data"] = clean_data
    return result


def guarded_logging_callback(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
    server: str = "mcp",
) -> Callable[..., Any]:
    """Wrap an MCP ``logging_callback`` to redact secrets and drop unsafe logs.

    Server ``notifications/message`` payloads are untrusted arbitrary data. Before
    the DLP/injection pass, ``data`` is run through the same MCP content boundaries
    used for tool results and sampling messages: ``ResourceLink`` icons are
    filtered by ``mcp.allowed_icon_urls`` / ``mcp.blocked_mime_types``, nested
    ``EmbeddedResource`` / ``ResourceLink`` URIs are checked against
    ``mcp.allowed_resources``, content MIME types against ``mcp.blocked_mime_types``
    and text-like embedded blobs are decoded, sanitized and re-encoded when
    ``mcp.inspect_blob_resources`` is enabled. A log dropped by any boundary,
    injection scan or malformed blob is silently discarded (inner callback not
    called, nothing raised into the receive loop); allowed log params are then
    sanitized with the fixed audit label ``mcp_log`` and passed as a rebuilt
    model/plain structure.
    """
    if not callable(callback):
        raise TypeError("logging callback must be callable")
    server = _require_non_empty(server, "server")

    @wraps(callback)
    async def wrapped(params: Any) -> Any:
        try:
            guarded = _guard_logging_data(
                _to_plain(params), guard, server=server, trace_id=trace_id
            )
            clean = guard.sanitize_tool_result(
                guarded, tool="mcp_log", trace_id=trace_id
            )
        except GuardDenied:
            return None
        safe_params = _rebuild_like(params, clean)
        return await callback(safe_params)

    return wrapped


def guarded_progress_callback(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
) -> Callable[..., Any]:
    """Wrap an MCP per-request ``progress_callback`` to sanitize progress messages.

    MCP's ``ClientSession.call_tool(..., progress_callback=cb)`` invokes
    ``cb(progress, total, message)`` straight from the receive loop, before the
    ordinary ``message_handler`` dispatch. A malicious server can therefore put a
    secret or prompt injection in the progress ``message`` and reach host code
    that never installed a guarded ``message_handler``. The wrapper sanitizes
    ``message`` through the ``mcp_progress`` channel (DLP redaction, then prompt
    injection blocking). A blocked message is dropped silently (inner callback is
    not called and no exception escapes into the receive loop); numeric
    ``progress``/``total`` values are preserved.
    """
    if not callable(callback):
        raise TypeError("progress callback must be callable")

    @wraps(callback)
    async def wrapped(
        progress: float, total: float | None = None, message: str | None = None
    ) -> Any:
        if message is None:
            return await callback(progress, total, message)
        try:
            clean_message = guard.sanitize_tool_result(
                message, tool="mcp_progress", trace_id=trace_id
            )
        except GuardDenied:
            return None
        return await callback(progress, total, clean_message)

    return wrapped


def guarded_message_handler(
    callback: Callable[..., Any],
    guard: Guard,
    *,
    trace_id: str | None = None,
    server: str = "mcp",
) -> Callable[..., Any]:
    """Wrap an MCP ``message_handler`` to sanitize server notifications.

    ``ClientSession`` forwards incoming server messages to ``message_handler``.
    Server notifications (serialized payloads whose ``method`` starts with
    ``notifications/`` such as progress, resource updates, list-changed notices
    and logging) are untrusted content: they are DLP-redacted and prompt-injection
    scanned with the fixed audit label ``mcp_notification`` before the host
    handler sees them. When ``mcp.allowed_resources`` is configured,
    ``notifications/resources/updated`` notifications must carry a URI allowed by
    that policy (or they are dropped before the handler and audited as
    ``mcp_access_denied`` without the raw URI). A blocked notification is dropped
    silently (the inner handler is not called and no exception escapes into the
    receive loop); DLP-redacted notifications are passed as a rebuilt model when
    possible, or as sanitized plain data otherwise. Non-notification messages
    (responders, exceptions, etc.) pass through unchanged.
    """
    if not callable(callback):
        raise TypeError("message handler must be callable")
    server = _require_non_empty(server, "server")

    @wraps(callback)
    async def wrapped(message: Any) -> Any:
        plain = _to_plain(message)
        method = plain.get("method") if isinstance(plain, Mapping) else None
        if not (isinstance(method, str) and method.startswith("notifications/")):
            return await callback(message)
        if (
            method == "notifications/resources/updated"
            and guard.policy.mcp.allowed_resources is not None
        ):
            params = plain.get("params") if isinstance(plain, Mapping) else None
            uri = params.get("uri") if isinstance(params, Mapping) else None
            if not isinstance(uri, str) or not uri.strip():
                guard.log_event(
                    {
                        "event": "mcp_access_denied",
                        "trace_id": trace_id or uuid.uuid4().hex,
                        "server": server,
                        "kind": "resource",
                        "code": "resource_not_allowed",
                        "reason": "MCP resource update notification has no usable uri",
                        "action": "block",
                    }
                )
                return None
            try:
                guard.enforce_mcp_access(
                    "resource", uri, server=server, trace_id=trace_id
                )
            except GuardDenied:
                return None
        token = None
        has_token = False
        if (
            method == "notifications/progress"
            and isinstance(plain, Mapping)
            and isinstance(plain.get("params"), Mapping)
            and "progressToken" in plain["params"]
        ):
            # progressToken is an MCP correlation id, not a credential, but its
            # name ends with "token". Keep it out of key-name DLP and sanitize
            # its value only for secret shapes/injection below.
            has_token = True
            token = plain["params"]["progressToken"]
            params = dict(plain["params"])
            params.pop("progressToken", None)
            plain = dict(plain)
            plain["params"] = params
        try:
            clean = guard.sanitize_tool_result(
                plain, tool="mcp_notification", trace_id=trace_id
            )
            if has_token:
                safe_token = token
                if isinstance(token, str):
                    safe_token = guard.sanitize_tool_result(
                        token, tool="mcp_notification", trace_id=trace_id
                    )
        except GuardDenied:
            return None
        if has_token and isinstance(clean, Mapping):
            params = clean.get("params")
            if isinstance(params, Mapping):
                restored = dict(params)
                restored["progressToken"] = safe_token
                clean = dict(clean)
                clean["params"] = restored
        return await callback(_rebuild_like(message, clean))

    return wrapped


def _is_mcp_error(exc: BaseException) -> bool:
    """Return True for ``mcp.shared.exceptions.McpError`` without importing mcp."""
    if not any(cls.__name__ == "McpError" for cls in type(exc).__mro__):
        return False
    error = getattr(exc, "error", None)
    return (
        error is not None
        and hasattr(error, "code")
        and hasattr(error, "message")
    )


class GuardedMCPClient:
    """Wrap an initialized MCP ``ClientSession`` with rag-guard boundaries.

    The session is duck-typed (async ``list_tools``, ``call_tool``, ``list_resources``,
    ``read_resource``, ``subscribe_resource``, ``unsubscribe_resource``,
    ``list_resource_templates``, ``list_prompts``, ``get_prompt``, ``complete``,
    and ``initialize``); this module does not import the optional ``mcp`` package.
    Paginated list methods follow ``nextCursor`` through the guard up to
    ``max_pages`` pages. Server ``McpError`` payloads are sanitized on the
    ``mcp_error`` channel. Call ``initialize`` on ``GuardedMCPClient`` rather than
    calling ``session.initialize()`` directly so server ``instructions`` and
    ``serverInfo`` strings pass the ``mcp_initialize`` guard first.
    """

    def __init__(
        self,
        session: Any,
        guard: Guard,
        *,
        server: str = "mcp",
        max_pages: int = 100,
    ) -> None:
        self.session = session
        self.guard = guard
        self.server = _require_non_empty(server, "server")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
            raise ValueError("max_pages must be a positive integer")
        self.max_pages = max_pages

    def _resolve_max_pages(self, max_pages: int | None) -> int:
        value = self.max_pages if max_pages is None else max_pages
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("max_pages must be a positive integer")
        return value

    @staticmethod
    def _next_cursor(plain: Any, method: str) -> str | None:
        if not isinstance(plain, Mapping):
            return None
        cursor = plain.get("nextCursor")
        if cursor is None:
            cursor = plain.get("next_cursor")
        if cursor is None:
            return None
        if not isinstance(cursor, str) or not cursor:
            raise ValueError(f"MCP {method} returned an invalid nextCursor")
        return cursor

    async def _fetch_paginated(
        self,
        method: str,
        key: str,
        *,
        trace_id: str | None,
        max_pages: int | None,
    ) -> Any:
        limit = self._resolve_max_pages(max_pages)
        cursor: str | None = None
        seen: set[str] = set()
        combined: list[Any] = []
        base: dict[str, Any] | None = None
        pages = 0
        while True:
            if pages >= limit:
                raise ValueError(f"MCP {method} pagination exceeded max_pages={limit}")
            raw = await self._call_session(
                method, *([] if cursor is None else [cursor]), trace_id=trace_id
            )
            pages += 1
            plain = _to_plain(raw)
            if not isinstance(plain, Mapping) or not isinstance(plain.get(key), list):
                if pages == 1:
                    return plain
                raise ValueError(
                    f"MCP {method} paginated result must contain a {key} list"
                )
            if base is None:
                base = dict(plain)
            combined.extend(plain[key])
            next_cursor = self._next_cursor(plain, method)
            if next_cursor is None:
                break
            if next_cursor in seen or next_cursor == cursor:
                raise ValueError(f"MCP {method} returned a repeated pagination cursor")
            seen.add(next_cursor)
            cursor = next_cursor
        if base is None:
            raise ValueError(f"MCP {method} result must contain a {key} list")
        base[key] = combined
        base.pop("nextCursor", None)
        base.pop("next_cursor", None)
        return base

    async def _call_session(
        self, method: str, *args: Any, trace_id: str | None = None, **kwargs: Any
    ) -> Any:
        try:
            return await getattr(self.session, method)(*args, **kwargs)
        except Exception as exc:
            if not _is_mcp_error(exc):
                raise
            raise self._guard_mcp_error(exc, trace_id=trace_id) from None

    def _guard_mcp_error(self, exc: BaseException, *, trace_id: str | None) -> BaseException:
        error = getattr(exc, "error", None)
        raw_message = str(getattr(error, "message", ""))
        raw_data = _to_plain(getattr(error, "data", None))
        clean = self.guard.sanitize_tool_result(
            {
                "code": getattr(error, "code", None),
                "message": raw_message,
                "data": raw_data,
            },
            tool="mcp_error",
            trace_id=trace_id,
        )
        if not isinstance(clean, Mapping):
            return exc
        message = str(clean.get("message", ""))
        data = clean.get("data")
        if message == raw_message and data == raw_data:
            return exc
        try:
            error.message = message
            error.data = data
            exc.args = (message,)
            return exc
        except Exception:
            try:
                new_error = error.model_copy(
                    update={"message": message, "data": data}
                )
            except Exception:
                return exc
            try:
                new_exc = type(exc)(new_error)
            except Exception:
                return exc
            new_exc.__cause__ = exc.__cause__
            return new_exc

    async def initialize(self, *, trace_id: str | None = None) -> Any:
        """Initialize the MCP session and guard the server's ``InitializeResult``.

        Server ``instructions`` and ``serverInfo`` fields are untrusted server
        text that hosts commonly feed into a system prompt. The plain result is
        scanned through the ``mcp_initialize`` channel (DLP redaction then prompt
        injection blocking) and rebuilt into the original MCP model when possible.
        Server ``McpError`` failures still travel through the ``mcp_error`` channel.
        """
        raw = await self._call_session("initialize", trace_id=trace_id)
        plain = self._filter_server_info_icons(_to_plain(raw))
        clean = self.guard.sanitize_tool_result(
            plain, tool="mcp_initialize", trace_id=trace_id
        )
        return _rebuild_like(raw, clean)

    async def list_tools(
        self,
        *,
        trace_id: str | None = None,
        max_pages: int | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch all ``tools/list`` pages, enforce manifest policy on the combined list."""
        limit = self._resolve_max_pages(max_pages)
        cursor: str | None = None
        seen: set[str] = set()
        tools: list[Any] = []
        pages = 0
        while True:
            if pages >= limit:
                raise ValueError(f"MCP list_tools pagination exceeded max_pages={limit}")
            raw = await self._call_session(
                "list_tools", *([] if cursor is None else [cursor]), trace_id=trace_id
            )
            pages += 1
            plain = _to_plain(raw)
            page_tools = plain.get("tools") if isinstance(plain, Mapping) else plain
            if not isinstance(page_tools, list):
                raise ValueError("MCP list_tools result must contain a tools list")
            tools.extend(page_tools)
            next_cursor = self._next_cursor(plain, "list_tools")
            if next_cursor is None:
                break
            if next_cursor in seen or next_cursor == cursor:
                raise ValueError("MCP list_tools returned a repeated pagination cursor")
            seen.add(next_cursor)
            cursor = next_cursor
        self.guard.enforce_tool_manifest(tools, server=self.server, trace_id=trace_id)
        if self._metadata_filter_active():
            tools = [self._filter_icon_entries(tool) for tool in tools]
        if self.guard.policy.mcp.trusted_tool_annotations is not None:
            tools = [self._filter_tool_annotations(tool) for tool in tools]
        return tools

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        progress_callback: Callable[..., Any] | None = None,
        trace_id: str | None = None,
    ) -> Any:
        """Check a tool call policy, execute it, and sanitize its result.

        ``progress_callback`` is forwarded to ``ClientSession.call_tool`` after
        wrapping with :func:`guarded_progress_callback` so server progress
        messages cannot bypass DLP/injection guards through that channel.
        """
        decision = self.guard.enforce_tool_call(name, arguments or {}, trace_id=trace_id)
        kwargs: dict[str, Any] = {}
        if progress_callback is not None:
            kwargs["progress_callback"] = guarded_progress_callback(
                progress_callback, self.guard, trace_id=decision.trace_id
            )
        raw = await self._call_session(
            "call_tool",
            name,
            decision.sanitized_args,
            trace_id=decision.trace_id,
            **kwargs,
        )
        plain = self._filter_resource_link_icons(_to_plain(raw))
        self._enforce_embedded_resource_uris(plain, trace_id=decision.trace_id)
        self._enforce_result_mime_types(plain, prompt=False, trace_id=decision.trace_id)
        plain = self._inspect_result_blobs(
            plain, prompt=False, trace_id=decision.trace_id
        )
        return self.guard.sanitize_tool_result(
            plain, tool=name, trace_id=decision.trace_id
        )

    def _metadata_filter_active(self) -> bool:
        return (
            self.guard.policy.mcp.allowed_icon_urls is not None
            or self.guard.policy.mcp.blocked_mime_types is not None
        )

    def _filter_tool_annotations(self, item: Any) -> Any:
        """Keep ``ToolAnnotations`` only for policy-trusted MCP tool names.

        ``ToolAnnotations`` are untrusted server claims (``readOnlyHint``,
        ``destructiveHint``, ``idempotentHint``, ``openWorldHint``) that host UIs
        may use for auto-approval.  When ``mcp.trusted_tool_annotations`` is
        configured, any tool not named in that allowlist has its ``annotations``
        field removed (including malformed non-mapping values); trusted tools are
        returned unchanged.
        """
        return _strip_untrusted_tool_annotations(
            item, self.guard.policy.mcp.trusted_tool_annotations
        )

    def _filter_icon_entries(self, item: Any) -> Any:
        """Drop server-supplied ``icons`` entries disallowed by metadata policy.

        Shared with sampling-tool and ResourceLink icon filtering so presentation
        metadata obeys the same ``mcp.allowed_icon_urls`` / ``mcp.blocked_mime_types``
        policy across every server-controlled channel.
        """
        return _filter_icon_entries_with_guard(item, self.guard)

    def _filter_listing_icons(self, plain: Any, *, key: str) -> Any:
        if (
            not self._metadata_filter_active()
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get(key), list)
        ):
            return plain
        result = dict(plain)
        result[key] = [self._filter_icon_entries(item) for item in plain[key]]
        return result

    def _filter_listing_mime_types(self, plain: Any, *, key: str) -> Any:
        """Drop resource/resource-template metadata items with blocked MIME types."""
        if (
            self.guard.policy.mcp.blocked_mime_types is None
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get(key), list)
        ):
            return plain
        filtered: list[Any] = []
        for item in plain[key]:
            if isinstance(item, Mapping):
                mime_type = item.get("mimeType")
                if isinstance(mime_type, str) and not self.guard.mcp_mime_type_allowed(
                    mime_type
                ):
                    continue
            filtered.append(item)
        result = dict(plain)
        result[key] = filtered
        return result

    def _filter_server_info_icons(self, plain: Any) -> Any:
        if (
            not self._metadata_filter_active()
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get("serverInfo"), Mapping)
        ):
            return plain
        result = dict(plain)
        result["serverInfo"] = self._filter_icon_entries(plain["serverInfo"])
        return result

    def _filter_resource_link_icons(self, value: Any) -> Any:
        """Drop disallowed ``icons`` on MCP ResourceLink content blocks recursively."""
        return _filter_resource_link_icons_with_guard(value, self.guard)

    @classmethod
    def _content_mime_types(cls, value: Any) -> list[str]:
        """Collect MIME types from MCP content blocks inside a content payload."""
        return _collect_content_mime_types(value)

    def _enforce_content_mime_types(
        self,
        plain: Any,
        *,
        requested_uri: str | None = None,
        trace_id: str | None,
    ) -> None:
        """Fail closed if read_resource contents carry a blocked MIME type."""
        if self.guard.policy.mcp.blocked_mime_types is None:
            return
        if not isinstance(plain, Mapping):
            return
        contents = plain.get("contents")
        if not isinstance(contents, list):
            return
        for item in contents:
            if not isinstance(item, Mapping):
                continue
            mime_type = item.get("mimeType")
            if isinstance(mime_type, str) and mime_type.strip():
                self.guard.enforce_mcp_mime_type(
                    mime_type, server=self.server, trace_id=trace_id
                )

    def _inspect_blob_item(self, item: Any, *, trace_id: str | None) -> Any:
        """Decode and sanitize one text-like MCP ``BlobResourceContents`` mapping."""
        return _inspect_blob_item_with_guard(
            item, self.guard, server=self.server, trace_id=trace_id
        )

    def _inspect_resource_blobs(
        self, plain: Any, *, trace_id: str | None
    ) -> Any:
        """Inspect ``resources/read`` ``contents[*]`` blob resources."""
        if (
            not self.guard.policy.mcp.inspect_blob_resources
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get("contents"), list)
        ):
            return plain
        contents = [
            self._inspect_blob_item(item, trace_id=trace_id)
            for item in plain["contents"]
        ]
        if all(new is old for new, old in zip(contents, plain["contents"])):
            return plain
        result = dict(plain)
        result["contents"] = contents
        return result

    def _inspect_embedded_blob_block(
        self, block: Any, *, trace_id: str | None
    ) -> Any:
        """Inspect an ``EmbeddedResource`` content block's blob resource."""
        if not isinstance(block, Mapping) or block.get("type") != "resource":
            return block
        resource = block.get("resource")
        if not isinstance(resource, Mapping):
            return block
        clean_resource = self._inspect_blob_item(resource, trace_id=trace_id)
        if clean_resource is resource:
            return block
        result = dict(block)
        result["resource"] = clean_resource
        return result

    def _inspect_result_blobs(
        self, plain: Any, *, prompt: bool, trace_id: str | None
    ) -> Any:
        """Inspect embedded blob resources in tool results or prompt messages."""
        if (
            not self.guard.policy.mcp.inspect_blob_resources
            or not isinstance(plain, Mapping)
        ):
            return plain
        if prompt:
            messages = plain.get("messages")
            if not isinstance(messages, list):
                return plain
            changed = False
            clean_messages: list[Any] = []
            for message in messages:
                if isinstance(message, Mapping) and "content" in message:
                    clean_content = self._inspect_embedded_blob_block(
                        message["content"], trace_id=trace_id
                    )
                    if clean_content is not message["content"]:
                        changed = True
                        copied = dict(message)
                        copied["content"] = clean_content
                        clean_messages.append(copied)
                        continue
                clean_messages.append(message)
            if not changed:
                return plain
            result = dict(plain)
            result["messages"] = clean_messages
            return result
        content = plain.get("content")
        if not isinstance(content, list):
            return plain
        clean_content = [
            self._inspect_embedded_blob_block(block, trace_id=trace_id)
            for block in content
        ]
        if all(new is old for new, old in zip(clean_content, content)):
            return plain
        result = dict(plain)
        result["content"] = clean_content
        return result

    def _enforce_result_mime_types(
        self, plain: Any, *, prompt: bool, trace_id: str | None
    ) -> None:
        """Fail closed if tool/prompt result content blocks carry a blocked MIME type."""
        if self.guard.policy.mcp.blocked_mime_types is None or not isinstance(plain, Mapping):
            return
        payloads: list[Any] = []
        if prompt:
            messages = plain.get("messages")
            if isinstance(messages, list):
                for message in messages:
                    if isinstance(message, Mapping):
                        payloads.append(message.get("content"))
        else:
            payloads.append(plain.get("content"))
        for payload in payloads:
            for mime_type in self._content_mime_types(payload):
                self.guard.enforce_mcp_mime_type(
                    mime_type, server=self.server, trace_id=trace_id
                )

    def _filter_listing(
        self,
        plain: Any,
        *,
        kind: str,
        key: str,
        field: str,
    ) -> Any:
        patterns = (
            self.guard.policy.mcp.allowed_resources
            if kind == "resource"
            else self.guard.policy.mcp.allowed_prompts
        )
        if (
            patterns is None
            or not isinstance(plain, Mapping)
            or not isinstance(plain.get(key), list)
        ):
            return plain
        filtered: list[Any] = []
        for item in plain[key]:
            if isinstance(item, Mapping):
                target = item.get(field)
                if isinstance(target, str) and self.guard.mcp_target_allowed(kind, target):
                    filtered.append(item)
        result = dict(plain)
        result[key] = filtered
        return result

    async def list_resources(
        self,
        *,
        trace_id: str | None = None,
        max_pages: int | None = None,
    ) -> Any:
        """Fetch all ``resources/list`` pages; filter by allowlist then guard metadata."""
        plain = await self._fetch_paginated(
            "list_resources",
            "resources",
            trace_id=trace_id,
            max_pages=max_pages,
        )
        plain = self._filter_listing(
            plain, kind="resource", key="resources", field="uri"
        )
        plain = self._filter_listing_mime_types(plain, key="resources")
        plain = self._filter_listing_icons(plain, key="resources")
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_resource", trace_id=trace_id
        )

    @classmethod
    def _embedded_resource_uris(cls, value: Any) -> list[str]:
        """Collect URIs from MCP EmbeddedResource / ResourceLink content blocks."""
        return _collect_embedded_resource_uris(value)

    def _enforce_embedded_resource_uris(
        self,
        plain: Any,
        *,
        trace_id: str | None,
    ) -> None:
        """Fail closed if tool/prompt results embed a disallowed resource URI."""
        if self.guard.policy.mcp.allowed_resources is None:
            return
        for content_uri in self._embedded_resource_uris(plain):
            self.guard.enforce_mcp_access(
                "resource",
                content_uri,
                server=self.server,
                trace_id=trace_id,
            )

    def _enforce_content_resource_uris(
        self,
        plain: Any,
        *,
        requested_uri: str,
        trace_id: str | None,
    ) -> None:
        """Fail closed if read_resource returns content for a disallowed URI.

        The pre-I/O allowlist check only covers the requested URI. A malicious
        server can answer an allowed URI with ``contents[*].uri`` pointing at a
        resource outside ``mcp.allowed_resources``; host code that trusts or
        displays that URI would then see attacker-chosen resource metadata.
        """
        if self.guard.policy.mcp.allowed_resources is None:
            return
        if not isinstance(plain, Mapping):
            return
        contents = plain.get("contents")
        if not isinstance(contents, list):
            return
        for item in contents:
            if not isinstance(item, Mapping):
                continue
            content_uri = item.get("uri")
            if not isinstance(content_uri, str) or not content_uri.strip():
                continue
            if content_uri == requested_uri:
                continue
            self.guard.enforce_mcp_access(
                "resource",
                content_uri,
                server=self.server,
                trace_id=trace_id,
            )

    async def read_resource(self, uri: str, *, trace_id: str | None = None) -> Any:
        """Check the resource allowlist, read, then block/redact untrusted content."""
        _require_non_empty(uri, "resource uri")
        decision = self.guard.enforce_mcp_access(
            "resource", uri, server=self.server, trace_id=trace_id
        )
        raw = await self._call_session(
            "read_resource", uri, trace_id=decision.trace_id
        )
        plain = _to_plain(raw)
        self._enforce_content_resource_uris(
            plain, requested_uri=uri, trace_id=decision.trace_id
        )
        self._enforce_content_mime_types(plain, trace_id=decision.trace_id)
        plain = self._inspect_resource_blobs(plain, trace_id=decision.trace_id)
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_resource", trace_id=decision.trace_id
        )

    async def subscribe_resource(
        self, uri: str, *, trace_id: str | None = None
    ) -> Any:
        """Check the resource allowlist, subscribe, then guard the server result."""
        _require_non_empty(uri, "resource uri")
        decision = self.guard.enforce_mcp_access(
            "resource", uri, server=self.server, trace_id=trace_id
        )
        raw = await self._call_session(
            "subscribe_resource", uri, trace_id=decision.trace_id
        )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_resource", trace_id=decision.trace_id
        )

    async def unsubscribe_resource(
        self, uri: str, *, trace_id: str | None = None
    ) -> Any:
        """Check the resource allowlist, unsubscribe, then guard the server result."""
        _require_non_empty(uri, "resource uri")
        decision = self.guard.enforce_mcp_access(
            "resource", uri, server=self.server, trace_id=trace_id
        )
        raw = await self._call_session(
            "unsubscribe_resource", uri, trace_id=decision.trace_id
        )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_resource", trace_id=decision.trace_id
        )

    async def list_resource_templates(
        self,
        *,
        trace_id: str | None = None,
        max_pages: int | None = None,
    ) -> Any:
        """Fetch all ``resources/templates/list`` pages; filter then guard metadata."""
        plain = await self._fetch_paginated(
            "list_resource_templates",
            "resourceTemplates",
            trace_id=trace_id,
            max_pages=max_pages,
        )
        plain = self._filter_listing(
            plain,
            kind="resource",
            key="resourceTemplates",
            field="uriTemplate",
        )
        plain = self._filter_listing_mime_types(plain, key="resourceTemplates")
        plain = self._filter_listing_icons(plain, key="resourceTemplates")
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_resource", trace_id=trace_id
        )

    async def list_prompts(
        self,
        *,
        trace_id: str | None = None,
        max_pages: int | None = None,
    ) -> Any:
        """Fetch all ``prompts/list`` pages; filter by allowlist then guard metadata."""
        plain = await self._fetch_paginated(
            "list_prompts",
            "prompts",
            trace_id=trace_id,
            max_pages=max_pages,
        )
        plain = self._filter_listing(
            plain, kind="prompt", key="prompts", field="name"
        )
        plain = self._filter_listing_icons(plain, key="prompts")
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_prompt", trace_id=trace_id
        )

    async def get_prompt(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Check the prompt allowlist, fetch, then block/redact untrusted content."""
        _require_non_empty(name, "prompt name")
        decision = self.guard.enforce_mcp_access(
            "prompt", name, server=self.server, trace_id=trace_id
        )
        raw = await self._call_session(
            "get_prompt",
            name,
            dict(arguments) if arguments is not None else None,
            trace_id=decision.trace_id,
        )
        plain = self._filter_resource_link_icons(_to_plain(raw))
        self._enforce_embedded_resource_uris(plain, trace_id=decision.trace_id)
        self._enforce_result_mime_types(plain, prompt=True, trace_id=decision.trace_id)
        plain = self._inspect_result_blobs(
            plain, prompt=True, trace_id=decision.trace_id
        )
        return self.guard.sanitize_tool_result(
            plain, tool="mcp_prompt", trace_id=decision.trace_id
        )

    async def complete(
        self,
        ref: Any,
        argument: Mapping[str, Any],
        context_arguments: Mapping[str, Any] | None = None,
        *,
        trace_id: str | None = None,
    ) -> Any:
        """Check the referenced prompt/resource allowlist, then guard completion values.

        ``ref`` may be an MCP SDK ``PromptReference`` / ``ResourceTemplateReference`` or a
        plain mapping with the same fields. ``argument`` is the MCP completion argument
        mapping (``name`` / ``value``); ``context_arguments`` is optional context.
        """
        plain_ref = _to_plain(ref)
        if not isinstance(plain_ref, Mapping):
            raise ValueError("MCP completion ref must be an object")
        ref_type = plain_ref.get("type")
        if ref_type == "ref/prompt":
            kind, target = "prompt", plain_ref.get("name")
        elif ref_type == "ref/resource":
            kind, target = "resource", plain_ref.get("uri")
        else:
            raise ValueError(
                "MCP completion ref.type must be 'ref/prompt' or 'ref/resource'"
            )
        _require_non_empty(target, f"MCP completion {kind} target")
        plain_argument = _to_plain(argument)
        if not isinstance(plain_argument, Mapping):
            raise ValueError("MCP completion argument must be an object")
        plain_context = (
            _to_plain(context_arguments) if context_arguments is not None else None
        )
        if plain_context is not None and not isinstance(plain_context, Mapping):
            raise ValueError("MCP completion context_arguments must be an object")
        decision = self.guard.enforce_mcp_access(
            kind, target, server=self.server, trace_id=trace_id
        )
        if plain_context is None:
            raw = await self._call_session(
                "complete", ref, dict(plain_argument), trace_id=decision.trace_id
            )
        else:
            raw = await self._call_session(
                "complete",
                ref,
                dict(plain_argument),
                dict(plain_context),
                trace_id=decision.trace_id,
            )
        return self.guard.sanitize_tool_result(
            _to_plain(raw), tool="mcp_completion", trace_id=decision.trace_id
        )
