"""ASGI middleware: scan ingested documents before they enter a RAG pipeline and DLP-redact responses.

Covers the production response shapes without buffering whole streams:
* JSON responses are buffered (bounded by ``max_response_bytes``) and recursively redacted.
* Text-like responses (``text/*`` except SSE, XML, JavaScript) are buffered and DLP-redacted.
* Server-Sent Events (``text/event-stream``) are redacted per complete SSE event as they stream.
* NDJSON / JSONL streams are redacted per complete line as they stream.
* gzip/deflate-compressed JSON/text responses are decoded, redacted, and re-encoded; unsupported
  encodings and compressed streams fail closed by default instead of bypassing inspection.

Ingest requests under ``ingest_paths`` are scanned for JSON bodies (every string value,
regardless of field name), charset-aware plain-text bodies, form-urlencoded bodies, and
multipart file uploads (gzip/deflate request bodies are decompressed for scanning and the
original wire body is replayed); blocked requests never reach the app. Malformed, unsupported,
or uninspectable ingest payloads fail closed by default instead of bypassing inspection.
"""

from __future__ import annotations

import codecs
import email.message
import email.parser
import email.policy
import gzip
import json
import re
import uuid
import zlib
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import parse_qsl

from .guard import Guard
from .policy import GuardPolicy

Send = Callable[[dict[str, Any]], Awaitable[None]]
Receive = Callable[[], Awaitable[dict[str, Any]]]
ASGIApp = Callable[[dict[str, Any], Receive, Send], Awaitable[None]]

_SSE_DELIM_RE = re.compile(rb"\r\n\r\n|\n\n|\r\r")
_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TEXT_DOCUMENT_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/xhtml+xml",
        "application/x-www-form-urlencoded",
    }
)
_NDJSON_TYPES = frozenset({"application/x-ndjson", "application/ndjson", "application/jsonl", "application/x-jsonlines"})
_STREAM_SPLIT_SECRET_WINDOW = 4096
_STREAM_SPLIT_MAX_PATHS = 256
_STREAM_SPLIT_RECENT_FRAGMENTS = 8
_STREAM_TEXT_PATH = ("\x00text",)


class _StreamSplitState:
    """Bounded rolling state used to detect secrets split across stream events/frames.

    ``tails`` keeps the last window of each JSON field path (LRU-bounded to avoid unbounded
    stream state growth for adversarial schemas). ``recent_tail``/``recent_fragments`` add
    cross-field coverage while keeping memory bounded to a few windows.
    """

    def __init__(self) -> None:
        self.tails: OrderedDict[tuple[str, ...], str] = OrderedDict()
        self.recent_fragments: deque[str] = deque(maxlen=_STREAM_SPLIT_RECENT_FRAGMENTS)
        self.recent_tail = ""

    def clear(self) -> None:
        self.tails.clear()
        self.recent_fragments.clear()
        self.recent_tail = ""


def _stream_event_values(raw: bytes, kind: str) -> list[tuple[tuple[str, ...], str]]:
    """Extract per-path string values from an SSE event or NDJSON line for cross-event checks."""
    text = raw.decode("utf-8", errors="replace")
    if kind == "sse":
        data_lines: list[str] = []
        for line in text.splitlines():
            if line.startswith("data:"):
                value = line[5:]
                if value.startswith(" "):
                    value = value[1:]
                data_lines.append(value)
        if not data_lines:
            return []
        payload = "\n".join(data_lines)
    else:
        payload = text.rstrip("\r\n")
    if not payload.strip():
        return []
    try:
        parsed = json.loads(payload)
    except (ValueError, RecursionError):
        return [(_STREAM_TEXT_PATH, payload)]
    values: list[tuple[tuple[str, ...], str]] = []
    stack: list[tuple[tuple[str, ...], Any]] = [((), parsed)]
    while stack:
        path, node = stack.pop()
        if isinstance(node, str):
            if node:
                values.append((path, node))
        elif isinstance(node, dict):
            for key, item in reversed(list(node.items())):
                stack.append((path + ("k", str(key)), item))
        elif isinstance(node, list):
            for index in range(len(node) - 1, -1, -1):
                stack.append((path + ("i", str(index)), node[index]))
    return values


def _stream_accept_event(
    guard: Any, raw: bytes, kind: str, state: _StreamSplitState
) -> bool:
    """Reject an event whose string payload completes a secret split across earlier events.

    A secret completed across different fields (or across JSON/non-JSON payload switches)
    is checked against recent emitted fragments and the concatenated recent tail as well
    as the same JSON field path. State is bounded to 256 paths and 8 recent fragments, each
    capped at the 4096-character window.
    """
    values = _stream_event_values(raw, kind)
    for path, value in values:
        current = value[:_STREAM_SPLIT_SECRET_WINDOW]
        candidates: list[str] = []
        for previous in (
            state.tails.get(path),
            state.recent_tail,
            *state.recent_fragments,
        ):
            if previous and previous not in candidates:
                candidates.append(previous)
        for previous in candidates:
            if guard.has_secret_across_boundary(previous, current):
                return False
        state.tails[path] = (state.tails.pop(path, "") + value)[
            -_STREAM_SPLIT_SECRET_WINDOW:
        ]
        state.tails.move_to_end(path)
        while len(state.tails) > _STREAM_SPLIT_MAX_PATHS:
            state.tails.popitem(last=False)
        state.recent_fragments.append(value[-_STREAM_SPLIT_SECRET_WINDOW:])
        state.recent_tail = (state.recent_tail + value)[-_STREAM_SPLIT_SECRET_WINDOW:]
    return True


def _clean_json_payload(guard: Any, payload: str, *, source: str, trace_id: str) -> str | None:
    """Redact a JSON payload structurally; return None when it is not valid/inspectable JSON."""
    try:
        parsed = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    try:
        clean = guard.redact_data(
            parsed, source=source, trace_id=trace_id, embedded_json=True
        )
    except RecursionError:
        return None
    if clean == parsed and type(clean) is type(parsed):
        return payload
    return json.dumps(clean, ensure_ascii=False, separators=(",", ":"))


def _redact_structured_text(
    guard: Any, text: str, *, source: str, trace_id: str
) -> str:
    """Apply JSON credential-field DLP when text is JSON, else text-secret DLP."""
    clean_json = _clean_json_payload(guard, text, source=source, trace_id=trace_id)
    if clean_json is not None:
        return clean_json
    clean = guard.redact_json_fragment(text, source=source, trace_id=trace_id)
    return clean if isinstance(clean, str) else str(clean)


def _redact_sse_event_bytes(guard: Any, raw: bytes, trace_id: str) -> bytes:
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    data_indices: list[int] = []
    payload_parts: list[str] = []
    for index, line in enumerate(lines):
        content = line.rstrip("\r\n")
        if content.startswith("data:"):
            value = content[5:]
            if value.startswith(" "):
                value = value[1:]
            payload_parts.append(value)
            data_indices.append(index)
    if not data_indices:
        clean = guard.redact_json_fragment(text, source="http_response", trace_id=trace_id)
        return (clean if isinstance(clean, str) else str(clean)).encode("utf-8")
    clean_payload = _clean_json_payload(
        guard, "\n".join(payload_parts), source="http_response", trace_id=trace_id
    )
    if clean_payload is None:
        clean = guard.redact_json_fragment(text, source="http_response", trace_id=trace_id)
        return (clean if isinstance(clean, str) else str(clean)).encode("utf-8")
    if clean_payload == "\n".join(payload_parts):
        return raw
    data_set = set(data_indices)
    first_line = lines[data_indices[0]]
    ending = first_line[len(first_line.rstrip("\r\n")):]
    new_lines: list[str] = []
    inserted = False
    for index, line in enumerate(lines):
        if index in data_set:
            if not inserted:
                new_lines.append(f"data: {clean_payload}{ending}")
                inserted = True
            continue
        new_lines.append(line)
    return "".join(new_lines).encode("utf-8")


def _redact_ndjson_line_bytes(guard: Any, raw: bytes, trace_id: str) -> bytes:
    text = raw.decode("utf-8", errors="replace")
    stripped = text.rstrip("\r\n")
    ending = text[len(stripped):]
    clean = _redact_structured_text(guard, stripped, source="http_response", trace_id=trace_id)
    return (clean + ending).encode("utf-8")


def redact_stream_event_bytes(guard: Any, raw: bytes, kind: str, trace_id: str) -> bytes:
    """Redact a complete SSE event or NDJSON line, including JSON credential field names."""
    if kind == "sse":
        return _redact_sse_event_bytes(guard, raw, trace_id)
    return _redact_ndjson_line_bytes(guard, raw, trace_id)


_TEXT_RESPONSE_TYPES = frozenset(
    {
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/xhtml+xml",
    }
)
_YAML_RESPONSE_TYPES = frozenset(
    {
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
    }
)
_CSV_RESPONSE_TYPES = frozenset(
    {
        "application/csv",
        "text/csv",
        "application/tab-separated-values",
        "text/tab-separated-values",
    }
)


def inspect_ingest_request(
    guard: Any,
    path: str,
    body: bytes,
    trace_id: str,
    content_type: str = "",
    *,
    scan_multipart: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Inspect an ingest body using the same fail-closed rules for ASGI and WSGI."""
    if not body:
        return None, None
    media_type, charset, charset_error = _parse_request_content_type(content_type)
    if not media_type:
        return None, {
            "status": 415,
            "error": "rag_guard_unsupported_content_type",
            "reason": "unsupported_content_type",
            "message": "Missing or malformed Content-Type; request body was not inspected",
            "content_type": content_type[:200],
        }
    if charset_error:
        return None, {
            "status": 400,
            "error": "rag_guard_invalid_ingest_payload",
            "reason": "invalid_ingest_payload",
            "message": "Request declares an invalid or unknown charset and was not inspected",
            "content_type": content_type[:200],
        }
    docs: list[tuple[str, str]] = []
    if media_type == "multipart/form-data":
        if not scan_multipart:
            return None, None
        docs, uninspectable_parts, malformed = _extract_multipart_documents(
            body, content_type, guard.policy.scan.include_extensions
        )
        if malformed:
            return None, {
                "status": 400,
                "error": "rag_guard_invalid_ingest_payload",
                "reason": "invalid_ingest_payload",
                "message": "Multipart request body could not be parsed and was not inspected",
                "content_type": content_type[:200],
            }
        if uninspectable_parts:
            return None, {
                "status": 415,
                "error": "rag_guard_uninspectable_attachment",
                "reason": "uninspectable_attachment",
                "message": "Multipart upload contains parts that cannot be inspected",
                "content_type": content_type[:200],
                "attachments": uninspectable_parts,
            }
    elif media_type.startswith("text/"):
        text = _decode_text_bytes(body, charset)
        if text is None:
            return None, _invalid_ingest_payload(content_type)
        docs.append((f"{path}#body", text))
    elif media_type == "application/x-www-form-urlencoded":
        try:
            raw_text = _decode_text_bytes(body, charset or "utf-8")
            if raw_text is None:
                raise ValueError("body decoding failed")
            pairs = parse_qsl(
                raw_text,
                keep_blank_values=True,
                encoding=charset or "utf-8",
                errors="strict",
            )
        except (ValueError, UnicodeDecodeError, LookupError):
            return None, _invalid_ingest_payload(content_type)
        for index, (key, value) in enumerate(pairs):
            if key or value.strip():
                # Field names are attacker-controlled too: scan key and value together so
                # poison or secrets hidden in the form key cannot bypass ingest inspection.
                text = f"{key}\n{value}" if key else value
                docs.append((f"{path}#{key or index}", text))
    elif media_type == "application/json" or media_type.endswith("+json"):
        text = _decode_text_bytes(body, charset)
        if text is None:
            return None, _invalid_ingest_payload(content_type)
        try:
            data = json.loads(text)
            _collect_json_strings(data, "doc", docs)
        except (ValueError, RecursionError):
            return None, _invalid_ingest_payload(content_type)
    elif media_type == "application/xml" or media_type.endswith("+xml"):
        text = _decode_text_bytes(body, charset)
        if text is None:
            return None, _invalid_ingest_payload(content_type)
        docs.append((f"{path}#body", text))
    else:
        return None, {
            "status": 415,
            "error": "rag_guard_unsupported_content_type",
            "reason": "unsupported_content_type",
            "message": "Request Content-Type is not supported for ingest inspection",
            "content_type": media_type,
        }
    if not docs:
        return None, None

    blocked: list[dict[str, Any]] = []
    for doc_id, text in docs:
        result = guard.scan_document(text, doc_id=doc_id)
        if not result.blocked:
            continue
        blocked.append(
            {
                "doc_id": result.doc_id,
                "blocked": True,
                "sha256": result.sha256,
                "findings": [
                    {
                        "rule": finding.rule,
                        "severity": finding.severity,
                        "line": finding.line,
                        "column": finding.column,
                        "message": finding.message,
                    }
                    for finding in result.findings
                ],
            }
        )
    if not blocked:
        return None, None
    guard.log_event(
        {
            "event": "ingest_blocked",
            "trace_id": trace_id,
            "path": path,
            "documents": [
                {
                    "doc_id": item["doc_id"],
                    "rules": sorted({finding["rule"] for finding in item["findings"]}),
                    "findings": item["findings"],
                }
                for item in blocked
            ],
        }
    )
    return {
        "error": "rag_guard_blocked",
        "trace_id": trace_id,
        "message": "Document blocked by RAG Guard ingest scanner",
        "documents": blocked,
    }, None


class RAGGuardMiddleware:
    """Framework-agnostic ASGI middleware.

    * ``POST/PUT/PATCH`` requests under ``ingest_paths`` are scanned before they reach the app:
      every JSON string value (regardless of key name), charset-aware plain-text bodies,
      urlencoded fields, and multipart file uploads (text/JSON/XML and scanned extensions).
      Blocked requests receive 422 and never reach the app; request bodies over
      ``max_request_bytes`` receive 413 and never reach the app. gzip/deflate request bodies
      are decompressed (bounded by ``max_request_bytes``) for scanning and the original wire
      body is replayed. Unsupported content types, malformed payloads, and multipart parts that
      cannot be inspected fail closed by default (``fail_closed_on_uninspectable_ingest``).
    * JSON and text-like responses are buffered up to ``max_response_bytes`` and secret-redacted;
      gzip/deflate compressed JSON/text is decompressed, redacted, and recompressed with the same
      encoding. Non-text binary responses pass through with ``x-trace-id``.
    * SSE (``text/event-stream``) and NDJSON streams are redacted per event/line without
      buffering the whole response; oversized events/lines terminate the stream by default.
      Compressed streams and unsupported encodings fail closed by default
      (``fail_closed_on_uninspectable``), never silently passing uninspected data.
    * Every response carries an ``x-trace-id`` header (existing header is preserved).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        guard: Guard | None = None,
        policy: GuardPolicy | str | Path | None = None,
        ingest_paths: Iterable[str] = ("/ingest",),
        sanitize_responses: bool = True,
        sanitize_websocket: bool = True,
        scan_websocket_inbound: bool = True,
        response_paths: Iterable[str] | None = None,
        max_response_bytes: int = 4_000_000,
        fail_closed_on_oversize: bool = True,
        fail_closed_on_uninspectable: bool = True,
        max_request_bytes: int = 10_000_000,
        scan_multipart: bool = True,
        fail_closed_on_uninspectable_ingest: bool = True,
        block_status: int = 422,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        if max_request_bytes <= 0:
            raise ValueError("max_request_bytes must be positive")
        if not 400 <= block_status <= 599:
            raise ValueError("block_status must be a 4xx/5xx status")
        self.app = app
        self.guard = guard if guard is not None else Guard(policy=policy)
        self.ingest_paths = tuple(ingest_paths)
        self.sanitize_responses = sanitize_responses
        self.sanitize_websocket = sanitize_websocket
        self.scan_websocket_inbound = scan_websocket_inbound
        self.response_paths = tuple(response_paths) if response_paths is not None else None
        self.max_response_bytes = max_response_bytes
        self.fail_closed_on_oversize = fail_closed_on_oversize
        self.fail_closed_on_uninspectable = fail_closed_on_uninspectable
        self.max_request_bytes = max_request_bytes
        self.scan_multipart = scan_multipart
        self.fail_closed_on_uninspectable_ingest = fail_closed_on_uninspectable_ingest
        self.block_status = block_status

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type == "websocket":
            await self._handle_websocket(scope, receive, send)
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "").upper()
        trace_id = normalize_trace_id(_header_value(scope, b"x-trace-id"))
        if self.sanitize_responses and (
            self.response_paths is None or _path_matches(path, self.response_paths)
        ):
            send = self._response_header_redacting_send(send, trace_id)

        if method in {"POST", "PUT", "PATCH"} and _path_matches(path, self.ingest_paths):
            if _content_length_exceeds(scope, self.max_request_bytes):
                await self._reject_request_too_large(send, trace_id, path)
                return
            headers = scope.get("headers", [])
            request_encoding, encoding_label, encoding_supported = _parse_content_encoding(
                _header_values(headers, b"content-encoding")
            )
            if not encoding_supported:
                await self._reject_ingest_encoding(
                    send,
                    trace_id,
                    path,
                    415,
                    "rag_guard_unsupported_content_encoding",
                    "unsupported_content_encoding",
                    encoding_label,
                )
                return
            body, too_large, read_error = await _read_request_body(receive, self.max_request_bytes)
            if read_error:
                self.guard.log_event(
                    {
                        "event": "ingest_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "request_body_read_error",
                        "status": 400,
                        "error": "rag_guard_request_unreadable",
                    }
                )
                if self.fail_closed_on_uninspectable_ingest:
                    await _send_json(
                        send,
                        400,
                        {
                            "error": "rag_guard_request_unreadable",
                            "trace_id": trace_id,
                            "message": "Request body could not be read for inspection",
                            "reason": "request_body_read_error",
                        },
                        trace_id,
                    )
                    return
                partial_sent = False

                async def replay_partial_receive() -> dict[str, Any]:
                    nonlocal partial_sent
                    if not partial_sent:
                        partial_sent = True
                        return {"type": "http.request", "body": body, "more_body": True}
                    return await receive()

                await self._call_app(scope, replay_partial_receive, send, trace_id, path)
                return
            if too_large:
                await self._reject_request_too_large(send, trace_id, path)
                return
            inspect_body = body
            if request_encoding is not None and body:
                decoded, decode_error = _decompress_payload(body, request_encoding, self.max_request_bytes)
                if decode_error == "too_large":
                    await self._reject_request_too_large(
                        send,
                        trace_id,
                        path,
                        reason="decompressed_max_request_bytes_exceeded",
                        content_encoding=encoding_label,
                    )
                    return
                if decode_error == "invalid":
                    await self._reject_ingest_encoding(
                        send,
                        trace_id,
                        path,
                        400,
                        "rag_guard_invalid_content_encoding",
                        "invalid_content_encoding",
                        encoding_label,
                    )
                    return
                inspect_body = decoded
            content_type = _header_value(scope, b"content-type") or ""
            rejection, uninspectable = self._inspect_ingest(path, inspect_body, trace_id, content_type)
            if rejection is not None:
                await _send_json(send, self.block_status, rejection, trace_id)
                return
            if uninspectable is not None:
                if await self._reject_uninspectable_ingest(send, trace_id, path, uninspectable):
                    return
            forward_scope = scope
            replay_body = body
            if request_encoding is not None and body:
                replay_body = inspect_body
                forward_scope = dict(scope)
                forward_scope["headers"] = _decoded_request_headers(headers, len(replay_body))
            sent = False

            async def replay_receive() -> dict[str, Any]:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": replay_body, "more_body": False}
                return await receive()

            await self._call_app(forward_scope, replay_receive, send, trace_id, path)
            return

        await self._call_app(scope, receive, send, trace_id, path)

    async def _handle_websocket(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if (not self.sanitize_websocket and not self.scan_websocket_inbound) or (
            self.response_paths is not None and not _path_matches(path, self.response_paths)
        ):
            await self.app(scope, receive, send)
            return
        trace_id = normalize_trace_id(_header_value(scope, b"x-trace-id"))
        closed = False
        inbound_blocked = False
        recent_tails = _StreamSplitState()

        async def guarded_receive() -> dict[str, Any]:
            nonlocal closed, inbound_blocked
            if inbound_blocked:
                return {"type": "websocket.disconnect", "code": 1008}
            message = await receive()
            if not self.scan_websocket_inbound or message.get("type") != "websocket.receive":
                return message
            text = message.get("text")
            raw_bytes = message.get("bytes")
            candidate: str | None = None
            size = 0
            if isinstance(text, str):
                candidate = text
                size = len(text.encode("utf-8", "surrogatepass"))
            elif isinstance(raw_bytes, (bytes, bytearray)):
                payload_bytes = bytes(raw_bytes)
                size = len(payload_bytes)
                binary_codec = None
                if payload_bytes.startswith(b"\xff\xfe"):
                    binary_codec = "utf-16-le"
                elif payload_bytes.startswith(b"\xfe\xff"):
                    binary_codec = "utf-16-be"
                try:
                    candidate = (
                        payload_bytes.decode(binary_codec)
                        if binary_codec is not None
                        else payload_bytes.decode("utf-8")
                    )
                except UnicodeDecodeError:
                    candidate = None
            if candidate is None:
                return message
            if size > self.max_request_bytes:
                self.guard.log_event(
                    {
                        "event": "websocket_inbound_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "message_too_large",
                        "max_request_bytes": self.max_request_bytes,
                    }
                )
                if self.fail_closed_on_oversize:
                    inbound_blocked = True
                    closed = True
                    await send(
                        {
                            "type": "websocket.close",
                            "code": 1009,
                            "reason": "message too large",
                        }
                    )
                    return {"type": "websocket.disconnect", "code": 1009}
                return message
            try:
                result = self.guard.scan_document(candidate, doc_id=f"{path}#websocket_inbound")
            except Exception as exc:
                self.guard.log_event(
                    {
                        "event": "websocket_inbound_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "scan_error",
                        "error": type(exc).__name__,
                    }
                )
                if self.fail_closed_on_uninspectable:
                    inbound_blocked = True
                    closed = True
                    await send(
                        {
                            "type": "websocket.close",
                            "code": 1011,
                            "reason": "message not inspected",
                        }
                    )
                    return {"type": "websocket.disconnect", "code": 1011}
                return message
            if result.blocked:
                findings = [
                    {
                        "rule": finding.rule,
                        "severity": finding.severity,
                        "line": finding.line,
                        "column": finding.column,
                        "message": finding.message,
                    }
                    for finding in result.findings
                ]
                self.guard.log_event(
                    {
                        "event": "websocket_inbound_blocked",
                        "trace_id": trace_id,
                        "path": path,
                        "doc_id": result.doc_id,
                        "sha256": result.sha256,
                        "rules": sorted({finding["rule"] for finding in findings}),
                        "findings": findings,
                    }
                )
                inbound_blocked = True
                closed = True
                await send(
                    {
                        "type": "websocket.close",
                        "code": 1008,
                        "reason": "inbound message blocked",
                    }
                )
                return {"type": "websocket.disconnect", "code": 1008}
            return message

        denial_start: dict[str, Any] | None = None
        denial_body = bytearray()

        async def send_denial_error(status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-trace-id", trace_id.encode("ascii", "replace")),
            ]
            await send({"type": "websocket.http.response.start", "status": status, "headers": headers})
            await send({"type": "websocket.http.response.body", "body": body, "more_body": False})

        async def guarded_send(message: dict[str, Any]) -> None:
            nonlocal closed, denial_start
            if closed:
                return
            message_type = message.get("type")
            if message_type == "websocket.close" and self.sanitize_websocket:
                reason = message.get("reason")
                if isinstance(reason, str) and reason:
                    try:
                        clean = self.guard.redact_text(
                            reason, source="websocket_close_reason", trace_id=trace_id
                        )
                        clean = _truncate_utf8_bytes(clean, 123)
                    except Exception as exc:
                        self.guard.log_event(
                            {
                                "event": "websocket_message_not_inspected",
                                "trace_id": trace_id,
                                "path": path,
                                "reason": "redaction_error",
                                "frame": "close_reason",
                                "error": type(exc).__name__,
                            }
                        )
                        if self.fail_closed_on_uninspectable:
                            closed = True
                            await send(
                                {
                                    "type": "websocket.close",
                                    "code": 1011,
                                    "reason": "message not inspected",
                                }
                            )
                            return
                    else:
                        if clean != reason:
                            message = {**message, "reason": clean}
                closed = True
                await send(message)
                return
            if not self.sanitize_websocket:
                await send(message)
                return
            if message_type == "websocket.accept":
                headers = list(message.get("headers", []))
                clean_headers = _redact_asgi_response_headers(self.guard, headers, trace_id)
                if clean_headers is not headers:
                    message = {**message, "headers": clean_headers}
                await send(message)
                return
            if message_type == "websocket.http.response.start":
                headers = list(message.get("headers", []))
                clean_headers = _redact_asgi_response_headers(self.guard, headers, trace_id)
                if clean_headers is not headers:
                    message = {**message, "headers": clean_headers}
                denial_start = message
                denial_body.clear()
                return
            if message_type == "websocket.http.response.body":
                if denial_start is None:
                    await send(message)
                    return
                chunk = message.get("body", b"")
                if len(denial_body) + len(chunk) > self.max_response_bytes:
                    self.guard.log_event(
                        {
                            "event": "websocket_message_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "message_too_large",
                            "frame": "denial_response",
                            "max_response_bytes": self.max_response_bytes,
                        }
                    )
                    if self.fail_closed_on_oversize:
                        denial_start = None
                        denial_body.clear()
                        closed = True
                        await send_denial_error(
                            413,
                            {
                                "error": "rag_guard_response_too_large",
                                "trace_id": trace_id,
                                "message": "Response exceeds max_response_bytes; refusing to pass uninspected response",
                            },
                        )
                        return
                    start_message = denial_start
                    denial_start = None
                    await send(start_message)
                    if denial_body:
                        await send(
                            {
                                "type": "websocket.http.response.body",
                                "body": bytes(denial_body),
                                "more_body": True,
                            }
                        )
                        denial_body.clear()
                    await send(message)
                    return
                denial_body.extend(chunk)
                if message.get("more_body", False):
                    return
                raw = bytes(denial_body)
                denial_body.clear()
                start_message = denial_start
                denial_start = None
                codec: str | None = None
                bom = b""
                if raw.startswith(b"\xff\xfe"):
                    codec, bom = "utf-16-le", b"\xff\xfe"
                elif raw.startswith(b"\xfe\xff"):
                    codec, bom = "utf-16-be", b"\xfe\xff"
                candidate: str | None = None
                try:
                    candidate = raw[len(bom):].decode(codec) if codec is not None else raw.decode("utf-8")
                except UnicodeDecodeError:
                    candidate = None
                if candidate is None:
                    self.guard.log_event(
                        {
                            "event": "websocket_message_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "response_decode_failed",
                            "frame": "denial_response",
                        }
                    )
                    if self.fail_closed_on_uninspectable:
                        closed = True
                        await send_denial_error(
                            502,
                            {
                                "error": "rag_guard_response_not_inspected",
                                "trace_id": trace_id,
                                "message": "Denial response body could not be decoded for DLP inspection",
                            },
                        )
                    else:
                        await send(start_message)
                        await send(
                            {"type": "websocket.http.response.body", "body": raw, "more_body": False}
                        )
                    return
                try:
                    clean = _redact_structured_text(
                        self.guard, candidate, source="websocket_response", trace_id=trace_id
                    )
                except Exception as exc:
                    self.guard.log_event(
                        {
                            "event": "websocket_message_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "redaction_error",
                            "frame": "denial_response",
                            "error": type(exc).__name__,
                        }
                    )
                    if self.fail_closed_on_uninspectable:
                        closed = True
                        await send_denial_error(
                            502,
                            {
                                "error": "rag_guard_response_not_inspected",
                                "trace_id": trace_id,
                                "message": "Denial response body could not be inspected",
                            },
                        )
                    else:
                        await send(start_message)
                        await send(
                            {"type": "websocket.http.response.body", "body": raw, "more_body": False}
                        )
                    return
                clean_bytes = bom + clean.encode(codec) if codec is not None else clean.encode("utf-8")
                headers = _strip_header(list(start_message.get("headers", [])), b"content-length")
                headers.append((b"content-length", str(len(clean_bytes)).encode("ascii")))
                headers = _set_header(headers, b"x-trace-id", trace_id.encode("ascii", "replace"))
                await send({**start_message, "headers": headers})
                await send(
                    {"type": "websocket.http.response.body", "body": clean_bytes, "more_body": False}
                )
                return
            if message_type != "websocket.send":
                await send(message)
                return
            text = message.get("text")
            raw_bytes = message.get("bytes")
            is_binary = not isinstance(text, str) and isinstance(raw_bytes, (bytes, bytearray))
            binary_codec: str | None = None
            binary_bom = b""
            if isinstance(text, str):
                candidate = text
                size = len(text.encode("utf-8", "surrogatepass"))
            elif is_binary:
                payload_bytes = bytes(raw_bytes)
                size = len(payload_bytes)
                if payload_bytes.startswith(b"\xff\xfe"):
                    binary_codec, binary_bom = "utf-16-le", b"\xff\xfe"
                elif payload_bytes.startswith(b"\xfe\xff"):
                    binary_codec, binary_bom = "utf-16-be", b"\xfe\xff"
                try:
                    # Text sent in a binary frame (common for JSON/protobuf bridges) still
                    # needs DLP; UTF-16 BOM text is decoded/re-encoded with the same BOM,
                    # while opaque non-UTF-8/non-UTF-16 binary remains untouched.
                    if binary_codec is not None:
                        candidate = payload_bytes[len(binary_bom):].decode(binary_codec)
                    else:
                        candidate = payload_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    candidate = None
            else:
                recent_tails.clear()
                await send(message)
                return
            if size > self.max_response_bytes:
                self.guard.log_event(
                    {
                        "event": "websocket_message_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "message_too_large",
                        "max_response_bytes": self.max_response_bytes,
                    }
                )
                if self.fail_closed_on_oversize:
                    closed = True
                    await send(
                        {
                            "type": "websocket.close",
                            "code": 1009,
                            "reason": "message too large",
                        }
                    )
                    return
                recent_tails.clear()
            elif candidate is not None:
                try:
                    clean = _redact_structured_text(
                        self.guard, candidate, source="websocket_response", trace_id=trace_id
                    )
                    if not _stream_accept_event(
                        self.guard, clean.encode("utf-8"), "ndjson", recent_tails
                    ):
                        self.guard.log_event(
                            {
                                "event": "websocket_message_not_inspected",
                                "trace_id": trace_id,
                                "path": path,
                                "reason": "split_secret_across_frames",
                            }
                        )
                        closed = True
                        await send(
                            {
                                "type": "websocket.close",
                                "code": 1008,
                                "reason": "secret split across frames",
                            }
                        )
                        return
                except Exception as exc:
                    self.guard.log_event(
                        {
                            "event": "websocket_message_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "redaction_error",
                            "error": type(exc).__name__,
                        }
                    )
                    if self.fail_closed_on_uninspectable:
                        closed = True
                        await send(
                            {
                                "type": "websocket.close",
                                "code": 1011,
                                "reason": "message not inspected",
                            }
                        )
                        return
                else:
                    if clean != candidate:
                        message = dict(message)
                        if is_binary:
                            if binary_codec is not None:
                                message["bytes"] = binary_bom + clean.encode(binary_codec)
                            else:
                                message["bytes"] = clean.encode("utf-8")
                        else:
                            message["text"] = clean
            await send(message)

        await self.app(scope, guarded_receive if self.scan_websocket_inbound else receive, guarded_send)

    async def _reject_request_too_large(
        self,
        send: Send,
        trace_id: str,
        path: str,
        *,
        reason: str = "max_request_bytes_exceeded",
        content_encoding: str = "",
    ) -> None:
        event: dict[str, Any] = {
            "event": "ingest_request_too_large",
            "trace_id": trace_id,
            "path": path,
            "reason": reason,
            "max_request_bytes": self.max_request_bytes,
        }
        if content_encoding:
            event["content_encoding"] = content_encoding
        self.guard.log_event(event)
        message = "Request body exceeds max_request_bytes and was not inspected"
        if reason == "decompressed_max_request_bytes_exceeded":
            message = "Decompressed request body exceeds max_request_bytes and was not inspected"
        payload: dict[str, Any] = {
            "error": "rag_guard_request_too_large",
            "trace_id": trace_id,
            "message": message,
            "max_request_bytes": self.max_request_bytes,
            "reason": reason,
        }
        if content_encoding:
            payload["content_encoding"] = content_encoding
        await _send_json(send, 413, payload, trace_id)

    async def _reject_ingest_encoding(
        self,
        send: Send,
        trace_id: str,
        path: str,
        status: int,
        error: str,
        reason: str,
        content_encoding: str,
    ) -> None:
        self.guard.log_event(
            {
                "event": "ingest_encoding_rejected",
                "trace_id": trace_id,
                "path": path,
                "reason": reason,
                "content_encoding": content_encoding,
            }
        )
        message = (
            "Request Content-Encoding is not supported for inspection"
            if reason == "unsupported_content_encoding"
            else "Request body could not be decoded with the declared Content-Encoding"
        )
        await _send_json(
            send,
            status,
            {
                "error": error,
                "trace_id": trace_id,
                "message": message,
                "reason": reason,
                "content_encoding": content_encoding,
            },
            trace_id,
        )

    async def _reject_uninspectable_response(
        self,
        send: Send,
        trace_id: str,
        path: str,
        *,
        reason: str,
        content_encoding: str,
        message: str,
    ) -> None:
        self.guard.log_event(
            {
                "event": "response_not_inspected",
                "trace_id": trace_id,
                "path": path,
                "reason": reason,
                "content_encoding": content_encoding,
            }
        )
        await _send_json(
            send,
            502,
            {
                "error": "rag_guard_response_not_inspected",
                "trace_id": trace_id,
                "message": message,
                "reason": reason,
                "content_encoding": content_encoding,
            },
            trace_id,
        )

    async def _reject_uninspectable_ingest(
        self,
        send: Send,
        trace_id: str,
        path: str,
        failure: dict[str, Any],
    ) -> bool:
        event: dict[str, Any] = {
            "event": "ingest_not_inspected",
            "trace_id": trace_id,
            "path": path,
            "reason": failure["reason"],
            "status": failure["status"],
            "error": failure["error"],
        }
        if failure.get("content_type"):
            event["content_type"] = failure["content_type"]
        if failure.get("attachments"):
            event["attachments"] = failure["attachments"]
        self.guard.log_event(event)
        if not self.fail_closed_on_uninspectable_ingest:
            return False
        payload: dict[str, Any] = {
            "error": failure["error"],
            "trace_id": trace_id,
            "message": failure["message"],
            "reason": failure["reason"],
        }
        if failure.get("content_type"):
            payload["content_type"] = failure["content_type"]
        if failure.get("attachments"):
            payload["attachments"] = failure["attachments"]
        await _send_json(send, failure["status"], payload, trace_id)
        return True

    def _inspect_ingest(
        self, path: str, body: bytes, trace_id: str, content_type: str = ""
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        return inspect_ingest_request(
            self.guard,
            path,
            body,
            trace_id,
            content_type,
            scan_multipart=self.scan_multipart,
        )

    def _response_header_redacting_send(self, send: Send, trace_id: str) -> Send:
        async def send_with_header_dlp(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                clean_headers = _redact_asgi_response_headers(self.guard, headers, trace_id)
                if clean_headers is not headers:
                    message = {**message, "headers": clean_headers}
            await send(message)

        return send_with_header_dlp

    async def _call_app(
        self,
        scope: dict[str, Any],
        receive: Receive,
        send: Send,
        trace_id: str,
        path: str,
    ) -> None:
        if not self.sanitize_responses or (
            self.response_paths is not None and not _path_matches(path, self.response_paths)
        ):
            await self.app(scope, receive, _trace_only_send(send, trace_id))
            return

        state: dict[str, Any] = {
            "status": 200,
            "headers": [],
            "body": bytearray(),
            "mode": "start",
            "kind": "json",
            "oversize": False,
            "stream_buffer": bytearray(),
            "stream_state": _StreamSplitState(),
            "encoding": None,
            "encoding_label": "",
            "rejected": False,
        }

        async def send_with_guard(message: dict[str, Any]) -> None:
            message_type = message.get("type")
            if message_type == "http.response.start":
                status = int(message.get("status", 200))
                headers = list(message.get("headers", []))
                kind = _response_kind(headers)
                if kind is None:
                    state["mode"] = "pass"
                    await send(
                        {
                            **message,
                            "headers": _set_header(
                                headers, b"x-trace-id", trace_id.encode("ascii", "replace")
                            ),
                        }
                    )
                    return
                response_encoding, encoding_label, encoding_supported = _parse_content_encoding(
                    _header_values(headers, b"content-encoding")
                )
                if not encoding_supported:
                    if self.fail_closed_on_uninspectable:
                        state["mode"] = "done"
                        state["rejected"] = True
                        await self._reject_uninspectable_response(
                            send,
                            trace_id,
                            path,
                            reason="unsupported_content_encoding",
                            content_encoding=encoding_label,
                            message="Response uses an unsupported Content-Encoding and was not inspected",
                        )
                    else:
                        state["mode"] = "pass"
                        await send(
                            {
                                **message,
                                "headers": _set_header(
                                    headers, b"x-trace-id", trace_id.encode("ascii", "replace")
                                ),
                            }
                        )
                    return
                if (
                    response_encoding is not None
                    and kind in {"sse", "ndjson"}
                    and not self.fail_closed_on_uninspectable
                ):
                    state["mode"] = "pass"
                    await send(
                        {
                            **message,
                            "headers": _set_header(
                                headers, b"x-trace-id", trace_id.encode("ascii", "replace")
                            ),
                        }
                    )
                    return
                if kind in {"json", "text", "form", "yaml", "csv"}:
                    state["status"] = status
                    state["headers"] = headers
                    state["mode"] = "buffer"
                    state["kind"] = kind
                    state["encoding"] = response_encoding
                    state["encoding_label"] = encoding_label
                    return
                # SSE / NDJSON: start streaming immediately; redact each complete event/line.
                start_headers = _strip_header(headers, b"content-length")
                start_headers = _set_header(start_headers, b"x-trace-id", trace_id.encode("ascii", "replace"))
                state["mode"] = "stream_sse" if kind == "sse" else "stream_ndjson"
                state["stream_buffer"] = bytearray()
                state["stream_state"] = _StreamSplitState()
                state["stream_codec"] = (
                    _StreamCodec(response_encoding) if response_encoding is not None else None
                )
                state["stream_encoding_label"] = encoding_label
                await send({**message, "headers": start_headers})
                return

            if message_type == "http.response.trailers":
                if state.get("rejected"):
                    return
                headers = list(message.get("headers", []))
                try:
                    clean_headers = _redact_asgi_response_headers(self.guard, headers, trace_id)
                except Exception as exc:
                    self.guard.log_event(
                        {
                            "event": "response_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "trailer_redaction_error",
                            "error": type(exc).__name__,
                        }
                    )
                    if self.fail_closed_on_uninspectable:
                        state["rejected"] = True
                        return
                else:
                    if clean_headers is not headers:
                        message = {**message, "headers": clean_headers}
                await send(message)
                return

            if message_type != "http.response.body":
                await send(message)
                return

            mode = state["mode"]
            if mode == "pass":
                await send(message)
                return
            if mode == "start":
                # Defensive: body before start (not valid ASGI) is forwarded unchanged.
                await send(message)
                return
            if mode == "done":
                return
            if mode in {"stream_sse", "stream_ndjson"}:
                await self._handle_stream_body(state, message, send, path=path, trace_id=trace_id)
                return
            if mode != "buffer":
                await send(message)
                return
            chunk = message.get("body", b"")
            if len(state["body"]) + len(chunk) > self.max_response_bytes:
                state["oversize"] = True
                self.guard.log_event(
                    {
                        "event": "response_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "max_response_bytes_exceeded",
                        "max_response_bytes": self.max_response_bytes,
                    }
                )
                if self.fail_closed_on_oversize:
                    state["mode"] = "done"
                    state["rejected"] = True
                    await _send_json(
                        send,
                        502,
                        {
                            "error": "rag_guard_response_too_large",
                            "trace_id": trace_id,
                            "message": "Response exceeds max_response_bytes; refusing to pass uninspected response",
                        },
                        trace_id,
                    )
                    return
                start_message = {
                    "type": "http.response.start",
                    "status": state["status"],
                    "headers": _set_header(
                        state["headers"], b"x-trace-id", trace_id.encode("ascii", "replace")
                    ),
                }
                await send(start_message)
                if state["body"]:
                    await send(
                        {
                            "type": "http.response.body",
                            "body": bytes(state["body"]),
                            "more_body": True,
                        }
                    )
                    state["body"].clear()
                state["mode"] = "pass"
                await send(message)
                return
            state["body"].extend(chunk)
            if message.get("more_body", False):
                return

            # Final chunk: sanitize the buffered JSON body.
            raw = bytes(state["body"])
            encoding = state.get("encoding")
            encoding_label = state.get("encoding_label", "")
            inspect_raw = raw
            if not raw:
                await _send_raw_response(send, state["status"], state["headers"], raw, trace_id)
                state["mode"] = "done"
                return
            if encoding is not None:
                decoded, decode_error = _decompress_payload(raw, encoding, self.max_response_bytes)
                if decode_error == "too_large":
                    self.guard.log_event(
                        {
                            "event": "response_not_inspected",
                            "trace_id": trace_id,
                            "path": path,
                            "reason": "max_decompressed_response_bytes_exceeded",
                            "content_encoding": encoding_label,
                            "max_response_bytes": self.max_response_bytes,
                        }
                    )
                    if self.fail_closed_on_oversize:
                        state["mode"] = "done"
                        state["rejected"] = True
                        await _send_json(
                            send,
                            502,
                            {
                                "error": "rag_guard_response_too_large",
                                "trace_id": trace_id,
                                "message": (
                                    "Response exceeds max_response_bytes after decompression; "
                                    "refusing to pass uninspected response"
                                ),
                                "reason": "max_decompressed_response_bytes_exceeded",
                            },
                            trace_id,
                        )
                        return
                    await _send_raw_response(send, state["status"], state["headers"], raw, trace_id)
                    state["mode"] = "done"
                    return
                if decode_error == "invalid":
                    if self.fail_closed_on_uninspectable:
                        state["mode"] = "done"
                        state["rejected"] = True
                        await self._reject_uninspectable_response(
                            send,
                            trace_id,
                            path,
                            reason="compressed_response_decode_failed",
                            content_encoding=encoding_label,
                            message="Compressed JSON response could not be decoded and was not inspected",
                        )
                        return
                    await _send_raw_response(send, state["status"], state["headers"], raw, trace_id)
                    state["mode"] = "done"
                    return
                inspect_raw = decoded
            kind = state.get("kind", "json")
            if kind in {"text", "form", "yaml", "csv"}:
                _, response_charset, charset_error = _parse_request_content_type(
                    _header_first_value(state["headers"], b"content-type") or ""
                )
                decoded_text = (
                    None
                    if charset_error
                    else _decode_text_payload(inspect_raw, response_charset)
                )
                if decoded_text is None:
                    if self.fail_closed_on_uninspectable:
                        state["mode"] = "done"
                        state["rejected"] = True
                        await self._reject_uninspectable_response(
                            send,
                            trace_id,
                            path,
                            reason="text_response_decode_failed",
                            content_encoding=encoding_label,
                            message="Text response could not be decoded for DLP inspection",
                        )
                        return
                    await _send_raw_response(send, state["status"], state["headers"], raw, trace_id)
                    state["mode"] = "done"
                    return
                text, response_encoding, response_prefix = decoded_text
                if kind == "form":
                    clean_text = self.guard.redact_form_urlencoded(
                        text, source="http_response", trace_id=trace_id
                    )
                elif kind == "yaml":
                    clean_text = self.guard.redact_yaml_like_fields(
                        text, source="http_response", trace_id=trace_id
                    )
                elif kind == "csv":
                    clean_text = self.guard.redact_csv_like_fields(
                        text,
                        delimiter=_response_csv_delimiter(state["headers"]),
                        source="http_response",
                        trace_id=trace_id,
                    )
                else:
                    clean_text = self.guard.redact_json_fragment(
                        text, source="http_response", trace_id=trace_id
                    )
                if not isinstance(clean_text, str):
                    clean_text = str(clean_text)
                new_body = _encode_text_payload(clean_text, response_encoding, response_prefix)
            else:
                try:
                    parsed = json.loads(inspect_raw.decode("utf-8"))
                    clean = self.guard.redact_data(
                        parsed,
                        source="http_response",
                        trace_id=trace_id,
                        embedded_json=True,
                    )
                    new_body = json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                except (UnicodeDecodeError, ValueError, RecursionError):
                    if self.fail_closed_on_uninspectable:
                        state["mode"] = "done"
                        state["rejected"] = True
                        await self._reject_uninspectable_response(
                            send,
                            trace_id,
                            path,
                            reason="json_response_decode_failed",
                            content_encoding=encoding_label,
                            message="JSON response could not be parsed for DLP inspection",
                        )
                        return
                    await _send_raw_response(send, state["status"], state["headers"], raw, trace_id)
                    state["mode"] = "done"
                    return
            if encoding is not None:
                new_body = _compress_payload(new_body, encoding)
            headers = _strip_header(state["headers"], b"content-length")
            headers.append((b"content-length", str(len(new_body)).encode("ascii")))
            headers = _set_header(headers, b"x-trace-id", trace_id.encode("ascii", "replace"))
            await send({"type": "http.response.start", "status": state["status"], "headers": headers})
            await send({"type": "http.response.body", "body": new_body, "more_body": False})
            state["mode"] = "done"
            return

        await self.app(scope, receive, send_with_guard)

    async def _handle_stream_body(
        self,
        state: dict[str, Any],
        message: dict[str, Any],
        send: Send,
        *,
        path: str,
        trace_id: str,
    ) -> None:
        mode = state["mode"]
        final = not message.get("more_body", False)
        chunk = message.get("body", b"")
        buffer: bytearray = state["stream_buffer"]
        kind = "sse" if mode == "stream_sse" else "ndjson"
        tails: _StreamSplitState = state["stream_state"]
        codec: _StreamCodec | None = state.get("stream_codec")
        encoding_label = state.get("stream_encoding_label", "")
        outputs: list[bytes] = []

        async def send_outputs(items: list[bytes], *, terminate: bool) -> None:
            if codec is None:
                for out in items:
                    await send({"type": "http.response.body", "body": out, "more_body": True})
                if terminate:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            parts: list[bytes] = []
            for out in items:
                part = codec.compress(out)
                if part:
                    parts.append(part)
            if terminate:
                tail = codec.finish_compress()
                if tail:
                    parts.append(tail)
                if not parts:
                    parts.append(b"")
            for index, part in enumerate(parts):
                await send(
                    {
                        "type": "http.response.body",
                        "body": part,
                        "more_body": not (terminate and index == len(parts) - 1),
                    }
                )

        async def abort_split_secret() -> None:
            self.guard.log_event(
                {
                    "event": "response_not_inspected",
                    "trace_id": trace_id,
                    "path": path,
                    "reason": "split_secret_across_events",
                }
            )
            state["mode"] = "done"
            state["rejected"] = True
            await send_outputs(outputs, terminate=True)

        async def finish_oversize(raw_oversize: bytes, next_chunks: bytes) -> None:
            reason = "ndjson_line_too_large" if mode == "stream_ndjson" else "sse_event_too_large"
            self.guard.log_event(
                {
                    "event": "response_not_inspected",
                    "trace_id": trace_id,
                    "path": path,
                    "reason": reason,
                    "max_response_bytes": self.max_response_bytes,
                }
            )
            buffer.clear()
            if codec is not None:
                state["mode"] = "done"
                state["rejected"] = True
                await send_outputs(outputs, terminate=True)
                return
            for out in outputs:
                await send({"type": "http.response.body", "body": out, "more_body": True})
            if self.fail_closed_on_oversize:
                state["mode"] = "done"
                state["rejected"] = True
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            tails.clear()
            remainder = raw_oversize + next_chunks
            if remainder:
                await send({"type": "http.response.body", "body": remainder, "more_body": not final})
            elif final:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            state["mode"] = "done" if final else "pass"

        async def process_piece(piece: bytes) -> bool:
            buffer.extend(piece)
            while True:
                if mode == "stream_ndjson":
                    index = buffer.find(b"\n")
                    if index < 0:
                        break
                    raw = bytes(buffer[: index + 1])
                    del buffer[: index + 1]
                else:
                    match = _SSE_DELIM_RE.search(buffer)
                    if match is None:
                        break
                    raw = bytes(buffer[: match.end()])
                    del buffer[: match.end()]
                if len(raw) > self.max_response_bytes:
                    await finish_oversize(raw, bytes(buffer))
                    return False
                clean_raw = self._redact_stream_bytes(raw, trace_id, kind)
                if not _stream_accept_event(self.guard, clean_raw, kind, tails):
                    await abort_split_secret()
                    return False
                outputs.append(clean_raw)
            if len(buffer) > self.max_response_bytes:
                await finish_oversize(bytes(buffer), b"")
                return False
            return True

        if codec is None:
            if chunk and not await process_piece(chunk):
                return
        else:
            try:
                for piece in codec.iter_decompress(chunk):
                    if piece and not await process_piece(piece):
                        return
                if final:
                    for piece in codec.finish():
                        if piece and not await process_piece(piece):
                            return
            except _StreamCodecError:
                self.guard.log_event(
                    {
                        "event": "response_not_inspected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "compressed_stream_decode_failed",
                        "content_encoding": encoding_label,
                    }
                )
                state["mode"] = "done"
                state["rejected"] = True
                await send_outputs(outputs, terminate=True)
                return

        if final and buffer:
            clean_raw = self._redact_stream_bytes(bytes(buffer), trace_id, kind)
            if not _stream_accept_event(self.guard, clean_raw, kind, tails):
                await abort_split_secret()
                return
            outputs.append(clean_raw)
            buffer.clear()
        if outputs or final:
            await send_outputs(outputs, terminate=final)
        if final:
            state["mode"] = "done"

    def _redact_stream_bytes(self, raw: bytes, trace_id: str, kind: str = "sse") -> bytes:
        return redact_stream_event_bytes(self.guard, raw, kind, trace_id)


class GuardMiddleware(RAGGuardMiddleware):
    """Alias for readability in app wiring."""


async def _read_request_body(receive: Receive, max_bytes: int | None = None) -> tuple[bytes, bool, bool]:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            message = await receive()
        except Exception:
            return b"".join(chunks), False, True
        message_type = message.get("type")
        if message_type == "http.disconnect":
            break
        if message_type != "http.request":
            continue
        chunk = message.get("body", b"")
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            return b"", True, False
        chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks), False, False


def _invalid_ingest_payload(content_type: str) -> dict[str, Any]:
    return {
        "status": 400,
        "error": "rag_guard_invalid_ingest_payload",
        "reason": "invalid_ingest_payload",
        "message": "Request body could not be parsed for ingest inspection",
        "content_type": content_type[:200],
    }


def _parse_request_content_type(value: str | None) -> tuple[str, str | None, str | None]:
    """Return (media_type, charset, charset_error)."""
    if not value:
        return "", None, None
    if "\r" in value or "\n" in value:
        return "", None, "malformed_content_type"
    raw_media = value.split(";", 1)[0].strip().lower()
    if "/" not in raw_media:
        return "", None, "malformed_content_type"
    message = email.message.Message()
    message["content-type"] = value
    charset = message.get_param("charset", header="content-type")
    if isinstance(charset, tuple):
        charset = "".join(str(part) for part in charset)
    if charset is None:
        return raw_media, None, None
    charset = str(charset).strip().strip('"').lower()
    if not charset:
        return raw_media, None, "invalid_charset"
    try:
        codecs.lookup(charset)
    except LookupError:
        return raw_media, None, "invalid_charset"
    return raw_media, charset, None


def _decode_text_payload(
    body: bytes, charset: str | None
) -> tuple[str, str, bytes] | None:
    """Decode text and return (text, codec, bom_prefix) so rewritten bodies keep byte semantics.

    When no charset is declared, BOM-prefixed UTF-16/UTF-32/UTF-8 bodies are decoded with the
    corresponding endian-specific codec and rewritten with the same BOM prefix. This avoids
    silently turning a UTF-16 response into UTF-8 while leaving its Content-Type without a
    charset parameter.
    """
    if charset:
        try:
            codecs.lookup(charset)
        except LookupError:
            return None
        try:
            return body.decode(charset, errors="strict"), charset, b""
        except (UnicodeDecodeError, LookupError):
            return None
    if body.startswith(codecs.BOM_UTF32_LE):
        encoding, prefix = "utf-32-le", codecs.BOM_UTF32_LE
    elif body.startswith(codecs.BOM_UTF32_BE):
        encoding, prefix = "utf-32-be", codecs.BOM_UTF32_BE
    elif body.startswith(codecs.BOM_UTF16_LE):
        encoding, prefix = "utf-16-le", codecs.BOM_UTF16_LE
    elif body.startswith(codecs.BOM_UTF16_BE):
        encoding, prefix = "utf-16-be", codecs.BOM_UTF16_BE
    elif body.startswith(codecs.BOM_UTF8):
        encoding, prefix = "utf-8", codecs.BOM_UTF8
    else:
        encoding, prefix = "utf-8", b""
    try:
        return body[len(prefix):].decode(encoding, errors="strict"), encoding, prefix
    except (UnicodeDecodeError, LookupError):
        return None


def _encode_text_payload(text: str, encoding: str, prefix: bytes = b"") -> bytes:
    try:
        return prefix + text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        # Explicit charsets were validated at decode time; this only guards unusual codecs.
        return prefix + text.encode("utf-8", errors="replace")


def _decode_text_bytes(body: bytes, charset: str | None) -> str | None:
    decoded = _decode_text_payload(body, charset)
    return decoded[0] if decoded is not None else None


def _extract_multipart_documents(
    body: bytes, content_type: str, include_extensions: tuple[str, ...]
) -> tuple[list[tuple[str, str]], list[dict[str, str]], bool]:
    """Return (text_documents, uninspectable_parts, malformed)."""
    if "\r" in content_type or "\n" in content_type:
        return [], [], True
    raw = (
        b"Content-Type: "
        + content_type.encode("latin-1", "replace")
        + b"\r\nMIME-Version: 1.0\r\n\r\n"
        + body
    )
    try:
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    except Exception:
        return [], [], True
    if not message.is_multipart():
        return [], [], True
    docs: list[tuple[str, str]] = []
    uninspectable: list[dict[str, str]] = []
    for index, part in enumerate(message.iter_parts()):
        content_type_part = part.get_content_type().lower()
        filename = part.get_filename()
        field_name = part.get_param("name", header="content-disposition") or f"part{index + 1}"
        if isinstance(field_name, tuple):
            field_name = "".join(str(item) for item in field_name)
        if isinstance(filename, tuple):
            filename = "".join(str(item) for item in filename)
        # Multipart field names and uploaded filenames are attacker-controlled metadata;
        # scan them together with part text even when the payload is empty.
        metadata = "\n".join(str(item) for item in (field_name, filename or "") if item)
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            if metadata:
                docs.append((str(filename) if filename else str(field_name), metadata))
            continue
        textual = (
            content_type_part.startswith("text/")
            or content_type_part in _TEXT_DOCUMENT_TYPES
            or content_type_part.endswith("+json")
            or content_type_part.endswith("+xml")
        )
        if filename:
            ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
            if ext in include_extensions:
                textual = True
        if not textual:
            uninspectable.append(
                {
                    "field": str(field_name),
                    "filename": str(filename) if filename else "",
                    "content_type": content_type_part,
                }
            )
            continue
        charset = part.get_content_charset()
        text = _decode_text_bytes(bytes(payload), charset)
        if text is None:
            uninspectable.append(
                {
                    "field": str(field_name),
                    "filename": str(filename) if filename else "",
                    "content_type": content_type_part,
                }
            )
            continue
        if not text.strip():
            if metadata:
                docs.append((str(filename) if filename else str(field_name), metadata))
            continue
        doc_id = str(filename) if filename else f"{field_name}"
        docs.append((doc_id, f"{metadata}\n{text}" if metadata else text))
    return docs, uninspectable, False


def _content_length_exceeds(scope: dict[str, Any], max_bytes: int) -> bool:
    raw = _header_value(scope, b"content-length")
    if raw is None:
        return False
    try:
        return int(raw.strip()) > max_bytes
    except ValueError:
        return False


def normalize_trace_id(value: str | None) -> str:
    """Accept a bounded ASCII trace ID from a request header or generate a fresh one."""
    if value is not None:
        candidate = value.strip()
        if _TRACE_ID_RE.fullmatch(candidate):
            return candidate
    return uuid.uuid4().hex


def _header_value(scope: dict[str, Any], name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            try:
                return value.decode("latin-1")
            except Exception:
                return None
    return None


def _header_values(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    return [value for key, value in headers if key.lower() == name]


def _header_first_value(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> str | None:
    for value in _header_values(headers, name):
        return value.decode("latin-1")
    return None


def _decoded_request_headers(headers: Iterable[tuple[bytes, bytes]], body_length: int) -> list[tuple[bytes, bytes]]:
    out = [
        (key, value)
        for key, value in headers
        if key.lower() not in {b"content-encoding", b"content-length"}
    ]
    out.append((b"content-length", str(body_length).encode("ascii")))
    return out


def _encoding_tokens(values: Iterable[bytes]) -> list[str]:
    tokens: list[str] = []
    for raw in values:
        for part in raw.decode("latin-1").split(","):
            token = part.strip().lower()
            if token and token != "identity":
                tokens.append(token)
    return tokens


def _parse_content_encoding(values: Iterable[bytes]) -> tuple[str | None, str, bool]:
    """Return (supported encoding name, header label, supported flag)."""
    tokens = _encoding_tokens(values)
    label = ", ".join(tokens)
    if not tokens:
        return None, "", True
    if len(tokens) == 1 and tokens[0] in {"gzip", "x-gzip"}:
        return "gzip", tokens[0], True
    if len(tokens) == 1 and tokens[0] == "deflate":
        return "deflate", tokens[0], True
    return None, label, False


def _decompress_with_wbits(data: bytes, wbits: int, max_bytes: int) -> tuple[bytes, str | None]:
    try:
        decompressor = zlib.decompressobj(wbits)
        out = bytearray()
        pending = data
        while pending:
            capacity = max_bytes + 1 - len(out)
            before = len(pending)
            chunk = decompressor.decompress(pending, capacity)
            out.extend(chunk)
            if len(out) > max_bytes:
                return b"", "too_large"
            pending = decompressor.unconsumed_tail
            if not pending:
                break
            if len(pending) == before and not chunk:
                return b"", "invalid"
        tail = decompressor.flush(max_bytes + 1 - len(out))
        out.extend(tail)
        if len(out) > max_bytes:
            return b"", "too_large"
        if not decompressor.eof or decompressor.unused_data:
            return b"", "invalid"
        return bytes(out), None
    except zlib.error:
        return b"", "invalid"


def _decompress_payload(data: bytes, encoding: str, max_bytes: int) -> tuple[bytes, str | None]:
    if encoding == "gzip":
        return _decompress_with_wbits(data, 16 + zlib.MAX_WBITS, max_bytes)
    result = _decompress_with_wbits(data, zlib.MAX_WBITS, max_bytes)
    if result[1] == "invalid":
        raw_result = _decompress_with_wbits(data, -zlib.MAX_WBITS, max_bytes)
        if raw_result[1] is None or raw_result[1] == "too_large":
            return raw_result
    return result


def _compress_payload(data: bytes, encoding: str) -> bytes:
    if encoding == "gzip":
        return gzip.compress(data, mtime=0)
    return zlib.compress(data)


class _StreamCodecError(Exception):
    """Raised when a compressed streaming response cannot be decoded."""


class _StreamCodec:
    """Incremental gzip/deflate decoder and matching encoder for streaming DLP."""

    def __init__(self, encoding: str) -> None:
        if encoding not in {"gzip", "deflate"}:
            raise ValueError(f"unsupported streaming encoding: {encoding}")
        self.encoding = encoding
        self._dec = (
            zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else None
        )
        self._pending = b""
        self._saw_data = False
        self._deflate_wbits = zlib.MAX_WBITS
        self._compressor: Any = None

    def _ensure_compressor(self) -> Any:
        if self._compressor is None:
            wbits = (
                16 + zlib.MAX_WBITS if self.encoding == "gzip" else self._deflate_wbits
            )
            self._compressor = zlib.compressobj(6, zlib.DEFLATED, wbits)
        return self._compressor

    def iter_decompress(self, data: bytes) -> Iterable[bytes]:
        """Yield decompressed pieces lazily, at most 64 KiB per piece."""
        if not data:
            return
        self._saw_data = True
        if self._dec is None:
            self._pending += data
            if len(self._pending) < 2:
                return
            cmf, flg = self._pending[0], self._pending[1]
            if (
                (cmf & 0x0F) == 8
                and (cmf >> 4) <= 7
                and ((cmf << 8) + flg) % 31 == 0
            ):
                wbits = zlib.MAX_WBITS
            else:
                wbits = -zlib.MAX_WBITS
            self._deflate_wbits = wbits
            self._dec = zlib.decompressobj(wbits)
            data = self._pending
            self._pending = b""
        remaining = data
        try:
            while remaining:
                chunk = self._dec.decompress(remaining, 65536)
                if chunk:
                    yield chunk
                tail = self._dec.unconsumed_tail
                if tail == remaining and not chunk:
                    raise _StreamCodecError("stalled")
                remaining = tail
        except zlib.error as exc:
            raise _StreamCodecError("invalid") from exc

    def finish(self) -> list[bytes]:
        if self._pending:
            raise _StreamCodecError("truncated")
        if self._dec is None:
            if not self._saw_data:
                return []
            raise _StreamCodecError("truncated")
        try:
            tail = self._dec.flush()
        except zlib.error as exc:
            raise _StreamCodecError("invalid") from exc
        out = [tail] if tail else []
        if not self._dec.eof or self._dec.unused_data:
            raise _StreamCodecError("truncated")
        return out

    def compress(self, data: bytes) -> bytes:
        if not data:
            return b""
        compressor = self._ensure_compressor()
        return compressor.compress(data) + compressor.flush(zlib.Z_SYNC_FLUSH)

    def finish_compress(self) -> bytes:
        return self._ensure_compressor().flush(zlib.Z_FINISH)


async def _send_raw_response(
    send: Send,
    status: int,
    headers: list[tuple[bytes, bytes]],
    body: bytes,
    trace_id: str,
) -> None:
    out_headers = _set_header(list(headers), b"x-trace-id", trace_id.encode("ascii", "replace"))
    await send({"type": "http.response.start", "status": status, "headers": out_headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _set_header(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> list[tuple[bytes, bytes]]:
    out = [(key, val) for key, val in headers if key.lower() != name.lower()]
    out.append((name, value))
    return out


def _strip_header(headers: list[tuple[bytes, bytes]], name: bytes) -> list[tuple[bytes, bytes]]:
    return [(key, val) for key, val in headers if key.lower() != name.lower()]


_RESPONSE_HEADER_SKIP = frozenset(
    {b"content-length", b"content-encoding", b"transfer-encoding", b"connection"}
)


def _truncate_utf8_bytes(text: str, limit: int) -> str:
    encoded = text.encode("utf-8", "replace")
    if len(encoded) <= limit:
        return text
    cut = encoded[:limit]
    while cut:
        try:
            return cut.decode("utf-8")
        except UnicodeDecodeError:
            cut = cut[:-1]
    return ""


def _redact_asgi_response_headers(
    guard: Any, headers: list[tuple[bytes, bytes]], trace_id: str
) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    changed = False
    for key, value in headers:
        if key.lower() in _RESPONSE_HEADER_SKIP:
            out.append((key, value))
            continue
        try:
            name = key.decode("latin-1")
            text = value.decode("latin-1")
        except Exception:
            out.append((key, value))
            continue
        clean = guard.redact_field(
            name, text, source="http_response_header", trace_id=trace_id
        )
        if clean != text:
            changed = True
            value = clean.encode("latin-1", errors="replace")
        out.append((key, value))
    return out if changed else headers


def _response_kind(headers: list[tuple[bytes, bytes]]) -> str | None:
    for key, value in headers:
        if key.lower() == b"content-type":
            media_type = value.decode("latin-1").split(";", 1)[0].strip().lower()
            if media_type == "application/json" or media_type.endswith("+json"):
                return "json"
            if media_type == "text/event-stream":
                return "sse"
            if media_type in _NDJSON_TYPES:
                return "ndjson"
            if media_type == "application/x-www-form-urlencoded":
                return "form"
            if media_type in _YAML_RESPONSE_TYPES or media_type.endswith("+yaml"):
                return "yaml"
            if media_type in _CSV_RESPONSE_TYPES or media_type.endswith("+csv"):
                return "csv"
            if media_type.startswith("text/") or media_type in _TEXT_RESPONSE_TYPES or media_type.endswith("+xml"):
                return "text"
            return None
    return None


def _response_csv_delimiter(headers: list[tuple[bytes, bytes]]) -> str:
    for key, value in headers:
        if key.lower() == b"content-type":
            media_type = value.decode("latin-1").split(";", 1)[0].strip().lower()
            if media_type in {"application/tab-separated-values", "text/tab-separated-values"}:
                return "\t"
            return ","
    return ","


def _is_json_response(headers: list[tuple[bytes, bytes]]) -> bool:
    return _response_kind(headers) == "json"


def _path_matches(path: str, prefixes: Iterable[str]) -> bool:
    for prefix in prefixes:
        base = prefix.rstrip("/") or "/"
        if base == "/":
            return True
        if path == base or path.startswith(base + "/"):
            return True
    return False


def _collect_json_strings(root: Any, prefix: str, out: list[tuple[str, str]]) -> None:
    """Collect every string value in a JSON document, regardless of field name."""
    queue: deque[tuple[Any, str, str | None]] = deque([(root, prefix, None)])
    while queue:
        node, path, inherited_id = queue.popleft()
        if isinstance(node, str):
            out.append((inherited_id if inherited_id is not None else path, node))
        elif isinstance(node, dict):
            local_id = inherited_id
            for key in ("doc_id", "id"):
                value = node.get(key)
                if isinstance(value, str) and value:
                    local_id = value
                    break
                if isinstance(value, int) and not isinstance(value, bool):
                    local_id = str(value)
                    break
            for key, value in node.items():
                child_path = f"{path}#{key}"
                if isinstance(key, str):
                    out.append((f"{local_id if local_id is not None else path}#key", key))
                if isinstance(value, str):
                    doc_id = local_id if local_id is not None else child_path
                    out.append((doc_id, value))
                elif isinstance(value, (dict, list)):
                    queue.append((value, child_path, local_id))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                child_path = f"{path}#{index + 1}"
                if isinstance(item, str):
                    doc_id = inherited_id if inherited_id is not None else child_path
                    out.append((doc_id, item))
                elif isinstance(item, (dict, list)):
                    queue.append((item, child_path, inherited_id))


async def _send_json(
    send: Send,
    status: int,
    payload: dict[str, Any],
    trace_id: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-trace-id", trace_id.encode("ascii", "replace")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _trace_only_send(send: Send, trace_id: str) -> Send:
    async def wrapper(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            headers = _set_header(
                list(message.get("headers", [])), b"x-trace-id", trace_id.encode("ascii", "replace")
            )
            message = {**message, "headers": headers}
        await send(message)

    return wrapper