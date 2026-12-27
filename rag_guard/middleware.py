"""ASGI middleware: scan ingested documents before they enter a RAG pipeline and DLP-redact responses.

Covers three production response shapes without buffering whole streams:
* JSON responses are buffered (bounded by ``max_response_bytes``) and recursively redacted.
* Server-Sent Events (``text/event-stream``) are redacted per complete SSE event as they stream.
* NDJSON / JSONL streams are redacted per complete line as they stream.

Ingest requests under ``ingest_paths`` are scanned for JSON bodies, plain-text bodies,
form-urlencoded bodies, and multipart file uploads; blocked requests never reach the app.
"""

from __future__ import annotations

import email.parser
import email.policy
import json
import re
import uuid
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import parse_qsl

from .guard import Guard
from .policy import GuardPolicy

Send = Callable[[dict[str, Any]], Awaitable[None]]
Receive = Callable[[], Awaitable[dict[str, Any]]]
ASGIApp = Callable[[dict[str, Any], Receive, Send], Awaitable[None]]

_SSE_DELIM_RE = re.compile(rb"\r\n\r\n|\n\n|\r\r")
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


class RAGGuardMiddleware:
    """Framework-agnostic ASGI middleware.

    * ``POST/PUT/PATCH`` requests under ``ingest_paths`` are scanned before they reach the app:
      JSON fields ``text`` / ``content`` (or ``{"documents": [...]}``), plain-text bodies,
      urlencoded fields, and multipart file uploads (text/JSON/XML and scanned extensions).
      Blocked requests receive 422 and never reach the app; request bodies over
      ``max_request_bytes`` receive 413 and never reach the app.
    * JSON responses are buffered up to ``max_response_bytes`` and secret-redacted.
    * SSE (``text/event-stream``) and NDJSON streams are redacted per event/line without
      buffering the whole response; oversized events/lines terminate the stream by default.
    * Every response carries an ``x-trace-id`` header (existing header is preserved).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        guard: Guard | None = None,
        policy: GuardPolicy | None = None,
        ingest_paths: Iterable[str] = ("/ingest",),
        sanitize_responses: bool = True,
        response_paths: Iterable[str] | None = None,
        max_response_bytes: int = 4_000_000,
        fail_closed_on_oversize: bool = True,
        max_request_bytes: int = 10_000_000,
        scan_multipart: bool = True,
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
        self.response_paths = tuple(response_paths) if response_paths is not None else None
        self.max_response_bytes = max_response_bytes
        self.fail_closed_on_oversize = fail_closed_on_oversize
        self.max_request_bytes = max_request_bytes
        self.scan_multipart = scan_multipart
        self.block_status = block_status

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "").upper()
        trace_id = _header_value(scope, b"x-trace-id") or uuid.uuid4().hex

        if method in {"POST", "PUT", "PATCH"} and _path_matches(path, self.ingest_paths):
            if _content_length_exceeds(scope, self.max_request_bytes):
                await self._reject_request_too_large(send, trace_id, path)
                return
            body, too_large = await _read_request_body(receive, self.max_request_bytes)
            if too_large:
                await self._reject_request_too_large(send, trace_id, path)
                return
            content_type = _header_value(scope, b"content-type") or ""
            rejection = self._inspect_ingest(path, body, trace_id, content_type)
            if rejection is not None:
                await _send_json(send, self.block_status, rejection, trace_id)
                return
            sent = False

            async def replay_receive() -> dict[str, Any]:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self._call_app(scope, replay_receive, send, trace_id, path)
            return

        await self._call_app(scope, receive, send, trace_id, path)

    async def _reject_request_too_large(self, send: Send, trace_id: str, path: str) -> None:
        self.guard.log_event(
            {
                "event": "ingest_request_too_large",
                "trace_id": trace_id,
                "path": path,
                "reason": "max_request_bytes_exceeded",
                "max_request_bytes": self.max_request_bytes,
            }
        )
        await _send_json(
            send,
            413,
            {
                "error": "rag_guard_request_too_large",
                "trace_id": trace_id,
                "message": "Request body exceeds max_request_bytes and was not inspected",
                "max_request_bytes": self.max_request_bytes,
            },
            trace_id,
        )

    def _inspect_ingest(self, path: str, body: bytes, trace_id: str, content_type: str = "") -> dict[str, Any] | None:
        if not body:
            return None
        media_type = content_type.split(";", 1)[0].strip().lower()
        docs: list[tuple[str, str]] = []
        if media_type == "multipart/form-data":
            if not self.scan_multipart:
                return None
            docs = _extract_multipart_documents(body, content_type, self.guard.policy.scan.include_extensions)
        elif media_type.startswith("text/"):
            docs.append((f"{path}#body", body.decode("utf-8", errors="replace")))
        elif media_type == "application/x-www-form-urlencoded":
            text = body.decode("utf-8", errors="replace")
            for index, (key, value) in enumerate(parse_qsl(text, keep_blank_values=True)):
                if value.strip():
                    docs.append((f"{path}#{key or index}", value))
        else:
            try:
                data = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            _collect_documents(data, "doc", docs)
        if not docs:
            return None

        blocked: list[dict[str, Any]] = []
        for doc_id, text in docs:
            result = self.guard.scan_document(text, doc_id=doc_id)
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
            return None
        self.guard.log_event(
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
        }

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
            "oversize": False,
            "stream_buffer": bytearray(),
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
                if kind == "json":
                    state["status"] = status
                    state["headers"] = headers
                    state["mode"] = "buffer"
                    return
                # SSE / NDJSON: start streaming immediately; redact each complete event/line.
                start_headers = _strip_header(headers, b"content-length")
                start_headers = _set_header(start_headers, b"x-trace-id", trace_id.encode("ascii", "replace"))
                state["mode"] = "stream_sse" if kind == "sse" else "stream_ndjson"
                state["stream_buffer"] = bytearray()
                await send({**message, "headers": start_headers})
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
                    await _send_json(
                        send,
                        502,
                        {
                            "error": "rag_guard_response_too_large",
                            "trace_id": trace_id,
                            "message": "Response exceeds max_response_bytes; refusing to pass uninspected JSON",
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
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                await send(
                    {
                        "type": "http.response.start",
                        "status": state["status"],
                        "headers": _set_header(
                            state["headers"], b"x-trace-id", trace_id.encode("ascii", "replace")
                        ),
                    }
                )
                await send({"type": "http.response.body", "body": raw, "more_body": False})
                state["mode"] = "done"
                return
            clean = self.guard.redact_data(parsed, source="http_response", trace_id=trace_id)
            new_body = json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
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
        if chunk:
            buffer.extend(chunk)
        outputs: list[bytes] = []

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
            for out in outputs:
                await send({"type": "http.response.body", "body": out, "more_body": True})
            buffer.clear()
            if self.fail_closed_on_oversize:
                state["mode"] = "done"
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            remainder = raw_oversize + next_chunks
            if remainder:
                await send({"type": "http.response.body", "body": remainder, "more_body": not final})
            elif final:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            state["mode"] = "done" if final else "pass"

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
                return
            outputs.append(self._redact_stream_bytes(raw, trace_id))

        if len(buffer) > self.max_response_bytes:
            await finish_oversize(bytes(buffer), b"")
            return
        if final and buffer:
            outputs.append(self._redact_stream_bytes(bytes(buffer), trace_id))
            buffer.clear()
        if outputs:
            for index, out in enumerate(outputs):
                is_last = final and index == len(outputs) - 1
                await send({"type": "http.response.body", "body": out, "more_body": not is_last})
        elif final:
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        if final:
            state["mode"] = "done"

    def _redact_stream_bytes(self, raw: bytes, trace_id: str) -> bytes:
        text = raw.decode("utf-8", errors="replace")
        clean = self.guard.redact_data(text, source="http_response", trace_id=trace_id)
        if not isinstance(clean, str):
            clean = str(clean)
        return clean.encode("utf-8")


class GuardMiddleware(RAGGuardMiddleware):
    """Alias for readability in app wiring."""


async def _read_request_body(receive: Receive, max_bytes: int | None = None) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        message_type = message.get("type")
        if message_type == "http.disconnect":
            break
        if message_type != "http.request":
            continue
        chunk = message.get("body", b"")
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            return b"", True
        chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks), False


def _extract_multipart_documents(
    body: bytes, content_type: str, include_extensions: tuple[str, ...]
) -> list[tuple[str, str]]:
    if "\r" in content_type or "\n" in content_type:
        return []
    raw = (
        b"Content-Type: "
        + content_type.encode("latin-1", "replace")
        + b"\r\nMIME-Version: 1.0\r\n\r\n"
        + body
    )
    try:
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    except Exception:
        return []
    if not message.is_multipart():
        return []
    docs: list[tuple[str, str]] = []
    for index, part in enumerate(message.iter_parts()):
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            continue
        content_type_part = part.get_content_type().lower()
        filename = part.get_filename()
        field_name = part.get_param("name", header="content-disposition") or f"part{index + 1}"
        if isinstance(field_name, tuple):
            field_name = "".join(str(item) for item in field_name)
        if isinstance(filename, tuple):
            filename = "".join(str(item) for item in filename)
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
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = bytes(payload).decode(charset, errors="replace")
        except LookupError:
            text = bytes(payload).decode("utf-8", errors="replace")
        if not text.strip():
            continue
        doc_id = str(filename) if filename else f"{field_name}"
        docs.append((doc_id, text))
    return docs


def _content_length_exceeds(scope: dict[str, Any], max_bytes: int) -> bool:
    raw = _header_value(scope, b"content-length")
    if raw is None:
        return False
    try:
        return int(raw.strip()) > max_bytes
    except ValueError:
        return False


def _header_value(scope: dict[str, Any], name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            try:
                return value.decode("latin-1")
            except Exception:
                return None
    return None


def _set_header(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> list[tuple[bytes, bytes]]:
    out = [(key, val) for key, val in headers if key.lower() != name.lower()]
    out.append((name, value))
    return out


def _strip_header(headers: list[tuple[bytes, bytes]], name: bytes) -> list[tuple[bytes, bytes]]:
    return [(key, val) for key, val in headers if key.lower() != name.lower()]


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
            return None
    return None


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


def _collect_documents(node: Any, prefix: str, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        doc_id = node.get("doc_id") or node.get("id")
        if isinstance(node.get("text"), str):
            out.append((str(doc_id) if doc_id is not None else prefix, node["text"]))
        if isinstance(node.get("content"), str):
            fallback = f"{prefix}#content"
            out.append((str(doc_id) if doc_id is not None else fallback, node["content"]))
        for key in ("documents", "docs", "items"):
            value = node.get(key)
            if isinstance(value, list):
                for index, item in enumerate(value):
                    _collect_documents(item, f"{prefix}#{key}{index + 1}", out)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _collect_documents(item, f"{prefix}#{index + 1}", out)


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