"""ASGI middleware: scan ingested documents before they enter a RAG pipeline and DLP-redact JSON responses."""

from __future__ import annotations

import json
import uuid
from typing import Any, Awaitable, Callable, Iterable

from .guard import Guard
from .policy import GuardPolicy

Send = Callable[[dict[str, Any]], Awaitable[None]]
Receive = Callable[[], Awaitable[dict[str, Any]]]
ASGIApp = Callable[[dict[str, Any], Receive, Send], Awaitable[None]]


class RAGGuardMiddleware:
    """Framework-agnostic ASGI middleware.

    * ``POST/PUT/PATCH`` requests under ``ingest_paths`` with JSON fields ``text`` / ``content``
      (or ``{"documents": [...]}``) are scanned; blocked requests receive 422 and never reach the app.
    * JSON responses are buffered up to ``max_response_bytes`` and secret-redacted.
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
        block_status: int = 422,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        if not 400 <= block_status <= 599:
            raise ValueError("block_status must be a 4xx/5xx status")
        self.app = app
        self.guard = guard if guard is not None else Guard(policy=policy)
        self.ingest_paths = tuple(ingest_paths)
        self.sanitize_responses = sanitize_responses
        self.response_paths = tuple(response_paths) if response_paths is not None else None
        self.max_response_bytes = max_response_bytes
        self.fail_closed_on_oversize = fail_closed_on_oversize
        self.block_status = block_status

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "").upper()
        trace_id = _header_value(scope, b"x-trace-id") or uuid.uuid4().hex

        if method in {"POST", "PUT", "PATCH"} and _path_matches(path, self.ingest_paths):
            body = await _read_request_body(receive)
            rejection = self._inspect_ingest(path, body, trace_id)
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

    def _inspect_ingest(self, path: str, body: bytes, trace_id: str) -> dict[str, Any] | None:
        if not body:
            return None
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        docs: list[tuple[str, str]] = []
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
        }

        async def send_with_guard(message: dict[str, Any]) -> None:
            message_type = message.get("type")
            if message_type == "http.response.start":
                status = int(message.get("status", 200))
                headers = list(message.get("headers", []))
                is_json = _is_json_response(headers)
                if not is_json:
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
                state["status"] = status
                state["headers"] = headers
                state["mode"] = "buffer"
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


class GuardMiddleware(RAGGuardMiddleware):
    """Alias for readability in app wiring."""


async def _read_request_body(receive: Receive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        message_type = message.get("type")
        if message_type == "http.disconnect":
            break
        if message_type != "http.request":
            continue
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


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


def _is_json_response(headers: list[tuple[bytes, bytes]]) -> bool:
    for key, value in headers:
        if key.lower() == b"content-type":
            media_type = value.decode("latin-1").split(";", 1)[0].strip().lower()
            return media_type == "application/json" or media_type.endswith("+json")
    return False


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