"""WSGI middleware adapter for Flask, Django and other WSGI applications.

``RAGGuardWSGIMiddleware`` applies the same policy as ``RAGGuardMiddleware`` to
traditional WSGI stacks:

* request-size limits, Content-Encoding decoding (gzip/x-gzip/deflate), ingest
  inspection for JSON/text/form/multipart bodies and fail-closed rejection;
* response DLP for JSON and text-like bodies, SSE/NDJSON streaming, gzip/deflate
  compression, oversize refusal and ``x-trace-id`` correlation.

Usage with Flask::

    from flask import Flask
    from rag_guard import Guard, RAGGuardWSGIMiddleware

    app = Flask(__name__)
    app.wsgi_app = RAGGuardWSGIMiddleware(app.wsgi_app, guard=Guard())

Usage with Django (``wsgi.py``)::

    application = RAGGuardWSGIMiddleware(get_wsgi_application(), guard=Guard())
"""

from __future__ import annotations

import io
import json
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable, Iterable

from .guard import Guard
from .middleware import (
    _SSE_DELIM_RE,
    _StreamCodec,
    _StreamCodecError,
    _StreamSplitState,
    _stream_accept_event,
    redact_stream_event_bytes,
    _compress_payload,
    _decode_text_payload,
    _decompress_payload,
    _encode_text_payload,
    _header_first_value,
    _parse_content_encoding,
    _parse_request_content_type,
    _path_matches,
    _response_csv_delimiter,
    _response_kind,
    inspect_ingest_request,
    normalize_trace_id,
)
from .policy import GuardPolicy

WSGIEnviron = dict[str, Any]
StartResponse = Callable[..., Any]
WSGIApp = Callable[[WSGIEnviron, StartResponse], Iterable[bytes]]
WriteCallable = Callable[[bytes], Any]


class RAGGuardWSGIMiddleware:
    """Wrap a WSGI application with RAG Guard ingest scanning and response DLP."""

    def __init__(
        self,
        app: WSGIApp,
        *,
        guard: Guard | None = None,
        policy: GuardPolicy | str | Path | None = None,
        ingest_paths: Iterable[str] = ("/ingest",),
        sanitize_responses: bool = True,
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
        self.response_paths = tuple(response_paths) if response_paths is not None else None
        self.max_response_bytes = max_response_bytes
        self.fail_closed_on_oversize = fail_closed_on_oversize
        self.fail_closed_on_uninspectable = fail_closed_on_uninspectable
        self.max_request_bytes = max_request_bytes
        self.scan_multipart = scan_multipart
        self.fail_closed_on_uninspectable_ingest = fail_closed_on_uninspectable_ingest
        self.block_status = block_status

    def __call__(self, environ: WSGIEnviron, start_response: StartResponse) -> Iterable[bytes]:
        trace_id = normalize_trace_id(str(environ.get("HTTP_X_TRACE_ID") or ""))
        path = str(environ.get("PATH_INFO", "/") or "/")
        method = str(environ.get("REQUEST_METHOD", "GET") or "GET").upper()
        forward_environ = environ
        should_redact_headers = self.sanitize_responses and (
            self.response_paths is None or _path_matches(path, self.response_paths)
        )

        def output_start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> WriteCallable:
            if should_redact_headers:
                headers = _redact_wsgi_response_headers(self.guard, list(headers), trace_id)
            if exc_info is not None:
                return start_response(status, headers, exc_info)
            return start_response(status, headers)

        if method in {"POST", "PUT", "PATCH"} and _path_matches(path, self.ingest_paths):
            outcome, forward_environ = self._handle_ingest(environ, trace_id, path)
            if outcome is not None:
                status, payload = outcome
                return _json_response(output_start_response, status, payload, trace_id)

        if not should_redact_headers:
            return self._call_passthrough(forward_environ, output_start_response, trace_id)

        captured: dict[str, Any] = {}
        written: list[bytes] = []

        def write(data: bytes) -> None:
            written.append(bytes(data))

        def capture(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> WriteCallable:
            captured["status"] = status
            captured["headers"] = list(headers)
            captured["exc_info"] = exc_info
            return write

        app_iter = self.app(forward_environ, capture)
        interleaved = _interleave_written(app_iter, written)
        try:
            if "status" not in captured:
                return self._deferred_response(
                    interleaved,
                    captured,
                    output_start_response,
                    trace_id,
                    path,
                )
            return self._guarded_response(
                captured,
                interleaved,
                output_start_response,
                trace_id,
                path,
            )
        except Exception:
            _close_iterable(interleaved)
            raise

    def _deferred_response(
        self,
        interleaved: Iterable[bytes],
        captured: dict[str, Any],
        start_response: StartResponse,
        trace_id: str,
        path: str,
    ) -> Iterable[bytes]:
        """Handle WSGI generators that call ``start_response`` only on first iteration.

        PEP 3333 allows an application to return a generator that calls
        ``start_response`` before its first yielded chunk. The response kind and headers
        are not known until that generator is primed, so defer ``_guarded_response`` and
        replay prefetched chunks in order.
        """
        def generate() -> Iterable[bytes]:
            iterator = iter(interleaved)
            prefetched: list[bytes] = []
            try:
                while "status" not in captured:
                    try:
                        chunk = next(iterator)
                    except StopIteration:
                        break
                    chunk = bytes(chunk)
                    if chunk:
                        if "status" not in captured:
                            raise RuntimeError(
                                "WSGI application yielded response body before calling start_response"
                            )
                        prefetched.append(chunk)
                primed = _prepend_iterable(prefetched, iterator)
                response_iter = self._guarded_response(
                    captured, primed, start_response, trace_id, path
                )
                yield from response_iter
            finally:
                _close_iterable(interleaved)

        return generate()

    # ------------------------------------------------------------------ ingest
    def _handle_ingest(
        self, environ: WSGIEnviron, trace_id: str, path: str
    ) -> tuple[tuple[int, dict[str, Any]] | None, WSGIEnviron]:
        raw_length = environ.get("CONTENT_LENGTH")
        declared_length: int | None = None
        if raw_length is not None and str(raw_length).strip() != "":
            try:
                declared_length = int(str(raw_length).strip())
            except (TypeError, ValueError):
                return self._invalid_content_length(environ, trace_id, path, str(raw_length))
            if declared_length < 0:
                return self._invalid_content_length(environ, trace_id, path, str(raw_length))
        if declared_length is not None and declared_length > self.max_request_bytes:
            self.guard.log_event(
                {
                    "event": "ingest_request_too_large",
                    "trace_id": trace_id,
                    "path": path,
                    "reason": "max_request_bytes_exceeded",
                    "max_request_bytes": self.max_request_bytes,
                }
            )
            return (
                413,
                {
                    "error": "rag_guard_request_too_large",
                    "trace_id": trace_id,
                    "message": "Request body exceeds max_request_bytes and was not inspected",
                    "max_request_bytes": self.max_request_bytes,
                    "reason": "max_request_bytes_exceeded",
                },
            ), environ
        stream = environ.get("wsgi.input")
        if stream is None:
            return None, environ
        try:
            # Respect CONTENT_LENGTH for real WSGI servers (Werkzeug/Django): reading past the
            # declared body length can block waiting for bytes that never arrive.
            read_size = declared_length if declared_length is not None else self.max_request_bytes + 1
            body = stream.read(read_size)
        except Exception:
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
                return (
                    400,
                    {
                        "error": "rag_guard_request_unreadable",
                        "trace_id": trace_id,
                        "message": "Request body could not be read for inspection",
                        "reason": "request_body_read_error",
                    },
                ), environ
            return None, environ
        if len(body) > self.max_request_bytes:
            self.guard.log_event(
                {
                    "event": "ingest_request_too_large",
                    "trace_id": trace_id,
                    "path": path,
                    "reason": "max_request_bytes_exceeded",
                    "max_request_bytes": self.max_request_bytes,
                }
            )
            return (
                413,
                {
                    "error": "rag_guard_request_too_large",
                    "trace_id": trace_id,
                    "message": "Request body exceeds max_request_bytes and was not inspected",
                    "max_request_bytes": self.max_request_bytes,
                    "reason": "max_request_bytes_exceeded",
                },
            ), environ
        if not body:
            return None, environ

        encoding_values = [str(environ.get("HTTP_CONTENT_ENCODING", "")).encode("latin-1")]
        request_encoding, encoding_label, encoding_supported = _parse_content_encoding(encoding_values)
        if not encoding_supported:
            self.guard.log_event(
                {
                    "event": "ingest_encoding_rejected",
                    "trace_id": trace_id,
                    "path": path,
                    "reason": "unsupported_content_encoding",
                    "content_encoding": encoding_label,
                }
            )
            return (
                415,
                {
                    "error": "rag_guard_unsupported_content_encoding",
                    "trace_id": trace_id,
                    "message": "Request Content-Encoding is not supported for inspection",
                    "reason": "unsupported_content_encoding",
                    "content_encoding": encoding_label,
                },
            ), environ
        inspect_body = body
        if request_encoding is not None:
            decoded, decode_error = _decompress_payload(body, request_encoding, self.max_request_bytes)
            if decode_error == "too_large":
                self.guard.log_event(
                    {
                        "event": "ingest_request_too_large",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "decompressed_max_request_bytes_exceeded",
                        "max_request_bytes": self.max_request_bytes,
                        "content_encoding": encoding_label,
                    }
                )
                return (
                    413,
                    {
                        "error": "rag_guard_request_too_large",
                        "trace_id": trace_id,
                        "message": "Decompressed request body exceeds max_request_bytes and was not inspected",
                        "max_request_bytes": self.max_request_bytes,
                        "reason": "decompressed_max_request_bytes_exceeded",
                        "content_encoding": encoding_label,
                    },
                ), environ
            if decode_error == "invalid":
                self.guard.log_event(
                    {
                        "event": "ingest_encoding_rejected",
                        "trace_id": trace_id,
                        "path": path,
                        "reason": "invalid_content_encoding",
                        "content_encoding": encoding_label,
                    }
                )
                return (
                    400,
                    {
                        "error": "rag_guard_invalid_content_encoding",
                        "trace_id": trace_id,
                        "message": "Request body could not be decoded with the declared Content-Encoding",
                        "reason": "invalid_content_encoding",
                        "content_encoding": encoding_label,
                    },
                ), environ
            inspect_body = decoded

        content_type = str(environ.get("CONTENT_TYPE", "") or "")
        blocked_payload, failure = inspect_ingest_request(
            self.guard,
            path,
            inspect_body,
            trace_id,
            content_type,
            scan_multipart=self.scan_multipart,
        )
        if failure is not None:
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
            if self.fail_closed_on_uninspectable_ingest:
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
                return (int(failure["status"]), payload), environ
        elif blocked_payload is not None:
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
                        for item in blocked_payload.get("documents", [])
                    ],
                }
            )
            return (self.block_status, blocked_payload), environ
        forward = dict(environ)
        replay_body = inspect_body if request_encoding is not None else body
        forward["wsgi.input"] = io.BytesIO(replay_body)
        forward["CONTENT_LENGTH"] = str(len(replay_body))
        if request_encoding is not None:
            forward.pop("HTTP_CONTENT_ENCODING", None)
        return None, forward

    def _invalid_content_length(
        self, environ: WSGIEnviron, trace_id: str, path: str, raw_length: str
    ) -> tuple[tuple[int, dict[str, Any]], WSGIEnviron]:
        self.guard.log_event(
            {
                "event": "ingest_not_inspected",
                "trace_id": trace_id,
                "path": path,
                "reason": "invalid_content_length",
                "status": 400,
                "error": "rag_guard_invalid_content_length",
            }
        )
        return (
            400,
            {
                "error": "rag_guard_invalid_content_length",
                "trace_id": trace_id,
                "message": "WSGI CONTENT_LENGTH is malformed or negative; request body was not inspected",
                "reason": "invalid_content_length",
            },
        ), environ

    # --------------------------------------------------------------- responses
    def _call_passthrough(
        self, environ: WSGIEnviron, start_response: StartResponse, trace_id: str
    ) -> Iterable[bytes]:
        def traced(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
            out = [(name, value) for name, value in headers if name.lower() != "x-trace-id"]
            out.append(("x-trace-id", trace_id))
            if exc_info is not None:
                start_response(status, out, exc_info)
            else:
                start_response(status, out)

        return self.app(environ, traced)

    def _guarded_response(
        self,
        captured: dict[str, Any],
        app_iter: Iterable[bytes],
        start_response: StartResponse,
        trace_id: str,
        path: str,
    ) -> Iterable[bytes]:
        status_line = str(captured.get("status") or "200 OK")
        raw_headers = list(captured.get("headers") or [])
        header_bytes = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in raw_headers]
        kind = _response_kind(header_bytes)
        if kind is None:
            start_response(status_line, _append_trace_header(raw_headers, trace_id), captured.get("exc_info"))
            return _prepend_iterable([], app_iter)

        response_encoding, encoding_label, encoding_supported = _parse_content_encoding(
            [v for k, v in header_bytes if k.lower() == b"content-encoding"]
        )
        if not encoding_supported:
            if self.fail_closed_on_uninspectable:
                _close_iterable(app_iter)
                self._log_response_not_inspected(trace_id, path, "unsupported_content_encoding", encoding_label)
                return _json_response(
                    start_response,
                    502,
                    _response_not_inspected_payload(
                        trace_id,
                        "unsupported_content_encoding",
                        encoding_label,
                        "Response uses an unsupported Content-Encoding and was not inspected",
                    ),
                    trace_id,
                )
            start_response(status_line, _append_trace_header(raw_headers, trace_id), captured.get("exc_info"))
            return _prepend_iterable([], app_iter)

        if (
            response_encoding is not None
            and kind in {"sse", "ndjson"}
            and not self.fail_closed_on_uninspectable
        ):
            start_response(status_line, _append_trace_header(raw_headers, trace_id), captured.get("exc_info"))
            return _prepend_iterable([], app_iter)

        if kind in {"json", "text", "form", "yaml", "csv"}:
            return self._buffered_response(
                status_line,
                raw_headers,
                header_bytes,
                app_iter,
                start_response,
                trace_id,
                path,
                kind,
                response_encoding,
                encoding_label,
                captured.get("exc_info"),
            )

        # SSE / NDJSON streams: redact complete events/lines while streaming.
        stream_headers = _strip_str_header(raw_headers, "content-length")
        stream_headers = _append_trace_header(stream_headers, trace_id)
        start_response(status_line, stream_headers, captured.get("exc_info"))
        codec = _StreamCodec(response_encoding) if response_encoding is not None else None
        return self._stream_iterable(
            app_iter, kind, trace_id, path, codec=codec, encoding_label=encoding_label
        )

    def _buffered_response(
        self,
        status_line: str,
        raw_headers: list[tuple[str, str]],
        header_bytes: list[tuple[bytes, bytes]],
        app_iter: Iterable[bytes],
        start_response: StartResponse,
        trace_id: str,
        path: str,
        kind: str,
        encoding: str | None,
        encoding_label: str,
        exc_info: Any,
    ) -> Iterable[bytes]:
        buffered = bytearray()
        iterator = iter(app_iter)
        for chunk in iterator:
            buffered.extend(chunk)
            if len(buffered) > self.max_response_bytes:
                return self._oversize_response(
                    [bytes(buffered)], iterator, raw_headers, status_line,
                    start_response, trace_id, path, exc_info, close_target=app_iter,
                )
        _close_iterable(app_iter)
        raw = bytes(buffered)
        trace_headers = _append_trace_header(raw_headers, trace_id)
        if not raw:
            start_response(status_line, trace_headers, exc_info)
            return [raw]

        inspect_raw = raw
        if encoding is not None:
            decoded, decode_error = _decompress_payload(raw, encoding, self.max_response_bytes)
            if decode_error == "too_large":
                self._log_response_not_inspected(
                    trace_id, path, "max_decompressed_response_bytes_exceeded", encoding_label
                )
                if self.fail_closed_on_oversize:
                    return _json_response(
                        start_response,
                        502,
                        {
                            "error": "rag_guard_response_too_large",
                            "trace_id": trace_id,
                            "message": "Response exceeds max_response_bytes after decompression; "
                            "refusing to pass uninspected response",
                            "reason": "max_decompressed_response_bytes_exceeded",
                        },
                        trace_id,
                    )
                start_response(status_line, trace_headers, exc_info)
                return [raw]
            if decode_error == "invalid":
                if self.fail_closed_on_uninspectable:
                    self._log_response_not_inspected(
                        trace_id, path, "compressed_response_decode_failed", encoding_label
                    )
                    return _json_response(
                        start_response,
                        502,
                        _response_not_inspected_payload(
                            trace_id,
                            "compressed_response_decode_failed",
                            encoding_label,
                            "Compressed JSON response could not be decoded and was not inspected",
                        ),
                        trace_id,
                    )
                start_response(status_line, trace_headers, exc_info)
                return [raw]
            inspect_raw = decoded

        if kind in {"text", "form", "yaml", "csv"}:
            _, response_charset, charset_error = _parse_request_content_type(
                _header_first_value(header_bytes, b"content-type") or ""
            )
            decoded_text = (
                None if charset_error else _decode_text_payload(inspect_raw, response_charset)
            )
            if decoded_text is None:
                if self.fail_closed_on_uninspectable:
                    self._log_response_not_inspected(trace_id, path, "text_response_decode_failed", encoding_label)
                    return _json_response(
                        start_response,
                        502,
                        _response_not_inspected_payload(
                            trace_id,
                            "text_response_decode_failed",
                            encoding_label,
                            "Text response could not be decoded for DLP inspection",
                        ),
                        trace_id,
                    )
                start_response(status_line, trace_headers, exc_info)
                return [raw]
            text, response_encoding, response_prefix = decoded_text
            if kind == "form":
                clean = self.guard.redact_form_urlencoded(
                    text, source="http_response", trace_id=trace_id
                )
            elif kind == "yaml":
                clean = self.guard.redact_yaml_like_fields(
                    text, source="http_response", trace_id=trace_id
                )
            elif kind == "csv":
                clean = self.guard.redact_csv_like_fields(
                    text,
                    delimiter=_response_csv_delimiter(header_bytes),
                    source="http_response",
                    trace_id=trace_id,
                )
            else:
                clean = self.guard.redact_json_fragment(text, source="http_response", trace_id=trace_id)
            clean_text = clean if isinstance(clean, str) else str(clean)
            new_body = _encode_text_payload(clean_text, response_encoding, response_prefix)
        else:
            try:
                parsed = json.loads(inspect_raw.decode("utf-8"))
                clean_data = self.guard.redact_data(
                    parsed,
                    source="http_response",
                    trace_id=trace_id,
                    embedded_json=True,
                )
                new_body = json.dumps(clean_data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            except (UnicodeDecodeError, ValueError, RecursionError):
                if self.fail_closed_on_uninspectable:
                    self._log_response_not_inspected(
                        trace_id, path, "json_response_decode_failed", encoding_label
                    )
                    return _json_response(
                        start_response,
                        502,
                        _response_not_inspected_payload(
                            trace_id,
                            "json_response_decode_failed",
                            encoding_label,
                            "JSON response could not be parsed for DLP inspection",
                        ),
                        trace_id,
                    )
                start_response(status_line, trace_headers, exc_info)
                return [raw]

        if encoding is not None:
            new_body = _compress_payload(new_body, encoding)
        headers_out = _strip_str_header(raw_headers, "content-length")
        headers_out = [(k, v) for k, v in headers_out if k.lower() != "x-trace-id"]
        headers_out.append(("content-length", str(len(new_body))))
        headers_out.append(("x-trace-id", trace_id))
        start_response(status_line, headers_out, exc_info)
        return [new_body]

    def _oversize_response(
        self,
        initial_chunks: list[bytes],
        app_iter: Iterable[bytes],
        raw_headers: list[tuple[str, str]],
        status_line: str,
        start_response: StartResponse,
        trace_id: str,
        path: str,
        exc_info: Any,
        *,
        close_target: Iterable[bytes] | None = None,
    ) -> Iterable[bytes]:
        self._log_response_not_inspected(trace_id, path, "max_response_bytes_exceeded", "")
        target = close_target if close_target is not None else app_iter
        if self.fail_closed_on_oversize:
            _close_iterable(target)
            return _json_response(
                start_response,
                502,
                {
                    "error": "rag_guard_response_too_large",
                    "trace_id": trace_id,
                    "message": "Response exceeds max_response_bytes; refusing to pass uninspected response",
                },
                trace_id,
            )
        headers_out = _append_trace_header(raw_headers, trace_id)
        start_response(status_line, headers_out, exc_info)
        return _prepend_iterable(initial_chunks, app_iter)

    def _stream_iterable(
        self,
        app_iter: Iterable[bytes],
        kind: str,
        trace_id: str,
        path: str,
        *,
        codec: _StreamCodec | None = None,
        encoding_label: str = "",
    ) -> Iterable[bytes]:
        def generate() -> Iterable[bytes]:
            buffer = bytearray()
            tails = _StreamSplitState()

            def source_pieces() -> Iterable[bytes]:
                if codec is None:
                    for chunk in app_iter:
                        if chunk:
                            yield chunk
                    return
                for chunk in app_iter:
                    for piece in codec.iter_decompress(chunk):
                        if piece:
                            yield piece
                for piece in codec.finish():
                    if piece:
                        yield piece

            def encode_output(clean_raw: bytes) -> bytes:
                if codec is None:
                    return clean_raw
                return codec.compress(clean_raw)

            def finish_codec() -> bytes:
                if codec is None:
                    return b""
                return codec.finish_compress()

            try:
                try:
                    for piece in source_pieces():
                        buffer.extend(piece)
                        while True:
                            if kind == "ndjson":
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
                                reason = (
                                    "ndjson_line_too_large" if kind == "ndjson" else "sse_event_too_large"
                                )
                                self._log_response_not_inspected(trace_id, path, reason, encoding_label)
                                if codec is not None or self.fail_closed_on_oversize:
                                    tail = finish_codec()
                                    if tail:
                                        yield tail
                                    return
                                tails.clear()
                                yield raw
                            else:
                                clean_raw = self._redact_stream_bytes(raw, trace_id, kind)
                                if not _stream_accept_event(self.guard, clean_raw, kind, tails):
                                    self._log_response_not_inspected(
                                        trace_id, path, "split_secret_across_events", encoding_label
                                    )
                                    tail = finish_codec()
                                    if tail:
                                        yield tail
                                    return
                                out = encode_output(clean_raw)
                                if out:
                                    yield out
                        if len(buffer) > self.max_response_bytes:
                            reason = (
                                "ndjson_line_too_large" if kind == "ndjson" else "sse_event_too_large"
                            )
                            self._log_response_not_inspected(trace_id, path, reason, encoding_label)
                            if codec is not None or self.fail_closed_on_oversize:
                                tail = finish_codec()
                                if tail:
                                    yield tail
                                return
                            tails.clear()
                            yield bytes(buffer)
                            buffer.clear()
                    if buffer:
                        clean_raw = self._redact_stream_bytes(bytes(buffer), trace_id, kind)
                        if not _stream_accept_event(self.guard, clean_raw, kind, tails):
                            self._log_response_not_inspected(
                                trace_id, path, "split_secret_across_events", encoding_label
                            )
                            tail = finish_codec()
                            if tail:
                                yield tail
                            return
                        out = encode_output(clean_raw)
                        if out:
                            yield out
                        buffer.clear()
                    tail = finish_codec()
                    if tail:
                        yield tail
                except _StreamCodecError:
                    self._log_response_not_inspected(
                        trace_id, path, "compressed_stream_decode_failed", encoding_label
                    )
                    tail = finish_codec()
                    if tail:
                        yield tail
            finally:
                _close_iterable(app_iter)

        return generate()

    def _redact_stream_bytes(self, raw: bytes, trace_id: str, kind: str = "sse") -> bytes:
        return redact_stream_event_bytes(self.guard, raw, kind, trace_id)

    def _log_response_not_inspected(
        self, trace_id: str, path: str, reason: str, content_encoding: str
    ) -> None:
        event: dict[str, Any] = {
            "event": "response_not_inspected",
            "trace_id": trace_id,
            "path": path,
            "reason": reason,
            "max_response_bytes": self.max_response_bytes,
        }
        if content_encoding:
            event["content_encoding"] = content_encoding
        self.guard.log_event(event)


class GuardWSGIMiddleware(RAGGuardWSGIMiddleware):
    """Short alias for RAGGuardWSGIMiddleware."""


def _reason_phrase(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Response"


def _json_response(
    start_response: StartResponse, status: int, payload: dict[str, Any], trace_id: str
) -> list[bytes]:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = [
        ("content-type", "application/json; charset=utf-8"),
        ("content-length", str(len(body))),
        ("x-trace-id", trace_id),
    ]
    start_response(f"{status} {_reason_phrase(status)}", headers)
    return [body]


def _response_not_inspected_payload(
    trace_id: str, reason: str, content_encoding: str, message: str
) -> dict[str, Any]:
    return {
        "error": "rag_guard_response_not_inspected",
        "trace_id": trace_id,
        "message": message,
        "reason": reason,
        "content_encoding": content_encoding,
    }


_WSGI_HEADER_SKIP = frozenset({"content-length", "content-encoding", "transfer-encoding", "connection"})


def _redact_wsgi_response_headers(
    guard: Guard, headers: list[tuple[str, str]], trace_id: str
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    changed = False
    for key, value in headers:
        if key.lower() in _WSGI_HEADER_SKIP or not isinstance(value, str):
            out.append((key, value))
            continue
        clean = guard.redact_field(
            key, value, source="http_response_header", trace_id=trace_id
        )
        if clean != value:
            changed = True
        out.append((key, clean))
    return out if changed else headers


def _append_trace_header(raw_headers: list[tuple[str, str]], trace_id: str) -> list[tuple[str, str]]:
    out = [(k, v) for k, v in raw_headers if k.lower() != "x-trace-id"]
    out.append(("x-trace-id", trace_id))
    return out


def _strip_str_header(raw_headers: list[tuple[str, str]], name: str) -> list[tuple[str, str]]:
    return [(k, v) for k, v in raw_headers if k.lower() != name]


def _prepend_iterable(initial: list[bytes], app_iter: Iterable[bytes]) -> Iterable[bytes]:
    def generate() -> Iterable[bytes]:
        try:
            for item in initial:
                if item:
                    yield item
            for item in app_iter:
                yield item
        finally:
            _close_iterable(app_iter)

    return generate()


def _drain_written(written: list[bytes]) -> bytes:
    if not written:
        return b""
    data = b"".join(written)
    written.clear()
    return data


class _WrittenInterleavingIterable:
    """Preserve WSGI ``write()`` ordering, including calls made while iterating.

    A small iterable object is used instead of a bare generator so ``close()`` releases
    the wrapped application iterable even when iteration never starts (for example when
    the middleware rejects a compressed streaming response before reading the body).
    """

    def __init__(self, app_iter: Iterable[bytes], written: list[bytes]) -> None:
        self._app_iter = app_iter
        self._written = written
        self._closed = False

    def __iter__(self) -> Iterable[bytes]:
        try:
            pending = _drain_written(self._written)
            if pending:
                yield pending
            for chunk in self._app_iter:
                pending = _drain_written(self._written)
                if pending:
                    yield pending
                yield bytes(chunk)
            pending = _drain_written(self._written)
            if pending:
                yield pending
        finally:
            self._close()

    def _close(self) -> None:
        if not self._closed:
            self._closed = True
            _close_iterable(self._app_iter)

    def close(self) -> None:
        self._close()


def _interleave_written(app_iter: Iterable[bytes], written: list[bytes]) -> Iterable[bytes]:
    return _WrittenInterleavingIterable(app_iter, written)


def _close_iterable(app_iter: Iterable[bytes]) -> None:
    close = getattr(app_iter, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass
