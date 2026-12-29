"""Hardened built-in executors for rag-guard path and HTTP tools.

``Guard`` decides whether a tool call is allowed under policy. ``SafeToolkit`` closes the
two gaps that a policy-only check cannot close by itself:

* **TOCTOU on paths**: ``read_file`` / ``list_dir`` open the configured allowed root and
  walk every path component with ``openat``-style ``dir_fd`` + ``O_NOFOLLOW`` (POSIX),
  then read from the already-open file descriptor, so replacing a checked file or parent
  directory with a symlink after the Guard decision cannot escape the root.
* **DNS rebinding / SSRF on HTTP**: ``http_get`` resolves the host once under the same
  total timeout budget (blocking resolver calls run in a bounded daemon worker pool and
  time out as ``http_timeout``), rejects non-global addresses unless the policy explicitly sets
  ``allow_private_ips``, connects to the validated socket address directly, keeps TLS
  SNI/certificate verification for the original hostname, never follows redirects, bounds
  response size, and only returns textual/JSON responses with a small allowlist of
  response headers.
"""

from __future__ import annotations

import contextlib
import errno
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from .guard import Guard
from .policy import ToolPolicy

_SAFE_RESPONSE_HEADERS = frozenset(
    {
        "cache-control",
        "content-length",
        "content-type",
        "date",
        "etag",
        "last-modified",
        "retry-after",
        "x-request-id",
    }
)
_CHARSET_RE = re.compile(r"charset\s*=\s*\"?([A-Za-z0-9._:-]+)\"?", re.IGNORECASE)
_JSON_TYPES = frozenset({"application/json", "application/problem+json", "application/ld+json"})
_YAML_TYPES = frozenset({"application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml"})
_TEXT_TYPES = frozenset(
    {
        "application/javascript",
        "application/x-javascript",
        "application/xml",
        "application/xhtml+xml",
        "application/x-www-form-urlencoded",
    }
)
_YAML_EXTENSIONS = frozenset({".yaml", ".yml"})
_CSV_TYPES = frozenset(
    {
        "application/csv",
        "text/csv",
        "application/tab-separated-values",
        "text/tab-separated-values",
    }
)


def _is_yaml_content_type(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type in _YAML_TYPES or media_type.endswith("+yaml")


def _csv_delimiter(content_type: str) -> str | None:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type in {"application/tab-separated-values", "text/tab-separated-values"}:
        return "\t"
    if media_type in _CSV_TYPES or media_type.endswith("+csv"):
        return ","
    return None
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")
_DNS_MAX_INFLIGHT = 8
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_MAX_INFLIGHT)


def _bounded_inflate(data: bytes, wbits: int, max_bytes: int) -> tuple[bytes, str | None]:
    """Decompress at most max_bytes+1 output bytes so compressed bombs fail closed."""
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


def _decode_http_body(
    body: bytes, content_encoding: str | None, max_bytes: int
) -> tuple[bytes, str | None]:
    """Decode a single gzip/x-gzip/deflate HTTP response body under a byte cap."""
    if not content_encoding or not body:
        return body, None
    tokens = [token.strip().lower() for token in content_encoding.split(",") if token.strip()]
    if not tokens or tokens == ["identity"]:
        return body, None
    if len(tokens) != 1:
        return b"", "unsupported"
    token = tokens[0]
    if token in {"gzip", "x-gzip"}:
        decoded, error = _bounded_inflate(body, 16 + zlib.MAX_WBITS, max_bytes)
    elif token == "deflate":
        decoded, error = _bounded_inflate(body, zlib.MAX_WBITS, max_bytes)
        if error == "invalid":
            decoded, error = _bounded_inflate(body, -zlib.MAX_WBITS, max_bytes)
    else:
        return b"", "unsupported"
    if error is not None:
        return b"", error
    return decoded, None


_MAX_RESPONSE_HEADER_BYTES = 64 * 1024
_MAX_RESPONSE_HEADER_FIELDS = 100


class _BoundedHeaderFile:
    """File proxy that bounds the HTTP status line + response headers read by http.client."""

    def __init__(self, fp: Any) -> None:
        self._fp = fp
        self._header_bytes = 0
        self._header_fields = 0
        self._state = "status"
        self._informational = False

    def readline(self, *args: Any) -> bytes:
        line = self._fp.readline(*args)
        if self._state == "body":
            return line
        self._header_bytes += len(line)
        if self._header_bytes > _MAX_RESPONSE_HEADER_BYTES:
            raise SafeToolError(
                "response_headers_too_large",
                f"response headers exceed {_MAX_RESPONSE_HEADER_BYTES} bytes",
            )
        if self._state == "status":
            if line in (b"", b"\r\n", b"\n"):
                return line
            self._state = "headers"
            self._header_fields = 0
            parts = line.split(None, 2)
            self._informational = (
                len(parts) >= 2
                and parts[0].startswith(b"HTTP/")
                and parts[1].isdigit()
                and 100 <= int(parts[1]) < 200
            )
            return line
        if line in (b"", b"\r\n", b"\n"):
            if self._informational:
                self._state = "status"
                self._informational = False
            else:
                self._state = "body"
            return line
        self._header_fields += 1
        if self._header_fields > _MAX_RESPONSE_HEADER_FIELDS:
            raise SafeToolError(
                "response_headers_too_large",
                f"response headers exceed {_MAX_RESPONSE_HEADER_FIELDS} fields",
            )
        return line

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fp, name)


class _HeaderCapSocket:
    """Socket proxy returning a _BoundedHeaderFile from makefile()."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock

    def makefile(self, *args: Any, **kwargs: Any) -> _BoundedHeaderFile:
        return _BoundedHeaderFile(self._sock.makefile(*args, **kwargs))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class SafeToolError(RuntimeError):
    """Raised when a SafeToolkit execution fails after the policy check allowed it."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class SafeToolkit:
    """Built-in hardened handlers for ``read_file`` / ``list_dir`` / ``http_get``.

    Usage::

        toolkit = SafeToolkit(guard)
        text = toolkit.read_file("kb/leave_policy.md")
        listing = toolkit.list_dir("kb")
        payload = toolkit.http_get("https://api.example.com/v1/items")

    For custom tool names configured as path/http in the policy, call
    ``toolkit.execute(tool_name, args)``; policy decisions and auditing still go through
    the bound :class:`Guard`.
    """

    def __init__(self, guard: Guard, *, timeout: float = 10.0, user_agent: str | None = None) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
        if user_agent is not None and (not isinstance(user_agent, str) or not user_agent or "\r" in user_agent or "\n" in user_agent):
            raise ValueError("user_agent must be a non-empty single-line string")
        self.guard = guard
        self.timeout = float(timeout)
        self.user_agent = user_agent or "rag-guard"
        self._posix_dir_fd = os.name == "posix" and os.open in os.supports_dir_fd

    # ------------------------------------------------------------------ public API
    def read_file(self, path: str, trace_id: str | None = None) -> str:
        return self.execute("read_file", {"path": path}, trace_id=trace_id)

    def list_dir(self, path: str, trace_id: str | None = None) -> list[str]:
        return self.execute("list_dir", {"path": path}, trace_id=trace_id)

    def http_get(self, url: str, trace_id: str | None = None) -> dict[str, Any]:
        return self.execute("http_get", {"url": url}, trace_id=trace_id)

    def execute(self, tool: str, args: Mapping[str, Any] | None = None, trace_id: str | None = None) -> Any:
        """Policy-check ``tool``, run the built-in handler, and DLP-redact its result."""
        decision = self.guard.enforce_tool_call(tool, args, trace_id=trace_id)
        rule = self.guard.policy.tools[tool]
        yaml_like = False
        csv_delimiter: str | None = None
        try:
            if rule.kind == "path":
                path = decision.sanitized_args.get("path")
                if not isinstance(path, str):
                    raise SafeToolError("invalid_policy", "path argument was not normalized by Guard")
                if rule.path_mode == "file":
                    result: Any = self._read_file(rule, Path(path))
                    suffix = Path(path).suffix.lower()
                    yaml_like = suffix in _YAML_EXTENSIONS
                    if suffix == ".tsv":
                        csv_delimiter = "\t"
                    elif suffix == ".csv":
                        csv_delimiter = ","
                elif rule.path_mode == "dir":
                    result = self._list_dir(rule, Path(path))
                else:
                    raise SafeToolError("unsupported_path_mode", "SafeToolkit supports path_mode 'file' or 'dir'")
            elif rule.kind == "http":
                url = decision.sanitized_args.get("url")
                if not isinstance(url, str):
                    raise SafeToolError("invalid_policy", "url argument was not normalized by Guard")
                result = self._http_get(rule, url)
                content_type = str(result.get("content_type", "")) if isinstance(result, dict) else ""
                yaml_like = isinstance(result, dict) and _is_yaml_content_type(content_type)
                csv_delimiter = _csv_delimiter(content_type) if isinstance(result, dict) else None
            else:
                raise SafeToolError("unsupported_tool_kind", f"SafeToolkit cannot execute policy kind {rule.kind!r}")
        except SafeToolError as exc:
            self.guard.log_event(
                {
                    "event": "tool_execution_error",
                    "trace_id": decision.trace_id,
                    "tool": tool,
                    "code": exc.code,
                    "reason": str(exc),
                }
            )
            raise
        if yaml_like:
            if isinstance(result, str):
                result = self.guard.redact_yaml_like_fields(
                    result, source="tool_result", trace_id=decision.trace_id, tool=tool
                )
            elif isinstance(result, dict) and isinstance(result.get("text"), str):
                result = dict(result)
                result["text"] = self.guard.redact_yaml_like_fields(
                    result["text"], source="tool_result", trace_id=decision.trace_id, tool=tool
                )
        elif csv_delimiter is not None:
            if isinstance(result, str):
                result = self.guard.redact_csv_like_fields(
                    result,
                    delimiter=csv_delimiter,
                    source="tool_result",
                    trace_id=decision.trace_id,
                    tool=tool,
                )
            elif isinstance(result, dict) and isinstance(result.get("text"), str):
                result = dict(result)
                result["text"] = self.guard.redact_csv_like_fields(
                    result["text"],
                    delimiter=csv_delimiter,
                    source="tool_result",
                    trace_id=decision.trace_id,
                    tool=tool,
                )
        return self.guard.sanitize_tool_result(result, tool=tool, trace_id=decision.trace_id)

    # ------------------------------------------------------------------ path helpers
    def _root_for(self, rule: ToolPolicy, resolved: Path) -> tuple[Path, Path]:
        best: tuple[Path, Path] | None = None
        for root in rule.allowed_roots:
            try:
                rel = resolved.relative_to(root)
            except ValueError:
                continue
            if best is None or len(root.parts) > len(best[0].parts):
                best = (root, rel)
        if best is None:
            raise SafeToolError("path_outside_allowed_roots", "path is not beneath any configured allowed root")
        return best

    def _path_open_error(self, exc: OSError, path: Path) -> SafeToolError:
        if exc.errno == errno.ELOOP:
            return SafeToolError("unsafe_path", f"refusing to follow symlink while opening {path.name!r}")
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return SafeToolError("path_not_found", f"path does not exist: {path}")
        if exc.errno in (errno.EACCES, errno.EPERM):
            return SafeToolError("path_unreadable", f"permission denied: {path}")
        return SafeToolError("path_unreadable", f"cannot open path {path}: {exc.strerror or exc}")

    def _open_beneath(self, rule: ToolPolicy, resolved: Path, *, want_dir: bool) -> tuple[contextlib.ExitStack, int]:
        """Open ``resolved`` beneath its allowed root without following symlinks (POSIX)."""
        root, rel = self._root_for(rule, resolved)
        stack = contextlib.ExitStack()
        try:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                root_fd = os.open(root, dir_flags)
            except OSError as exc:
                raise self._path_open_error(exc, root) from exc
            stack.callback(os.close, root_fd)
            current = root_fd
            parts = rel.parts
            if want_dir and not parts:
                return stack, root_fd
            if not parts:
                raise SafeToolError("not_a_file", "a root directory itself is not a file")
            for component in parts[:-1]:
                try:
                    next_fd = os.open(component, dir_flags, dir_fd=current)
                except OSError as exc:
                    raise self._path_open_error(exc, Path(component)) from exc
                stack.callback(os.close, next_fd)
                current = next_fd
            final_flags = dir_flags if want_dir else file_flags
            try:
                final_fd = os.open(parts[-1], final_flags, dir_fd=current)
            except OSError as exc:
                raise self._path_open_error(exc, Path(parts[-1])) from exc
            stack.callback(os.close, final_fd)
            return stack, final_fd
        except BaseException:
            stack.close()
            raise

    def _read_file(self, rule: ToolPolicy, resolved: Path) -> str:
        if self._posix_dir_fd:
            stack, fd = self._open_beneath(rule, resolved, want_dir=False)
            with stack:
                return self._read_fd(rule, fd, resolved)
        return self._read_file_fallback(rule, resolved)

    def _read_fd(self, rule: ToolPolicy, fd: int, resolved: Path) -> str:
        try:
            info = os.fstat(fd)
        except OSError as exc:
            raise SafeToolError("path_unreadable", f"cannot stat opened file: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise SafeToolError("not_a_file", f"not a regular file: {resolved}")
        if info.st_size > rule.max_bytes:
            raise SafeToolError("file_too_large", f"file size {info.st_size} exceeds max_bytes={rule.max_bytes}")
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                chunk = os.read(fd, min(65_536, rule.max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > rule.max_bytes:
                    raise SafeToolError("file_too_large", f"file grew beyond max_bytes={rule.max_bytes} while reading")
        except OSError as exc:
            raise SafeToolError("path_unreadable", f"cannot read file: {exc}") from exc
        try:
            return b"".join(chunks).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise SafeToolError("file_not_utf8", f"file is not valid UTF-8: {exc}") from exc

    def _read_file_fallback(self, rule: ToolPolicy, resolved: Path) -> str:
        # Non-POSIX fallback (e.g. Windows): no dir_fd/O_NOFOLLOW; re-check after open.
        self._root_for(rule, resolved)
        try:
            fd = os.open(resolved, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))
        except OSError as exc:
            raise self._path_open_error(exc, resolved) from exc
        try:
            try:
                if resolved.resolve(strict=True) != resolved:
                    raise SafeToolError("unsafe_path", "path changed after policy check")
            except OSError as exc:
                raise SafeToolError("path_not_found", f"path disappeared: {resolved}") from exc
            return self._read_fd(rule, fd, resolved)
        finally:
            os.close(fd)

    def _list_dir(self, rule: ToolPolicy, resolved: Path) -> list[str]:
        if self._posix_dir_fd:
            stack, fd = self._open_beneath(rule, resolved, want_dir=True)
            with stack:
                try:
                    entries = os.listdir(fd)
                except OSError as exc:
                    raise SafeToolError("path_unreadable", f"cannot list directory: {exc}") from exc
        else:
            self._root_for(rule, resolved)
            try:
                with os.scandir(resolved) as iterator:
                    entries = [entry.name for entry in iterator]
            except OSError as exc:
                raise self._path_open_error(exc, resolved) from exc
        if len(entries) > rule.max_entries:
            raise SafeToolError("too_many_entries", f"directory has more than max_entries={rule.max_entries} entries")
        return sorted(entries)

    # ------------------------------------------------------------------ HTTP helpers
    def _http_get(self, rule: ToolPolicy, url: str) -> dict[str, Any]:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower().rstrip(".")
        if scheme not in {"http", "https"} or not host:
            raise SafeToolError("invalid_url", "SafeToolkit only supports http/https URLs with a host")
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
        # ``timeout`` is a total request deadline including DNS resolution, not a per-recv
        # timeout: neither a slow resolver nor a slow-drip server can keep a request alive
        # past the budget.
        deadline = time.monotonic() + self.timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout(f"request timed out after {self.timeout:g}s")
            return left

        family, socktype, proto, sockaddr = self._resolve_validated(
            rule, host, port, deadline=deadline
        )
        target = parts.path or "/"
        if parts.query:
            target = f"{target}?{parts.query}"
        host_header = f"[{host}]" if ":" in host else host
        if parts.port is not None:
            host_header = f"{host_header}:{parts.port}"
        request = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {self.user_agent}\r\n"
            "Accept: application/json, text/*;q=0.9, application/xml;q=0.8\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")

        raw_sock: socket.socket | None = None
        sock: socket.socket | None = None
        response: http.client.HTTPResponse | None = None
        expired = threading.Event()
        timer: threading.Timer | None = None

        def expire_request() -> None:
            expired.set()
            if raw_sock is not None:
                with contextlib.suppress(OSError):
                    raw_sock.shutdown(socket.SHUT_RDWR)
                with contextlib.suppress(OSError):
                    raw_sock.close()

        try:
            raw_sock = socket.socket(family, socktype, proto)
            timer = threading.Timer(max(0.0, deadline - time.monotonic()), expire_request)
            timer.daemon = True
            timer.start()
            raw_sock.settimeout(remaining())
            raw_sock.connect(sockaddr)
            sock = raw_sock
            if scheme == "https":
                context = ssl.create_default_context()
                sock.settimeout(remaining())
                sock = context.wrap_socket(raw_sock, server_hostname=host)
            sock.settimeout(remaining())
            sock.sendall(request)
            response = http.client.HTTPResponse(_HeaderCapSocket(sock), method="GET")
            sock.settimeout(remaining())
            response.begin()
            status = response.status
            headers = _select_headers(response.getheaders())
            content_type_header = response.getheader("content-type") or ""
            content_encoding_header = response.getheader("content-encoding") or ""
            content_type = content_type_header.split(";", 1)[0].strip().lower()
            charset_match = _CHARSET_RE.search(content_type_header)
            charset = charset_match.group(1) if charset_match else "utf-8"
            chunks: list[bytes] = []
            total = 0
            limit = rule.max_response_bytes + 1
            while total < limit:
                if expired.is_set():
                    raise socket.timeout(f"request timed out after {self.timeout:g}s")
                sock.settimeout(remaining())
                chunk = response.read1(min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            body = b"".join(chunks)
            if expired.is_set():
                raise socket.timeout(f"request timed out after {self.timeout:g}s")
        except SafeToolError:
            raise
        except socket.timeout as exc:
            raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s") from exc
        except ssl.SSLError as exc:
            if expired.is_set():
                raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s") from exc
            raise SafeToolError("tls_error", f"TLS verification/connection failed: {exc}") from exc
        except (http.client.HTTPException, ValueError) as exc:
            if expired.is_set():
                raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s") from exc
            raise SafeToolError("invalid_http_response", f"malformed HTTP response: {exc}") from exc
        except OSError as exc:
            if expired.is_set():
                raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s") from exc
            raise SafeToolError("http_request_failed", f"HTTP request failed: {exc}") from exc
        finally:
            if timer is not None:
                timer.cancel()
            if response is not None:
                with contextlib.suppress(Exception):
                    response.close()
            if sock is not None:
                with contextlib.suppress(Exception):
                    sock.close()
            if raw_sock is not None and raw_sock is not sock:
                with contextlib.suppress(Exception):
                    raw_sock.close()

        if len(body) > rule.max_response_bytes:
            raise SafeToolError(
                "response_too_large",
                f"response body exceeds max_response_bytes={rule.max_response_bytes}",
            )
        if content_encoding_header:
            decoded_body, decode_error = _decode_http_body(
                body, content_encoding_header, rule.max_response_bytes
            )
            if decode_error == "unsupported":
                raise SafeToolError(
                    "unsupported_content_encoding",
                    f"response Content-Encoding {content_encoding_header!r} is not supported",
                )
            if decode_error == "too_large":
                raise SafeToolError(
                    "response_too_large",
                    f"response body exceeds max_response_bytes={rule.max_response_bytes} after decompression",
                )
            if decode_error is not None:
                raise SafeToolError(
                    "invalid_response_encoding",
                    f"response body could not be decoded with Content-Encoding {content_encoding_header!r}",
                )
            body = decoded_body
        textual = (
            not content_type
            or content_type.startswith("text/")
            or content_type in _JSON_TYPES
            or content_type in _YAML_TYPES
            or content_type in _CSV_TYPES
            or content_type in _TEXT_TYPES
            or content_type.endswith("+json")
            or content_type.endswith("+yaml")
            or content_type.endswith("+csv")
            or content_type.endswith("+xml")
        )
        if not textual:
            raise SafeToolError("unsupported_content_type", f"response content-type {content_type!r} is not textual/JSON")
        try:
            text = body.decode(charset, errors="strict")
        except (LookupError, UnicodeDecodeError) as exc:
            raise SafeToolError("invalid_response_encoding", f"response body is not valid {charset}: {exc}") from exc
        payload: dict[str, Any] = {
            "status": status,
            "headers": headers,
            "content_type": content_type or "text/plain",
        }
        if content_type in _JSON_TYPES or content_type.endswith("+json"):
            try:
                payload["json"] = json.loads(text)
            except json.JSONDecodeError as exc:
                raise SafeToolError("invalid_json_response", f"response declared JSON but did not parse: {exc}") from exc
        else:
            payload["text"] = text
        return payload

    def _getaddrinfo_with_deadline(self, host: str, port: int, deadline: float | None) -> list[Any]:
        """Run blocking getaddrinfo in a bounded daemon worker and wait within deadline."""
        slots = _DNS_SLOTS
        wait_for = self.timeout if deadline is None else max(0.0, deadline - time.monotonic())
        if wait_for <= 0:
            raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s")
        if not slots.acquire(timeout=wait_for):
            raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s")
        remaining_wait = self.timeout if deadline is None else deadline - time.monotonic()
        if remaining_wait <= 0:
            slots.release()
            raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s")
        done = threading.Event()
        outcome: list[list[Any]] = []
        failure: list[BaseException] = []

        def resolve() -> None:
            try:
                outcome.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
            except BaseException as exc:  # surfaced in the waiting caller
                failure.append(exc)
            finally:
                slots.release()
                done.set()

        worker = threading.Thread(target=resolve, name="rag-guard-dns", daemon=True)
        try:
            worker.start()
        except RuntimeError as exc:
            slots.release()
            raise SafeToolError(
                "dns_resolution_failed", f"cannot start DNS resolver thread: {exc}"
            ) from exc
        if not done.wait(remaining_wait):
            raise SafeToolError("http_timeout", f"request timed out after {self.timeout:g}s")
        if failure:
            exc = failure[0]
            if isinstance(exc, socket.gaierror):
                raise SafeToolError("dns_resolution_failed", f"cannot resolve host {host!r}: {exc}") from exc
            if isinstance(exc, Exception):
                raise SafeToolError("dns_resolution_failed", f"cannot resolve host {host!r}: {exc}") from exc
            raise exc
        return outcome[0] if outcome else []

    def _resolve_validated(
        self, rule: ToolPolicy, host: str, port: int, *, deadline: float | None = None
    ) -> tuple[int, int, int, tuple]:
        infos = self._getaddrinfo_with_deadline(host, port, deadline)
        candidates: list[tuple[int, int, int, tuple]] = []
        for family, socktype, proto, _canonname, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            address = sockaddr[0]
            if isinstance(address, bytes):
                address = address.decode("ascii", "ignore")
            address = str(address).split("%", 1)[0]
            try:
                ip = ipaddress.ip_address(address)
            except ValueError as exc:
                raise SafeToolError("dns_resolution_failed", f"host {host!r} returned an invalid address") from exc
            if not rule.allow_private_ips and not _is_public_address(ip):
                raise SafeToolError(
                    "private_address_blocked",
                    f"host {host!r} resolves to non-public address {address}; set allow_private_ips=true only for trusted internal targets",
                )
            candidates.append((family, socktype, proto, sockaddr))
        if not candidates:
            raise SafeToolError("dns_resolution_failed", f"host {host!r} returned no IPv4/IPv6 address")
        return candidates[0]


def _is_public_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return bool(ip.is_global)


def _select_headers(headers: list[tuple[str, str]]) -> dict[str, str]:
    selected: dict[str, str] = {}
    for key, value in headers:
        lowered = key.lower()
        if lowered in _SAFE_RESPONSE_HEADERS and lowered not in selected:
            selected[lowered] = value[:1024]
    return selected