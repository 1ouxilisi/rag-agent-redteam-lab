"""Third-party SIEM / log-pipeline forwarding for rag-guard (1.12.0).

Reads the JSON Lines audit trail produced by ``AuditLogger`` incrementally
(offset + file identity checkpoint, rotation/truncation aware) and forwards
events in common SIEM formats over pluggable transports:

* Formats: CEF, LEEF 2.0, RFC 5424 syslog, JSON Lines.
* Transports: HTTP webhook (NDJSON / JSON array / Splunk HEC), syslog
  UDP/TCP, callback and in-memory (tests / dry-run).
* Delivery: at-least-once.  The checkpoint only advances after the transport
  accepts a batch, so a failed batch is retried on the next run; receivers can
  deduplicate on the audit ``seq`` field when hash chaining is enabled.

Zero runtime dependencies (stdlib ``urllib`` / ``socket`` / ``json``).
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__

SIEM_FORMATS = ("cef", "leef", "syslog", "json")
_HIGH_SEVERITY = {
    "block",
    "blocked",
    "deny",
    "denied",
    "reject",
    "rejected",
    "error",
    "fail",
    "failed",
    "failure",
    "drop",
    "dropped",
}
_CEF_MAX_HEADER = 1023


class SIEMError(RuntimeError):
    """Raised when a transport rejects a batch or state cannot be read."""


def _clean(value: Any, limit: int = 256) -> str:
    text = "" if value is None else str(value)
    text = "".join(ch if ch.isprintable() and ch not in "\r\n" else " " for ch in text)
    return text[:limit]


def _event_name(event: Mapping[str, Any]) -> str:
    return _clean(event.get("event", "audit"), 80) or "audit"


def _decision(event: Mapping[str, Any]) -> str:
    return _clean(event.get("decision", event.get("outcome", "")), 40)


def _severity(event: Mapping[str, Any]) -> int:
    return 8 if _decision(event).lower() in _HIGH_SEVERITY else 3


def _epoch_ms(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _cef_header(value: Any) -> str:
    return _clean(value, _CEF_MAX_HEADER).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(value: Any) -> str:
    return _clean(value, 1024).replace("\\", "\\\\").replace("=", "\\=")


def format_cef(
    event: Mapping[str, Any],
    *,
    vendor: str = "RAGGuard",
    product: str = "rag-guard",
    version: str = __version__,
) -> str:
    """Render one audit event as an ArcSight Common Event Format line."""
    name = _event_name(event)
    decision = _decision(event)
    code = _clean(event.get("code", ""), 80)
    signature = code or name
    ext: list[str] = []
    epoch_ms = _epoch_ms(event.get("ts"))
    if epoch_ms is not None:
        ext.append(f"rt={epoch_ms}")
    user = event.get("user") or event.get("subject")
    if user:
        ext.append(f"suser={_cef_ext(user)}")
    ext.extend(
        [
            "cs1Label=event",
            f"cs1={_cef_ext(name)}",
            "cs2Label=decision",
            f"cs2={_cef_ext(decision)}",
        ]
    )
    if code:
        ext.append("cs3Label=code")
        ext.append(f"cs3={_cef_ext(code)}")
    if event.get("tool"):
        ext.append("cs4Label=tool")
        ext.append(f"cs4={_cef_ext(event.get('tool'))}")
    if event.get("trace_id"):
        ext.append("cs5Label=trace_id")
        ext.append(f"cs5={_cef_ext(event.get('trace_id'))}")
    if event.get("path"):
        ext.append("cs6Label=path")
        ext.append(f"cs6={_cef_ext(event.get('path'))}")
    if event.get("seq") is not None:
        ext.append("cn1Label=seq")
        ext.append(f"cn1={_cef_ext(event.get('seq'))}")
    reason = event.get("reason") or event.get("message")
    if reason:
        ext.append(f"msg={_cef_ext(reason)}")
    header = "|".join(
        [
            "CEF:0",
            _cef_header(vendor),
            _cef_header(product),
            _cef_header(version),
            _cef_header(signature),
            _cef_header(name),
            str(_severity(event)),
        ]
    )
    return f"{header}|{' '.join(ext)}"


def _leef_value(value: Any) -> str:
    return _clean(value, 1024).replace("\\", "\\\\").replace("^", "\\^").replace("=", "\\=")


def format_leef(
    event: Mapping[str, Any],
    *,
    vendor: str = "RAGGuard",
    product: str = "rag-guard",
    version: str = __version__,
) -> str:
    """Render one audit event as a LEEF 2.0 line (``^`` delimiter)."""
    attrs: list[str] = []
    for key in ("ts", "event", "decision", "outcome", "code", "tool", "trace_id", "path", "seq"):
        value = event.get(key)
        if value not in (None, ""):
            attrs.append(f"{key}={_leef_value(value)}")
    if event.get("user") or event.get("subject"):
        attrs.append(f"user={_leef_value(event.get('user') or event.get('subject'))}")
    name = _leef_value(_event_name(event))
    return f"LEEF:2.0|{_leef_value(vendor)}|{_leef_value(product)}|{_leef_value(version)}|{name}|^|{'^'.join(attrs)}"


def _sd_escape(value: Any) -> str:
    return _clean(value, 256).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_syslog(
    event: Mapping[str, Any],
    *,
    hostname: str = "localhost",
    app_name: str = "rag-guard",
) -> str:
    """Render one audit event as an RFC 5424 syslog message (local0 facility)."""
    high = _severity(event) == 8
    priority = 16 * 8 + (4 if high else 6)  # local0.warning / local0.info
    epoch_ms = _epoch_ms(event.get("ts"))
    timestamp = "-"
    if epoch_ms is not None:
        timestamp = datetime.fromtimestamp(epoch_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    sd = (
        f'[rag-guard@32473 event="{_sd_escape(_event_name(event))}" '
        f'decision="{_sd_escape(_decision(event))}" '
        f'code="{_sd_escape(event.get("code", ""))}"]'
    )
    msg = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    return f"<{priority}>1 {timestamp} {_clean(hostname, 255) or '-'} {_clean(app_name, 48) or '-'} - - {sd} {msg}"


def format_json(event: Mapping[str, Any]) -> str:
    return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


def format_event(
    event: Mapping[str, Any],
    fmt: str,
    *,
    vendor: str = "RAGGuard",
    product: str = "rag-guard",
    version: str = __version__,
    hostname: str = "localhost",
) -> str:
    if fmt == "cef":
        return format_cef(event, vendor=vendor, product=product, version=version)
    if fmt == "leef":
        return format_leef(event, vendor=vendor, product=product, version=version)
    if fmt == "syslog":
        return format_syslog(event, hostname=hostname)
    if fmt in {"json", "jsonl"}:
        return format_json(event)
    raise ValueError(f"unsupported SIEM format: {fmt!r}")


class MemoryTransport:
    """Collect batches in memory (tests, dry runs)."""

    def __init__(self) -> None:
        self.batches: list[list[str]] = []

    def send(self, batch: Sequence[str]) -> int:
        self.batches.append(list(batch))
        return len(batch)


class CallbackTransport:
    """Call an arbitrary ``fn(batch) -> int | None`` for each batch."""

    def __init__(self, fn: Callable[[Sequence[str]], Any]) -> None:
        if not callable(fn):
            raise ValueError("fn must be callable")
        self.fn = fn

    def send(self, batch: Sequence[str]) -> int:
        result = self.fn(batch)
        return len(batch) if result is None else int(result)


class HTTPTransport:
    """POST formatted batches to a webhook, NDJSON collector or Splunk HEC."""

    MODES = ("ndjson", "json_array", "splunk_hec")

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float = 5.0,
        mode: str = "ndjson",
    ) -> None:
        if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of {self.MODES}")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        self.url = url
        self.timeout = float(timeout)
        self.mode = mode
        cleaned: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not key or any(ch in key for ch in "\r\n:"):
                raise ValueError("invalid HTTP header name")
            if not isinstance(value, str) or any(ch in value for ch in "\r\n"):
                raise ValueError("invalid HTTP header value")
            cleaned[key] = value
        self.headers = cleaned

    def _body(self, batch: Sequence[str]) -> tuple[bytes, str]:
        if self.mode == "ndjson":
            return ("\n".join(batch) + "\n").encode("utf-8"), "application/x-ndjson; charset=utf-8"
        if self.mode == "json_array":
            return json.dumps(list(batch), ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"
        lines = [json.dumps({"event": line}, ensure_ascii=False) for line in batch]
        return ("\n".join(lines) + "\n").encode("utf-8"), "application/json; charset=utf-8"

    def send(self, batch: Sequence[str]) -> int:
        if not batch:
            return 0
        body, content_type = self._body(batch)
        headers = {"Content-Type": content_type, "User-Agent": f"rag-guard-siem/{__version__}"}
        headers.update(self.headers)
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                status = getattr(response, "status", 200)
                with contextlib.suppress(Exception):
                    response.read(65536)
        except urllib.error.HTTPError as exc:
            raise SIEMError(f"http_status_{exc.code}") from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise SIEMError("http_unreachable") from exc
        if not 200 <= int(status) < 300:
            raise SIEMError(f"http_status_{status}")
        return len(batch)


class SyslogTransport:
    """Send RFC 5424 messages over UDP or newline-framed TCP."""

    def __init__(
        self,
        host: str,
        port: int = 514,
        *,
        protocol: str = "udp",
        timeout: float = 2.0,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be in 1..65535")
        if protocol not in {"udp", "tcp"}:
            raise ValueError("protocol must be 'udp' or 'tcp'")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        self.host = host
        self.port = port
        self.protocol = protocol
        self.timeout = float(timeout)

    def send(self, batch: Sequence[str]) -> int:
        if not batch:
            return 0
        try:
            if self.protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    for message in batch:
                        sock.sendto(message.encode("utf-8"), (self.host, self.port))
            else:
                with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                    sock.settimeout(self.timeout)
                    for message in batch:
                        sock.sendall(message.encode("utf-8") + b"\n")
        except OSError as exc:
            raise SIEMError("syslog_send_failed") from exc
        return len(batch)


class SiemForwarder:
    """Incrementally forward audit JSONL events to a SIEM transport."""

    def __init__(
        self,
        audit_log: str | Path,
        *,
        transport: Any,
        fmt: str = "cef",
        checkpoint: str | Path | None = None,
        batch_size: int = 100,
        max_events: int = 0,
        retries: int = 0,
        retry_backoff: float = 0.0,
        sleep: Callable[[float], None] = time.sleep,
        version: str = __version__,
        hostname: str = "localhost",
        clock: Callable[[], float] = time.time,
    ) -> None:
        if fmt not in SIEM_FORMATS:
            raise ValueError(f"fmt must be one of {SIEM_FORMATS}")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 0:
            raise ValueError("max_events must be a non-negative integer")
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise ValueError("retries must be a non-negative integer")
        if isinstance(retry_backoff, bool) or not isinstance(retry_backoff, (int, float)) or retry_backoff < 0:
            raise ValueError("retry_backoff must be a non-negative number")
        self.audit_log = Path(audit_log)
        self.transport = transport
        self.fmt = fmt
        self.checkpoint = Path(checkpoint) if checkpoint is not None else None
        self.batch_size = batch_size
        self.max_events = max_events
        self.retries = retries
        self.retry_backoff = float(retry_backoff)
        self.sleep = sleep
        self.version = version
        self.hostname = hostname
        self.clock = clock
        self._memory_offset = 0
        self._memory_identity: tuple[int, int] | None = None

    # -- checkpoint ---------------------------------------------------------
    def _load_checkpoint(self) -> dict[str, Any]:
        if self.checkpoint is None:
            return {"offset": self._memory_offset, "inode": None, "device": None}
        if not self.checkpoint.exists():
            return {"offset": 0, "inode": None, "device": None}
        try:
            data = json.loads(self.checkpoint.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SIEMError("checkpoint_invalid") from exc
        if not isinstance(data, dict) or not isinstance(data.get("offset"), int) or data["offset"] < 0:
            raise SIEMError("checkpoint_invalid")
        return data

    def _save_checkpoint(self, data: Mapping[str, Any]) -> None:
        if self.checkpoint is None:
            self._memory_offset = int(data["offset"])
            self._memory_identity = (int(data.get("inode", 0)), int(data.get("device", 0)))
            return
        parent_existed = self.checkpoint.parent.exists()
        self.checkpoint.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not parent_existed and hasattr(os, "chmod"):
            with contextlib.suppress(OSError):
                os.chmod(self.checkpoint.parent, 0o700)
        temp = self.checkpoint.with_name(self.checkpoint.name + f".tmp.{os.getpid()}")
        fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(data), handle, ensure_ascii=False, sort_keys=True)
        os.replace(temp, self.checkpoint)

    def reset_checkpoint(self) -> None:
        self._memory_offset = 0
        self._memory_identity = None
        if self.checkpoint is not None and self.checkpoint.exists():
            self.checkpoint.unlink()

    # -- forwarding ---------------------------------------------------------
    def _send_with_retry(self, batch: Sequence[str]) -> None:
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                self.transport.send(batch)
                return
            except (SIEMError, OSError) as exc:
                last_error = exc
                if attempt < self.retries and self.retry_backoff > 0:
                    self.sleep(self.retry_backoff * (2**attempt))
        raise SIEMError(str(last_error) if isinstance(last_error, SIEMError) else "transport_error")

    def forward_once(self) -> dict[str, Any]:
        if not self.audit_log.exists():
            return {
                "ok": True,
                "missing": True,
                "read": 0,
                "sent": 0,
                "invalid": 0,
                "batches": 0,
                "offset": int(self._load_checkpoint()["offset"]),
            }
        checkpoint = self._load_checkpoint()
        offset = int(checkpoint.get("offset", 0))
        try:
            st = self.audit_log.stat()
        except OSError as exc:
            raise SIEMError("audit_log_unreadable") from exc
        identity = (int(st.st_dev), int(st.st_ino))
        stored_identity = (int(checkpoint.get("device") or 0), int(checkpoint.get("inode") or 0))
        if stored_identity != (0, 0) and identity != stored_identity:
            offset = 0  # rotated to a new file
        elif st.st_size < offset:
            offset = 0  # truncated in place
        with self.audit_log.open("rb") as handle:
            handle.seek(offset)
            raw = handle.read()
        if not raw:
            return {"ok": True, "read": 0, "sent": 0, "invalid": 0, "batches": 0, "offset": offset}
        pieces = raw.split(b"\n")
        complete, trailing = pieces[:-1], pieces[-1]
        selected = complete[: self.max_events] if self.max_events else complete
        consumed = sum(len(line) + 1 for line in selected)
        new_offset = offset + consumed
        formatted: list[str] = []
        invalid = 0
        for line in selected:
            if not line.strip():
                invalid += 1
                continue
            try:
                record = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                invalid += 1
                continue
            if not isinstance(record, dict):
                invalid += 1
                continue
            try:
                formatted.append(
                    format_event(
                        record,
                        self.fmt,
                        version=self.version,
                        hostname=self.hostname,
                    )
                )
            except (TypeError, ValueError):
                invalid += 1
        batches = 0
        sent = 0
        try:
            for start in range(0, len(formatted), self.batch_size):
                batch = formatted[start : start + self.batch_size]
                self._send_with_retry(batch)
                batches += 1
                sent += len(batch)
        except SIEMError as exc:
            return {
                "ok": False,
                "error": str(exc),
                "read": len(selected),
                "sent": sent,
                "invalid": invalid,
                "batches": batches,
                "offset": offset,
            }
        self._save_checkpoint(
            {
                "audit_log": str(self.audit_log),
                "offset": new_offset,
                "inode": identity[1],
                "device": identity[0],
                "updated_at": self.clock(),
            }
        )
        remaining = len(complete) > len(selected) or bool(trailing)
        return {
            "ok": True,
            "read": len(selected),
            "sent": sent,
            "invalid": invalid,
            "batches": batches,
            "offset": new_offset,
            "remaining": remaining,
        }