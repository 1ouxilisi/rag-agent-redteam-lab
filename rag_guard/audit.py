"""Thread-safe, rotation-aware JSONL audit logging for rag-guard.

Besides append-only writing, this module provides optional tamper-evident hash
chaining (``AuditLogger(hash_chain=True)``) plus read/verify/export helpers used
by ``rag-guard audit export`` and ``rag-guard audit verify``. Every helper works
on the standard library only and refuses to follow symlinks or read non-regular
files.
"""

from __future__ import annotations

import contextlib
import csv
import errno
import hashlib
import io
import json
import os
import re
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

try:  # POSIX advisory lock for multi-worker rotation; unavailable on Windows.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

AUDIT_GENESIS_HASH = "0" * 64
_CHAIN_FIELDS = ("seq", "prev_hash", "hash")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
AUDIT_CSV_COLUMNS = (
    "ts",
    "seq",
    "event",
    "decision",
    "outcome",
    "action",
    "trace_id",
    "tool",
    "source",
    "count",
    "rules",
    "hash",
    "prev_hash",
)


class AuditLogError(ValueError):
    """An audit file is missing/corrupt/unsafe to read or export."""


def _open_owner_only(path: Path, flags: int, mode: str):
    """Open a POSIX owner-only regular file (0600), refusing symlinks/non-regular paths."""
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        # Avoid blocking forever if the path was swapped for a FIFO before fstat().
        flags |= os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, f"audit path is not a regular file: {path}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode)
    except Exception:
        os.close(fd)
        raise


def _open_audit_read(path: Path):
    """Open an existing audit file read-only without following symlinks or blocking on FIFOs."""
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise AuditLogError(f"audit path is not a regular file: {path}")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _require_regular_audit_file(path: Path) -> None:
    info = _lstat_or_none(path)
    if info is None:
        raise AuditLogError(f"audit file missing: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise AuditLogError(f"audit path is not a regular file: {path}")


def list_audit_files(path: str | Path, *, include_rotated: bool = True) -> list[Path]:
    """Return audit files oldest -> newest (``.N`` backups then the current file).

    Rotated backups are matched as ``<name>.<positive integer>``; higher numbers are
    older because ``AuditLogger`` shifts ``.1 -> .2`` on rotation. Symlinks, FIFOs,
    devices and directories raise ``AuditLogError`` instead of being read or skipped.
    """
    current = Path(path)
    files: list[Path] = []
    if include_rotated:
        parent = current.parent
        prefix = current.name + "."
        candidates: list[tuple[int, Path]] = []
        try:
            names = [entry.name for entry in os.scandir(parent)]
        except (FileNotFoundError, NotADirectoryError):
            names = []
        for name in names:
            if not name.startswith(prefix):
                continue
            suffix = name[len(prefix) :]
            if suffix.isdigit():
                candidates.append((int(suffix), parent / name))
        candidates.sort(key=lambda item: (-item[0], item[1].name))
        for _, candidate in candidates:
            _require_regular_audit_file(candidate)
            files.append(candidate)
    if _lstat_or_none(current) is not None:
        _require_regular_audit_file(current)
        files.append(current)
    return files


def _iter_audit_lines(file_path: Path) -> Iterator[tuple[int, bytes]]:
    with _open_audit_read(file_path) as handle:
        for line_no, raw in enumerate(handle, 1):
            yield line_no, raw


def _record_digest(record: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of a record without its ``hash`` field."""
    payload = {key: value for key, value in record.items() if key != "hash"}
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8", errors="backslashreplace")).hexdigest()


def _try_chained_record(raw: bytes) -> dict[str, Any] | None:
    if not raw.strip():
        return None
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(record, dict):
        return None
    seq = record.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return None
    if not isinstance(record.get("hash"), str) or not isinstance(record.get("prev_hash"), str):
        return None
    return record


def _last_chained_record_in_file(path: Path) -> dict[str, Any] | None:
    with _open_audit_read(path) as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if size <= 0:
            return None
        window = 65536
        while True:
            start = max(0, size - window)
            handle.seek(start)
            data = handle.read(size - start)
            lines = data.split(b"\n")
            if start > 0:
                lines = lines[1:]  # first line may be truncated by the window boundary
            for raw in reversed(lines):
                record = _try_chained_record(raw)
                if record is not None:
                    return record
            if start == 0:
                return None
            window *= 4


class AuditLogger:
    """Append structured events as JSON Lines.

    A ``None`` path makes the logger a no-op, which is useful for embedded usage and tests.
    ``failure_policy="drop"`` keeps audit filesystem or serialization failures from turning a
    handled request or denied tool call into a 500; dropped events are counted and optionally
    reported through ``on_error``. Events containing lone surrogates are written with escaped
    surrogate sequences instead of failing the write. Use ``failure_policy="raise"`` for strict
    compliance deployments.

    ``hash_chain=True`` makes every record tamper-evident: each line carries ``seq`` (1-based,
    contiguous), ``prev_hash`` (the previous record's ``hash``; genesis is 64 zeros) and
    ``hash`` (SHA-256 over the canonical JSON of the record without ``hash``). Those three
    field names are reserved while chaining is enabled. The chain survives rotation, logger
    restarts and multiple ``AuditLogger`` instances sharing one file (each write re-syncs from
    the tail when another writer appended since the last write). Truncating the very last
    record cannot be detected without an external anchor; persist ``last_hash``/``last_seq``
    from ``verify_audit_chain`` elsewhere if that matters.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_bytes: int | None = 10_000_000,
        backup_count: int = 3,
        failure_policy: str = "drop",
        on_error: Callable[[Exception], None] | None = None,
        hash_chain: bool = False,
    ) -> None:
        if failure_policy not in {"drop", "raise"}:
            raise ValueError("failure_policy must be 'drop' or 'raise'")
        if max_bytes is not None and (
            isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0
        ):
            raise ValueError("max_bytes must be a positive integer or None")
        if isinstance(backup_count, bool) or not isinstance(backup_count, int) or backup_count < 0:
            raise ValueError("backup_count must be a non-negative integer")
        if not isinstance(hash_chain, bool):
            raise ValueError("hash_chain must be a boolean")
        self.path = Path(path) if path is not None else None
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.failure_policy = failure_policy
        self.on_error = on_error
        self.hash_chain = hash_chain
        self._lock = threading.Lock()
        self.dropped_events = 0
        self.last_error: str | None = None
        self._chain_seq = 0
        self._chain_prev = AUDIT_GENESIS_HASH
        self._expected_size: int | None = None
        if self.path is not None:
            parent_existed = self.path.parent.exists()
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not parent_existed and hasattr(os, "chmod"):
                with contextlib.suppress(OSError):
                    os.chmod(self.path.parent, 0o700)
            if hash_chain:
                self._load_chain_tail()

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def _load_chain_tail(self) -> None:
        self._chain_seq = 0
        self._chain_prev = AUDIT_GENESIS_HASH
        self._expected_size = None
        if self.path is None:
            return
        try:
            files = list_audit_files(self.path)
        except (AuditLogError, OSError):
            files = []
        for file_path in reversed(files):
            try:
                record = _last_chained_record_in_file(file_path)
            except (AuditLogError, OSError):
                record = None
            if record is not None:
                self._chain_seq = record["seq"]
                self._chain_prev = record["hash"]
                break
        try:
            self._expected_size = os.lstat(self.path).st_size
        except OSError:
            self._expected_size = None

    def _sync_chain_tail_locked(self) -> None:
        try:
            size = os.lstat(self.path).st_size  # type: ignore[union-attr]
        except OSError:
            size = None
        if size != self._expected_size:
            self._load_chain_tail()

    def log(self, event: Mapping[str, Any]) -> None:
        if self.path is None:
            return
        try:
            payload = dict(event)
            payload.setdefault(
                "ts",
                datetime.now(timezone.utc)
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
            )
            if not self.hash_chain:
                line = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":")) + "\n"
                encoded = line.encode("utf-8", errors="backslashreplace")
                with self._lock:
                    with self._cross_process_lock():
                        self._write_locked(encoded)
                return
            with self._lock:
                with self._cross_process_lock():
                    self._sync_chain_tail_locked()
                    seq = self._chain_seq + 1
                    payload["seq"] = seq
                    payload["prev_hash"] = self._chain_prev
                    payload["hash"] = _record_digest(payload)
                    line = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":")) + "\n"
                    encoded = line.encode("utf-8", errors="backslashreplace")
                    self._write_locked(encoded)
                    self._chain_seq = seq
                    self._chain_prev = payload["hash"]
                    try:
                        self._expected_size = os.lstat(self.path).st_size
                    except OSError:
                        self._expected_size = None
        except (OSError, TypeError, ValueError, RecursionError) as exc:
            if self.failure_policy == "raise":
                raise
            with self._lock:
                self.dropped_events += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
            if self.on_error is not None:
                try:
                    self.on_error(exc)
                except Exception:
                    pass

    def _write_locked(self, encoded: bytes) -> None:
        if self.path is None:
            return
        if self.max_bytes is not None:
            try:
                current = os.lstat(self.path)
            except FileNotFoundError:
                current_size = 0
            except OSError:
                current_size = 0
            else:
                if not stat.S_ISREG(current.st_mode):
                    raise OSError(errno.EINVAL, f"audit path is not a regular file: {self.path}")
                current_size = current.st_size
            if current_size > 0 and current_size + len(encoded) > self.max_bytes:
                self._rotate_locked()
        with _open_owner_only(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, "ab") as handle:
            handle.write(encoded)

    def _rotate_locked(self) -> None:
        if self.path is None:
            return
        if self.backup_count == 0:
            self.path.unlink(missing_ok=True)
            return
        for index in range(self.backup_count - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{index}")
            target = self.path.with_name(f"{self.path.name}.{index + 1}")
            if source.exists():
                os.replace(source, target)
        os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))

    @contextlib.contextmanager
    def _cross_process_lock(self) -> Iterator[None]:
        handle = None
        if fcntl is not None and self.path is not None:
            try:
                handle = _open_owner_only(
                    self.path.with_name(f"{self.path.name}.lock"), os.O_RDWR | os.O_CREAT, "a+b"
                )
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except OSError:
                if handle is not None:
                    handle.close()
                handle = None
        try:
            yield
        finally:
            if handle is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                handle.close()


def read_audit_events(
    path: str | Path,
    *,
    include_rotated: bool = True,
    strict: bool = True,
) -> list[dict[str, Any]]:
    """Read audit events in chronological order (rotated backups first, current file last).

    With ``strict=True`` (default) any invalid UTF-8 line, malformed JSON line or non-object
    record raises ``AuditLogError`` naming the file and line; ``strict=False`` skips them.
    """
    events: list[dict[str, Any]] = []
    for file_path in list_audit_files(path, include_rotated=include_rotated):
        for line_no, raw in _iter_audit_lines(file_path):
            if not raw.strip():
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                if strict:
                    raise AuditLogError(f"{file_path.name}:{line_no}: invalid UTF-8") from exc
                continue
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                if strict:
                    raise AuditLogError(f"{file_path.name}:{line_no}: invalid JSON: {exc.msg}") from exc
                continue
            if not isinstance(record, dict):
                if strict:
                    raise AuditLogError(f"{file_path.name}:{line_no}: audit record is not a JSON object")
                continue
            events.append(record)
    return events


def verify_audit_chain(path: str | Path, *, include_rotated: bool = True) -> dict[str, Any]:
    """Verify the hash chain written by ``AuditLogger(hash_chain=True)``.

    Returns a JSON-serialisable report. ``ok`` is true only when every chained record links
    to the previous one (sequence +1, ``prev_hash`` matches, recomputed ``hash`` matches),
    at least one chained record exists, and no malformed/unchained record appears after the
    chain started. A legacy unchained prefix (from logs written before chaining) is allowed
    and counted in ``unchained``. Rotation may drop the oldest records, so the retained
    window can start at ``seq > 1`` (reported as ``prefix_truncated``); continuity is still
    verified from that anchor, and a record at ``seq == 1`` must carry the genesis
    ``prev_hash``. Records that are not a JSON object, invalid UTF-8, invalid JSON, or carry
    only some of ``seq``/``prev_hash``/``hash`` are reported as errors.
    """
    files = list_audit_files(path, include_rotated=include_rotated)
    errors: list[dict[str, Any]] = []
    records = 0
    chained = 0
    unchained = 0
    chain_started = False
    first_seq: int | None = None
    last_seq: int | None = None
    last_hash: str | None = None

    def add_error(file_path: Path, line_no: int, reason: str, **extra: Any) -> None:
        item: dict[str, Any] = {"file": str(file_path), "line": line_no, "reason": reason}
        item.update(extra)
        errors.append(item)

    for file_path in files:
        for line_no, raw in _iter_audit_lines(file_path):
            if not raw.strip():
                continue
            records += 1
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                add_error(file_path, line_no, "invalid_utf8")
                continue
            try:
                record = json.loads(text)
            except json.JSONDecodeError:
                add_error(file_path, line_no, "invalid_json")
                continue
            if not isinstance(record, dict):
                add_error(file_path, line_no, "not_an_object")
                continue
            present = [field for field in _CHAIN_FIELDS if field in record]
            if not present:
                unchained += 1
                if chain_started:
                    add_error(file_path, line_no, "unchained_after_chain")
                continue
            chained += 1
            if len(present) < len(_CHAIN_FIELDS):
                chain_started = True
                add_error(file_path, line_no, "invalid_chain_fields", fields=present)
                continue
            seq = record.get("seq")
            prev_hash = record.get("prev_hash")
            digest = record.get("hash")
            if (
                isinstance(seq, bool)
                or not isinstance(seq, int)
                or seq < 1
                or not isinstance(prev_hash, str)
                or not _HEX64_RE.fullmatch(prev_hash)
                or not isinstance(digest, str)
                or not _HEX64_RE.fullmatch(digest)
            ):
                chain_started = True
                add_error(file_path, line_no, "invalid_chain_fields")
                continue
            if not chain_started:
                chain_started = True
                first_seq = seq
                if seq == 1 and prev_hash != AUDIT_GENESIS_HASH:
                    add_error(file_path, line_no, "bad_genesis_hash")
            else:
                if last_seq is not None and seq != last_seq + 1:
                    add_error(
                        file_path,
                        line_no,
                        "sequence_gap",
                        expected_seq=last_seq + 1,
                        actual_seq=seq,
                    )
                if last_hash is not None and prev_hash != last_hash:
                    add_error(file_path, line_no, "prev_hash_mismatch")
            if _record_digest(record) != digest:
                add_error(file_path, line_no, "hash_mismatch")
            last_seq = seq
            last_hash = digest

    if not files:
        errors.append({"reason": "audit_log_not_found"})
    elif records and chained == 0:
        errors.append({"reason": "no_chained_records"})

    return {
        "ok": not errors,
        "files": [str(item) for item in files],
        "records": records,
        "chained": chained,
        "unchained": unchained,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "prefix_truncated": first_seq is not None and first_seq > 1,
        "last_hash": last_hash,
        "errors": errors,
    }


def _coerce_bound(value: str | datetime | None, *, end: bool) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if end and _DATE_ONLY_RE.fullmatch(text):
            day = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
            return day + timedelta(days=1, microseconds=-1)
        normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_event_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return _coerce_bound(value, end=False)
    except ValueError:
        return None


def filter_audit_events(
    events: Iterable[Mapping[str, Any]],
    *,
    event: str | Iterable[str] | None = None,
    decision: str | None = None,
    trace_id: str | None = None,
    since: str | datetime | None = None,
    until: str | datetime | None = None,
) -> list[dict[str, Any]]:
    """Filter audit records by event name(s), decision/outcome, trace id and UTC time bounds.

    ``event`` accepts one name, a comma-separated string, or an iterable of names.
    ``since``/``until`` are inclusive; a bare ``YYYY-MM-DD`` means 00:00 UTC for ``since``
    and the end of that UTC day for ``until``. Records without a parseable ``ts`` are
    excluded whenever a time bound is set. Invalid bound strings raise ``ValueError``.
    """
    names: set[str] | None = None
    if event is not None:
        if isinstance(event, str):
            names = {part.strip() for part in event.split(",") if part.strip()}
        else:
            names = {str(part).strip() for part in event if str(part).strip()}
        names = names or None
    since_dt = _coerce_bound(since, end=False)
    until_dt = _coerce_bound(until, end=True)
    if since_dt is not None and until_dt is not None and since_dt > until_dt:
        raise ValueError("since must not be later than until")
    selected: list[dict[str, Any]] = []
    for record in events:
        item = dict(record)
        if names is not None and str(item.get("event", "")) not in names:
            continue
        if decision is not None:
            value = item.get("decision")
            if value is None:
                value = item.get("outcome")
            if str(value) != decision:
                continue
        if trace_id is not None and str(item.get("trace_id", "")) != trace_id:
            continue
        if since_dt is not None or until_dt is not None:
            recorded_at = _parse_event_ts(item.get("ts"))
            if recorded_at is None:
                continue
            if since_dt is not None and recorded_at < since_dt:
                continue
            if until_dt is not None and recorded_at > until_dt:
                continue
        selected.append(item)
    return selected


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))


def _sanitize_csv_text(text: str) -> str:
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def export_audit_csv(
    events: Iterable[Mapping[str, Any]],
    *,
    columns: Sequence[str] | None = None,
    sanitize_formulas: bool = True,
) -> str:
    """Render audit records as CSV with a stable base column order.

    Default columns are ``AUDIT_CSV_COLUMNS`` followed by any extra keys found in the records
    (sorted alphabetically). Complex values are compact JSON; missing keys are empty. String
    cells starting with ``= + - @``, tab or CR are prefixed with ``'`` by default to neutralise
    spreadsheet formula injection (disable with ``sanitize_formulas=False``).
    """
    records = [dict(record) for record in events]
    if columns is None:
        extras: set[str] = set()
        for record in records:
            extras.update(str(key) for key in record if key not in AUDIT_CSV_COLUMNS)
        ordered_columns: list[str] = list(AUDIT_CSV_COLUMNS) + sorted(extras)
    else:
        ordered_columns = list(columns)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(ordered_columns)
    for record in records:
        row: list[str] = []
        for column in ordered_columns:
            value = record.get(column)
            text = _csv_cell(value)
            if sanitize_formulas and isinstance(value, str):
                text = _sanitize_csv_text(text)
            row.append(text)
        writer.writerow(row)
    return buffer.getvalue()


def build_audit_export(
    events: Iterable[Mapping[str, Any]],
    *,
    filters: Mapping[str, Any] | None = None,
    version: str | None = None,
) -> dict[str, Any]:
    """Wrap exported records in a JSON envelope with tool/version/filter metadata."""
    if version is None:
        from . import __version__ as package_version

        version = package_version
    records = [dict(record) for record in events]
    return {
        "tool": "rag-guard",
        "version": version,
        "exported_at": datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "count": len(records),
        "filters": dict(filters or {}),
        "events": records,
    }