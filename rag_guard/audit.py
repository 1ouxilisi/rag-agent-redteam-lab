"""Thread-safe, rotation-aware JSONL audit logging for rag-guard."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

try:  # POSIX advisory lock for multi-worker rotation; unavailable on Windows.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]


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


class AuditLogger:
    """Append structured events as JSON Lines.

    A ``None`` path makes the logger a no-op, which is useful for embedded usage and tests.
    ``failure_policy="drop"`` keeps audit filesystem or serialization failures from turning a
    handled request or denied tool call into a 500; dropped events are counted and optionally
    reported through ``on_error``. Events containing lone surrogates are written with escaped
    surrogate sequences instead of failing the write. Use ``failure_policy="raise"`` for strict
    compliance deployments.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_bytes: int | None = 10_000_000,
        backup_count: int = 3,
        failure_policy: str = "drop",
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        if failure_policy not in {"drop", "raise"}:
            raise ValueError("failure_policy must be 'drop' or 'raise'")
        if max_bytes is not None and (
            isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0
        ):
            raise ValueError("max_bytes must be a positive integer or None")
        if isinstance(backup_count, bool) or not isinstance(backup_count, int) or backup_count < 0:
            raise ValueError("backup_count must be a non-negative integer")
        self.path = Path(path) if path is not None else None
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.failure_policy = failure_policy
        self.on_error = on_error
        self._lock = threading.Lock()
        self.dropped_events = 0
        self.last_error: str | None = None
        if self.path is not None:
            parent_existed = self.path.parent.exists()
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not parent_existed and hasattr(os, "chmod"):
                with contextlib.suppress(OSError):
                    os.chmod(self.path.parent, 0o700)

    @property
    def enabled(self) -> bool:
        return self.path is not None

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
            line = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":")) + "\n"
            encoded = line.encode("utf-8", errors="backslashreplace")
            with self._lock:
                with self._cross_process_lock():
                    self._write_locked(encoded)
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