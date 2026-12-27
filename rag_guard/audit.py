"""Thread-safe JSONL audit logging for rag-guard."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


class AuditLogger:
    """Append structured events as JSON Lines.

    A ``None`` path makes the logger a no-op, which is useful for embedded usage and tests.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def log(self, event: Mapping[str, Any]) -> None:
        if self.path is None:
            return
        payload = dict(event)
        payload.setdefault(
            "ts",
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
        )
        line = json.dumps(payload, ensure_ascii=False, default=str, separators=(",", ":"))
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")