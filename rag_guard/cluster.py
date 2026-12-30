"""Cluster / high-availability coordination primitives for rag-guard (1.12.0).

All state lives in a single SQLite database (WAL mode) that every node points
at — e.g. on a shared volume, NFS or a local path for single-host multi-worker
deployments.  No third-party dependencies:

* **Node registry & quorum** — heartbeat leases with liveness computed from
  each node's TTL; quorum is a strict majority of live nodes.
* **Leader election with fencing tokens** — lease-based ``acquire_leader`` /
  ``renew_leader`` / ``step_down``; every change of holder increments the
  monotonic fencing token so downstream resources can reject stale leaders.
* **Distributed rate limiting** — fixed-window counters shared by all nodes.
* **Replay protection** — TTL nonce/JTI set shared across nodes (SSO/OIDC
  token replay protection, webhook dedupe).
* **Audit-chain anchoring** — publish ``(seq, hash)`` tail anchors so a node
  whose audit log is behind or diverged from the cluster is detected instead
  of silently overwriting the anchor.

SQLite transactions use ``BEGIN IMMEDIATE`` so concurrent check-and-update
operations (leader takeover, rate-limit increment, nonce insert) serialize.
For multi-host deployments the shared filesystem must provide working POSIX
locking (NFSv4/SMB are fine; check your storage before relying on it).
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
import uuid
from typing import Any, Callable, Iterator, Mapping
from pathlib import Path

from .audit import AuditLogError, list_audit_files

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    started_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ttl REAL NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS leases (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL DEFAULT '',
    token INTEGER NOT NULL DEFAULT 0,
    expires_at REAL NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS counters (
    scope TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (scope, bucket)
);
CREATE TABLE IF NOT EXISTS nonces (
    key TEXT PRIMARY KEY,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
    name TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    hash TEXT NOT NULL,
    node_id TEXT NOT NULL,
    updated_at REAL NOT NULL
);
"""


class ClusterError(RuntimeError):
    """Raised for invalid cluster operations or unreadable cluster state."""


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _positive_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError(f"{field} must be a positive number")
    return float(value)


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


class ClusterState:
    """SQLite-backed cluster coordination state shared by all nodes."""

    def __init__(
        self,
        path: str | Path,
        *,
        node_id: str | None = None,
        clock: Callable[[], float] | None = None,
        default_ttl: float = 15.0,
        timeout: float = 5.0,
    ) -> None:
        if not isinstance(path, (str, Path)) or str(path).strip() == "":
            raise ValueError("path must be a non-empty filesystem path")
        self.path = Path(path)
        self.node_id = _text(node_id, "node_id") if node_id is not None else f"node-{os.getpid()}-{uuid.uuid4().hex[:10]}"
        self._clock = clock if clock is not None else time.time
        self.default_ttl = _positive_number(default_ttl, "default_ttl")
        self.timeout = _positive_number(timeout, "timeout")
        parent_existed = self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not parent_existed and hasattr(os, "chmod"):
            with contextlib.suppress(OSError):
                os.chmod(self.path.parent, 0o700)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
        finally:
            conn.close()

    # -- plumbing -----------------------------------------------------------
    def _now(self) -> float:
        return float(self._clock())

    def _ttl(self, ttl: float | None) -> float:
        return self.default_ttl if ttl is None else _positive_number(ttl, "ttl")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=self.timeout, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @contextlib.contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @contextlib.contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        """No persistent connection is held; kept for API symmetry."""

    def __enter__(self) -> "ClusterState":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # -- node registry ------------------------------------------------------
    def register_node(
        self,
        *,
        endpoint: str = "",
        version: str = "",
        ttl: float | None = None,
        meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(endpoint, str):
            raise ValueError("endpoint must be a string")
        if not isinstance(version, str):
            raise ValueError("version must be a string")
        ttl_value = self._ttl(ttl)
        meta_text = json.dumps(dict(meta or {}), ensure_ascii=False, sort_keys=True)
        now = self._now()
        with self._write() as conn:
            row = conn.execute("SELECT started_at FROM nodes WHERE node_id=?", (self.node_id,)).fetchone()
            started = float(row[0]) if row else now
            conn.execute(
                """
                INSERT INTO nodes(node_id, endpoint, version, started_at, last_seen, ttl, meta)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET
                    endpoint=excluded.endpoint,
                    version=excluded.version,
                    last_seen=excluded.last_seen,
                    ttl=excluded.ttl,
                    meta=excluded.meta
                """,
                (self.node_id, endpoint, version, started, now, ttl_value, meta_text),
            )
        return {
            "node_id": self.node_id,
            "endpoint": endpoint,
            "version": version,
            "started_at": started,
            "last_seen": now,
            "ttl": ttl_value,
            "alive": True,
        }

    def heartbeat(self, *, ttl: float | None = None) -> dict[str, Any]:
        now = self._now()
        ttl_value = self._ttl(ttl)
        with self._write() as conn:
            row = conn.execute("SELECT started_at FROM nodes WHERE node_id=?", (self.node_id,)).fetchone()
            if row is None:
                raise ClusterError("node_not_registered")
            conn.execute(
                "UPDATE nodes SET last_seen=?, ttl=? WHERE node_id=?",
                (now, ttl_value, self.node_id),
            )
        return {"node_id": self.node_id, "last_seen": now, "ttl": ttl_value, "alive": True}

    def deregister_node(self) -> dict[str, Any]:
        with self._write() as conn:
            removed = conn.execute("DELETE FROM nodes WHERE node_id=?", (self.node_id,)).rowcount
            released = conn.execute(
                "UPDATE leases SET holder='', expires_at=0, updated_at=? WHERE holder=?",
                (self._now(), self.node_id),
            ).rowcount
        return {"node_id": self.node_id, "removed": bool(removed), "leases_released": int(released)}

    def list_nodes(self, *, include_stale: bool = False) -> list[dict[str, Any]]:
        now = self._now()
        with self._read() as conn:
            rows = conn.execute(
                "SELECT node_id, endpoint, version, started_at, last_seen, ttl, meta FROM nodes ORDER BY node_id"
            ).fetchall()
        nodes: list[dict[str, Any]] = []
        for node_id, endpoint, version, started_at, last_seen, ttl, meta in rows:
            alive = (now - last_seen) <= ttl
            if not alive and not include_stale:
                continue
            try:
                parsed_meta = json.loads(meta) if meta else {}
            except ValueError:
                parsed_meta = {}
            nodes.append(
                {
                    "node_id": node_id,
                    "endpoint": endpoint,
                    "version": version,
                    "started_at": started_at,
                    "last_seen": last_seen,
                    "ttl": ttl,
                    "alive": alive,
                    "meta": parsed_meta,
                }
            )
        return nodes

    def prune_stale(self) -> int:
        now = self._now()
        with self._write() as conn:
            conn.execute("DELETE FROM nonces WHERE expires_at <= ?", (now,))
            rows = conn.execute("SELECT node_id, last_seen, ttl FROM nodes").fetchall()
            stale = [node_id for node_id, last_seen, ttl in rows if (now - last_seen) > ttl]
            for node_id in stale:
                conn.execute("DELETE FROM nodes WHERE node_id=?", (node_id,))
        return len(stale)

    def quorum(self, *, size: int | None = None) -> dict[str, Any]:
        if size is not None:
            _positive_int(size, "size")
        alive_rows = self.list_nodes()
        alive = len(alive_rows)
        total = max(alive, size) if size is not None else alive
        needed = total // 2 + 1
        return {
            "alive": alive,
            "total": total,
            "quorum": needed,
            "healthy": alive > 0 and alive >= needed,
            "nodes": [node["node_id"] for node in alive_rows],
        }

    # -- leader election ----------------------------------------------------
    def acquire_leader(self, name: str = "default", *, ttl: float | None = None) -> bool:
        name = _text(name, "name")
        ttl_value = self._ttl(ttl)
        now = self._now()
        with self._write() as conn:
            row = conn.execute("SELECT holder, token, expires_at FROM leases WHERE name=?", (name,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO leases(name, holder, token, expires_at, updated_at) VALUES(?,?,?,?,?)",
                    (name, self.node_id, 1, now + ttl_value, now),
                )
                return True
            holder, token, expires_at = row
            if holder == self.node_id:
                conn.execute(
                    "UPDATE leases SET expires_at=?, updated_at=? WHERE name=?",
                    (now + ttl_value, now, name),
                )
                return True
            if expires_at <= now:
                conn.execute(
                    "UPDATE leases SET holder=?, token=?, expires_at=?, updated_at=? WHERE name=?",
                    (self.node_id, int(token) + 1, now + ttl_value, now, name),
                )
                return True
            return False

    def renew_leader(self, name: str = "default", *, ttl: float | None = None) -> bool:
        name = _text(name, "name")
        ttl_value = self._ttl(ttl)
        now = self._now()
        with self._write() as conn:
            updated = conn.execute(
                "UPDATE leases SET expires_at=?, updated_at=? WHERE name=? AND holder=? AND expires_at > ?",
                (now + ttl_value, now, name, self.node_id, now),
            ).rowcount
        return bool(updated)

    def step_down(self, name: str = "default") -> bool:
        name = _text(name, "name")
        with self._write() as conn:
            updated = conn.execute(
                "UPDATE leases SET holder='', expires_at=0, updated_at=? WHERE name=? AND holder=?",
                (self._now(), name, self.node_id),
            ).rowcount
        return bool(updated)

    def get_leader(self, name: str = "default") -> dict[str, Any] | None:
        name = _text(name, "name")
        now = self._now()
        with self._read() as conn:
            row = conn.execute(
                "SELECT holder, token, expires_at, updated_at FROM leases WHERE name=?", (name,)
            ).fetchone()
        if row is None or not row[0]:
            return None
        holder, token, expires_at, updated_at = row
        return {
            "name": name,
            "holder": holder,
            "token": int(token),
            "expires_at": float(expires_at),
            "updated_at": float(updated_at),
            "active": float(expires_at) > now,
        }

    # -- distributed rate limiting -----------------------------------------
    def check_rate_limit(
        self,
        scope: str,
        limit: int,
        window_seconds: float,
        *,
        cost: int = 1,
    ) -> dict[str, Any]:
        scope = _text(scope, "scope")
        limit = _positive_int(limit, "limit")
        window = _positive_number(window_seconds, "window_seconds")
        cost = _positive_int(cost, "cost")
        now = self._now()
        bucket = int(now // window)
        reset_at = (bucket + 1) * window
        with self._write() as conn:
            conn.execute("DELETE FROM counters WHERE scope=? AND bucket<=?", (scope, bucket - 1))
            row = conn.execute("SELECT count FROM counters WHERE scope=? AND bucket=?", (scope, bucket)).fetchone()
            current = int(row[0]) if row else 0
            if current + cost <= limit:
                new_count = current + cost
                conn.execute(
                    """
                    INSERT INTO counters(scope, bucket, count) VALUES(?,?,?)
                    ON CONFLICT(scope, bucket) DO UPDATE SET count=excluded.count
                    """,
                    (scope, bucket, new_count),
                )
                return {
                    "allowed": True,
                    "scope": scope,
                    "count": new_count,
                    "remaining": limit - new_count,
                    "limit": limit,
                    "cost": cost,
                    "reset_at": reset_at,
                }
            return {
                "allowed": False,
                "scope": scope,
                "count": current,
                "remaining": max(0, limit - current),
                "limit": limit,
                "cost": cost,
                "reset_at": reset_at,
            }

    # -- shared replay protection ------------------------------------------
    def remember_nonce(self, key: str, *, ttl: float = 300.0, now: float | None = None) -> bool:
        """Record ``key``; return ``True`` the first time, ``False`` on replay.

        Callers should pass a digest (e.g. SHA-256 of the JWT ``jti``/token) so
        raw credentials are never stored in shared state.
        """
        key = _text(key, "key")
        ttl_value = _positive_number(ttl, "ttl")
        current = self._now() if now is None else float(now)
        with self._write() as conn:
            conn.execute("DELETE FROM nonces WHERE expires_at <= ?", (current,))
            inserted = conn.execute(
                "INSERT OR IGNORE INTO nonces(key, expires_at) VALUES(?,?)",
                (key, current + ttl_value),
            ).rowcount
        return bool(inserted)

    def is_nonce_seen(self, key: str) -> bool:
        key = _text(key, "key")
        with self._read() as conn:
            row = conn.execute("SELECT expires_at FROM nonces WHERE key=?", (key,)).fetchone()
        return bool(row and float(row[0]) > self._now())

    def delete_nonce(self, key: str) -> bool:
        """Remove a replay/idempotency reservation; returns whether a row was deleted."""
        key = _text(key, "key")
        with self._write() as conn:
            removed = conn.execute("DELETE FROM nonces WHERE key=?", (key,)).rowcount
        return bool(removed)

    # -- audit chain anchoring ---------------------------------------------
    def _audit_tail(self, log_path: str | Path) -> tuple[int, str]:
        try:
            files = list_audit_files(log_path, include_rotated=True)
        except (AuditLogError, OSError) as exc:
            raise ClusterError(f"audit_log_unreadable: {exc}") from exc
        if not files:
            raise ClusterError("audit_log_missing")
        current = Path(files[-1])
        try:
            with current.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 65536))
                chunk = handle.read().decode("utf-8", errors="replace")
        except OSError as exc:
            raise ClusterError(f"audit_log_unreadable: {exc}") from exc
        lines = [line for line in chunk.splitlines() if line.strip()]
        if not lines:
            raise ClusterError("audit_log_empty")
        try:
            record = json.loads(lines[-1])
        except ValueError as exc:
            raise ClusterError("audit_log_tail_invalid") from exc
        if not isinstance(record, dict) or "seq" not in record or "hash" not in record:
            raise ClusterError("audit_log_not_chained")
        seq = record.get("seq")
        digest = record.get("hash")
        if isinstance(seq, bool) or not isinstance(seq, int) or not isinstance(digest, str) or not digest:
            raise ClusterError("audit_log_not_chained")
        return seq, digest

    def read_audit_anchor(self, name: str) -> dict[str, Any] | None:
        name = _text(name, "name")
        with self._read() as conn:
            row = conn.execute(
                "SELECT seq, hash, node_id, updated_at FROM anchors WHERE name=?", (name,)
            ).fetchone()
        if row is None:
            return None
        return {"name": name, "seq": int(row[0]), "hash": row[1], "node_id": row[2], "updated_at": float(row[3])}

    def sync_audit_anchor(self, name: str, log_path: str | Path) -> dict[str, Any]:
        """Compare the local audit tail with the cluster anchor and advance it.

        Status values: ``ok`` (in sync or newly published), ``ahead`` (local
        log advanced and became the new anchor), ``behind`` (local log has a
        lower seq than the cluster anchor — do not overwrite), ``diverged``
        (same seq but different hash — tamper/``fork`` detected).
        """
        name = _text(name, "name")
        seq, digest = self._audit_tail(log_path)
        now = self._now()
        status: str
        anchor_seq: int
        anchor_hash: str
        with self._write() as conn:
            row = conn.execute("SELECT seq, hash FROM anchors WHERE name=?", (name,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO anchors(name, seq, hash, node_id, updated_at) VALUES(?,?,?,?,?)",
                    (name, seq, digest, self.node_id, now),
                )
                status, anchor_seq, anchor_hash = "ok", seq, digest
            else:
                anchor_seq, anchor_hash = int(row[0]), str(row[1])
                if seq > anchor_seq:
                    conn.execute(
                        "UPDATE anchors SET seq=?, hash=?, node_id=?, updated_at=? WHERE name=?",
                        (seq, digest, self.node_id, now, name),
                    )
                    status, anchor_seq, anchor_hash = "ahead", seq, digest
                elif seq == anchor_seq:
                    status = "ok" if digest == anchor_hash else "diverged"
                else:
                    status = "behind"
        return {
            "name": name,
            "status": status,
            "local_seq": seq,
            "local_hash": digest,
            "anchor_seq": anchor_seq,
            "anchor_hash": anchor_hash,
            "ok": status in {"ok", "ahead"},
        }

    def snapshot(self, *, leader_name: str = "default") -> dict[str, Any]:
        leader = self.get_leader(leader_name)
        return {
            "node_id": self.node_id,
            "leader_name": leader_name,
            "is_leader": bool(
                leader
                and leader.get("active")
                and leader.get("holder") == self.node_id
            ),
            "quorum": self.quorum(),
            "nodes": self.list_nodes(include_stale=True),
            "leader": leader,
        }


class ClusterIdempotencyCache:
    """Shared ``seen``/``release`` cache backed by :class:`ClusterState`.

    This implements the same small contract used by webhook nonce and
    business ``alert_id`` caches.  Keys are namespaced before storage so a
    nonce and an alert id cannot collide.  It is not a transactional workflow
    store: callers must still persist processing results and handle release
    failures according to their delivery semantics.
    """

    def __init__(
        self,
        state: ClusterState,
        *,
        prefix: str = "rag-guard:idempotency:",
        ttl: float = 3600.0,
    ) -> None:
        if not isinstance(state, ClusterState):
            raise ClusterError("state must be a ClusterState instance")
        if not isinstance(prefix, str) or not prefix.strip():
            raise ClusterError("prefix must be a non-empty string")
        if isinstance(ttl, bool) or not isinstance(ttl, int | float) or ttl <= 0:
            raise ClusterError("ttl must be a positive number")
        self.state = state
        self.prefix = prefix
        self.ttl = float(ttl)

    def _key(self, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ClusterError("idempotency key must be a non-empty string")
        return self.prefix + value

    def seen(self, value: str, ttl: float | None = None) -> bool:
        """Return ``True`` for a new reservation and ``False`` for a replay."""
        resolved_ttl = self.ttl if ttl is None else ttl
        if isinstance(resolved_ttl, bool) or not isinstance(resolved_ttl, int | float) or resolved_ttl <= 0:
            raise ClusterError("ttl must be a positive number")
        return self.state.remember_nonce(self._key(value), ttl=float(resolved_ttl))

    def release(self, value: str) -> bool:
        """Release a reservation after failed processing so retry can claim it."""
        return self.state.delete_nonce(self._key(value))