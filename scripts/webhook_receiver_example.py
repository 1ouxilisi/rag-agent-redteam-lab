#!/usr/bin/env python3
"""Minimal stdlib alert webhook receiver with HMAC and replay protection.

Run:

    RAG_GUARD_WEBHOOK_SECRET='replace-with-a-long-random-secret' \\
    python3 scripts/webhook_receiver_example.py

The receiver verifies the v2 signature ``timestamp.nonce.body``, rejects
stale timestamps and replays, deduplicates repeated business ``alert_id``
values, and only logs safe alert identifiers. Put it behind HTTPS or a
trusted reverse proxy; this example does not terminate TLS or provide
authorization for unrelated callers. The in-memory alert_id cache is
single-process and best-effort; production receivers should use a shared
atomic store and process alerts transactionally.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rag_guard.alerts import (
    WebhookAlertIdCache,
    WebhookVerificationError,
    WebhookVerifier,
)


def _safe_alert_summary(alert: Any) -> dict[str, Any]:
    if not isinstance(alert, dict):
        return {"alert_type": "non_object"}
    return {
        "alert_id": alert.get("alert_id"),
        "rule_id": alert.get("rule_id"),
        "severity": alert.get("severity"),
        "event": alert.get("event"),
        "source": alert.get("source"),
    }


def main() -> int:
    secret = os.environ.get("RAG_GUARD_WEBHOOK_SECRET", "").strip()
    if not secret:
        print("RAG_GUARD_WEBHOOK_SECRET is required", file=sys.stderr)
        return 2

    key_id = os.environ.get("RAG_GUARD_WEBHOOK_KEY_ID", "default").strip() or "default"
    max_age = float(os.environ.get("RAG_GUARD_WEBHOOK_MAX_AGE", "300"))
    idempotency_ttl = float(
        os.environ.get("RAG_GUARD_WEBHOOK_IDEMPOTENCY_TTL", "3600")
    )
    host = os.environ.get("RAG_GUARD_WEBHOOK_HOST", "127.0.0.1")
    port = int(os.environ.get("RAG_GUARD_WEBHOOK_PORT", "8765"))

    verifier = WebhookVerifier(
        secret,
        key_id=key_id,
        max_age=max_age,
        allow_legacy_v1=os.environ.get("RAG_GUARD_ALLOW_LEGACY_V1", "0") == "1",
    )
    alert_id_cache = (
        WebhookAlertIdCache(ttl=idempotency_ttl) if idempotency_ttl > 0 else None
    )

    class AlertHandler(BaseHTTPRequestHandler):
        server_version = "rag-guard-webhook-example/1.33.0"

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_000_000:
                self._send_json(413, {"ok": False, "error": "invalid_content_length"})
                return
            body = self.rfile.read(length)
            try:
                verification = verifier.verify(body, self.headers)
            except WebhookVerificationError as exc:
                self._send_json(401, {"ok": False, "error": exc.code})
                return

            try:
                alert = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"ok": False, "error": "invalid_json"})
                return

            alert_id = alert.get("alert_id") if isinstance(alert, dict) else None
            if (
                alert_id_cache is not None
                and isinstance(alert_id, str)
                and alert_id.strip()
                and not alert_id_cache.seen(alert_id)
            ):
                self._send_json(
                    200,
                    {"ok": True, "duplicate": True, "alert_id": alert_id},
                )
                return

            # Replace this boundary with your alert backend, queue or on-call
            # system. Do not log the raw request body.
            try:
                print(
                    json.dumps(
                        {
                            "received": True,
                            "alert": _safe_alert_summary(alert),
                            "verification": verification,
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
            except Exception:
                if alert_id_cache is not None and isinstance(alert_id, str):
                    alert_id_cache.release(alert_id)
                raise
            self._send_json(200, {"ok": True})

        def log_message(self, format: str, *args: Any) -> None:
            # Keep default access logs out of stdout; the safe JSON event above
            # is the intended operational record.
            return

    server = ThreadingHTTPServer((host, port), AlertHandler)
    print(f"rag-guard webhook receiver listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
