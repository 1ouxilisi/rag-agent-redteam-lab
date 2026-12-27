"""Minimal Flask WSGI wiring example for rag-guard.

Run from the repository root:

    pip install -e . flask
    flask --app examples.rag_guard_flask run --port 8080

Try:

    curl -s http://127.0.0.1:8080/agent
    curl -s -X POST http://127.0.0.1:8080/ingest -H 'content-type: application/json' \
      -d '{"doc_id":"hr-1","text":"年假需在 OA 提交"}'
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import Flask, jsonify, request  # noqa: E402

from rag_guard import Guard, RAGGuardWSGIMiddleware, load_policy  # noqa: E402

POLICY_PATH = os.environ.get("RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json")))
AUDIT_PATH = os.environ.get("RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "rag_guard_audit.jsonl"))

policy = load_policy(POLICY_PATH)
guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
DOCUMENTS: dict[str, str] = {}

app = Flask(__name__)
app.wsgi_app = RAGGuardWSGIMiddleware(app.wsgi_app, guard=guard, ingest_paths=("/ingest",))


@app.get("/health")
def health():
    return jsonify({"ok": True})


@app.get("/agent")
def agent_answer():
    # Synthetic test literal to verify text/JSON response DLP end to end.
    return jsonify({"answer": "demo", "debug_token": "sk-abcdefghijklmnopqrstuvwx"})


@app.post("/ingest")
def ingest():
    # RAGGuardWSGIMiddleware scanned and rejected poisoned documents before this handler runs.
    payload = request.get_json(silent=True) or {}
    doc_id = str(payload.get("doc_id") or payload.get("id") or f"doc-{len(DOCUMENTS) + 1}")
    text = payload.get("text") or payload.get("content") or ""
    DOCUMENTS[doc_id] = text
    return jsonify({"ok": True, "doc_id": doc_id, "chars": len(text)})


@app.get("/documents")
def documents():
    return jsonify({"count": len(DOCUMENTS), "documents": DOCUMENTS})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
