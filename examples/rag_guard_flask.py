"""Minimal Flask WSGI wiring example for rag-guard.

Run from the repository root:

    pip install -e . flask
    flask --app examples.rag_guard_flask run --port 8080

Try:

    curl -s http://127.0.0.1:8080/health
    curl -s http://127.0.0.1:8080/agent
    curl -s http://127.0.0.1:8080/answer.txt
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

from flask import Flask, Response, jsonify, request  # noqa: E402

from rag_guard import Guard, RAGGuardWSGIMiddleware, load_policy  # noqa: E402

POLICY_PATH = os.environ.get("RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json")))
AUDIT_PATH = os.environ.get("RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "rag_guard_audit.jsonl"))

policy = load_policy(POLICY_PATH)
guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
DOCUMENTS: dict[str, str] = {}

app = Flask(__name__)
app.wsgi_app = RAGGuardWSGIMiddleware(app.wsgi_app, guard=guard, ingest_paths=("/ingest",))


@app.get("/credential-fields")
def credential_fields():
    # Short credential values that match no secret shape: DLP must redact them by key name.
    return jsonify(
        {
            "password": "hunter2",
            "db_password": "p@ssw0rd",
            "api_key": "short-key",
            "token": "opaque-token",
            "token_count": 42,
            "tokens": 100,
        }
    )


@app.get("/health")
def health():
    return jsonify({"ok": True})


DEMO_SECRET = "sk-abcdefghijklmnopqrstuvwx"
DEMO_PROVIDER_TOKENS = " ".join(
    (
        "sk_live_" + "a" * 24,
        "rk_live_" + "b" * 24,
        "whsec_" + "c" * 24,
        "hf_" + "d" * 24,
        "gsk_" + "e" * 24,
        "npm_" + "f" * 24,
        "pypi-" + "g" * 24,
        "SG." + "h" * 16 + "." + "i" * 16,
        "ya29." + "j" * 24,
        "xapp-1-A1234567890-1234567890-abcdef123456",
    )
)


@app.get("/agent")
def agent_answer():
    # Synthetic test literal to verify text/JSON response DLP end to end.
    return jsonify({"answer": "demo", "debug_token": DEMO_SECRET})


@app.get("/answer.txt")
def answer_text():
    return Response(f"demo text token {DEMO_SECRET}", mimetype="text/plain")


@app.get("/stream")
def stream_events():
    def generate():
        yield "data: chunk-1\n\n"
        yield f"data: token={DEMO_SECRET}\n\n"

    return Response(generate(), mimetype="text/event-stream")


@app.get("/ndjson")
def ndjson_events():
    def generate():
        yield '{"chunk":1}\n'
        yield f'{{"token":"{DEMO_SECRET}"}}\n'

    return Response(generate(), mimetype="application/x-ndjson")


@app.get("/bad-json")
def bad_json():
    # Truncated JSON carrying a secret: middleware must fail closed instead of passing it raw.
    return Response(f'{{"token":"{DEMO_SECRET}"', mimetype="application/json")


@app.get("/key-leak")
def key_leak():
    # Secret used as a JSON object key: DLP must redact keys as well as values.
    return jsonify({DEMO_SECRET: {"token": DEMO_SECRET, "safe": "ok"}})


@app.get("/cjk-leak")
def cjk_leak():
    # Secret directly adjacent to CJK text: DLP must not depend on ASCII word boundaries.
    return jsonify({"note": f"配置密钥{DEMO_SECRET}泄露"})


@app.get("/header-leak")
def header_leak():
    # Secret in response header: DLP must redact headers even when the body is clean.
    return Response(
        '{"ok":true}',
        mimetype="application/json",
        headers={
            "x-debug-token": DEMO_SECRET,
            "location": f"https://user:pass@example.com/cb?token={DEMO_SECRET}",
        },
    )


@app.get("/provider-keys")
def provider_keys():
    return Response(f"provider tokens: {DEMO_PROVIDER_TOKENS}", mimetype="text/plain")


@app.get("/header-fields")
def header_fields():
    # Short credential values in credential-named headers: DLP must redact by header name.
    response = jsonify({"ok": True})
    response.headers["X-API-Key"] = "short-header-key"
    response.headers["X-Auth-Token"] = "opaque-header-token"
    response.headers["X-Request-ID"] = "req-123"
    return response


@app.get("/deep-json")
def deep_json():
    # Deeply nested JSON: inspection must fail closed, not crash the middleware with 500.
    depth = 1200
    return Response("[" * depth + "]" * depth, mimetype="application/json")


@app.get("/big")
def big_payload():
    # Larger than the default max_response_bytes (4,000,000): middleware returns 502.
    return jsonify({"text": "a" * 4_100_000})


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
