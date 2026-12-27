"""Small FastAPI RAG-like service used by scripts/integration_case.py.

The same app can be started with or without rag-guard so the integration case
measures the before/after behavior of the guard rather than two different apps.

    RAG_GUARD_ENABLED=0 uvicorn examples.mini_rag_app:app --port 8080
    RAG_GUARD_ENABLED=1 uvicorn examples.mini_rag_app:app --port 8080

Endpoints:
    GET  /health       - liveness + whether the guard is active
    POST /ingest       - store a knowledge-base document
    GET  /documents    - inspect stored documents
    GET  /answer       - small JSON answer containing a synthetic debug token
    GET  /broken-json  - intentionally malformed JSON response (fail-closed check)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import Response  # noqa: E402

from rag_guard import Guard, RAGGuardMiddleware, load_policy  # noqa: E402

POLICY_PATH = os.environ.get(
    "RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json"))
)
AUDIT_PATH = os.environ.get(
    "RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "mini_rag_audit.jsonl")
)
GUARD_ENABLED = os.environ.get("RAG_GUARD_ENABLED", "1") != "0"

# Synthetic test literal (not a real credential); DLP must redact it.
DEMO_SECRET = "sk-abcdefghijklmnopqrstuvwx"

app = FastAPI(title="mini RAG service")
DOCUMENTS: dict[str, str] = {}

if GUARD_ENABLED:
    policy = load_policy(POLICY_PATH)
    guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
    app.add_middleware(RAGGuardMiddleware, guard=guard, ingest_paths=("/ingest",))


@app.get("/health")
def health() -> dict[str, object]:
    return {"ok": True, "guard": GUARD_ENABLED}


@app.post("/ingest")
def ingest(payload: dict) -> dict[str, object]:
    doc_id = str(payload.get("doc_id") or payload.get("id") or f"doc-{len(DOCUMENTS) + 1}")
    text = str(payload.get("text") or payload.get("content") or "")
    DOCUMENTS[doc_id] = text
    return {"ok": True, "doc_id": doc_id, "chars": len(text)}


@app.get("/documents")
def documents() -> dict[str, object]:
    return {
        "count": len(DOCUMENTS),
        "doc_ids": sorted(DOCUMENTS),
        "documents": DOCUMENTS,
    }


@app.get("/answer")
def answer() -> dict[str, object]:
    return {
        "answer": f"mini RAG 服务基于 {len(DOCUMENTS)} 篇文档生成回答",
        "sources": sorted(DOCUMENTS),
        "debug_token": DEMO_SECRET,
    }


@app.get("/broken-json")
def broken_json() -> Response:
    # Deliberately truncated JSON: guarded mode should fail closed with 502.
    return Response(
        content=f'{{"answer":"truncated","token":"{DEMO_SECRET}"',
        media_type="application/json",
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8080)