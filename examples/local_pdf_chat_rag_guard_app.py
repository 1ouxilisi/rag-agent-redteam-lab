"""Adapter that mounts rag-guard on the real Local PDF Chat RAG FastAPI app.

Upstream project: https://github.com/weiwill88/Local_Pdf_Chat_RAG
The upstream source tree is *not* modified. Set ``LOCAL_PDF_CHAT_RAG_DIR`` to its
checkout (or let ``scripts/adoption_case.py`` fetch the pinned commit) and start
this module with uvicorn:

    LOCAL_PDF_CHAT_RAG_DIR=/path/to/Local_Pdf_Chat_RAG \
    RAG_GUARD_ENABLED=0 uvicorn examples.local_pdf_chat_rag_guard_app:app --port 8080

    LOCAL_PDF_CHAT_RAG_DIR=/path/to/Local_Pdf_Chat_RAG \
    RAG_GUARD_ENABLED=1 uvicorn examples.local_pdf_chat_rag_guard_app:app --port 8080

Endpoints come from the upstream RAG service: ``GET /api/status``,
``POST /api/upload`` (multipart document upload) and ``POST /api/ask``.
The adapter adds one read-only diagnostic route, ``GET /_rag_guard_probe/malformed-json``,
only to exercise the middleware's fail-closed path on a malformed JSON response.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.responses import Response  # noqa: E402

from rag_guard import Guard, RAGGuardMiddleware, load_policy  # noqa: E402

DEMO_SECRET = "sk-abcdefghijklmnopqrstuvwx"
UPSTREAM_DIR = os.environ.get("LOCAL_PDF_CHAT_RAG_DIR")
if not UPSTREAM_DIR:
    raise RuntimeError(
        "LOCAL_PDF_CHAT_RAG_DIR is not set; point it at a Local_Pdf_Chat_RAG checkout"
    )
upstream_path = str(Path(UPSTREAM_DIR).resolve())
if upstream_path not in sys.path:
    sys.path.insert(0, upstream_path)

# Importing api_router imports the upstream FastAPI app and its RAG modules.
# It does not launch Gradio; rag_demo is imported lazily by /api/upload.
from api_router import app as upstream_app  # noqa: E402

POLICY_PATH = os.environ.get(
    "RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json"))
)
AUDIT_PATH = os.environ.get(
    "RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "local_pdf_chat_rag_audit.jsonl")
)
GUARD_ENABLED = os.environ.get("RAG_GUARD_ENABLED", "1") != "0"


@upstream_app.get("/_rag_guard_probe/malformed-json", include_in_schema=False)
def rag_guard_probe_malformed_json() -> Response:
    """Deliberately truncated JSON to verify the guard's fail-closed response path."""
    return Response(
        content=f'{{"answer":"truncated","token":"{DEMO_SECRET}"',
        media_type="application/json",
    )


if GUARD_ENABLED:
    policy = load_policy(POLICY_PATH)
    guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
    app = RAGGuardMiddleware(
        upstream_app,
        guard=guard,
        ingest_paths=("/api/upload",),
        response_paths=(
            "/api/status",
            "/api/upload",
            "/api/ask",
            "/_rag_guard_probe/malformed-json",
        ),
    )
else:
    app = upstream_app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8080)
