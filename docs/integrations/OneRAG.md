# Proposed integration: OneRAG + rag-guard

Status: **proposal / not yet validated against the full OneRAG stack**. The wrapper below only uses
OneRAG's documented ASGI app and HTTP paths; it does not modify upstream source.

OneRAG mounts its FastAPI app as `main:app` and exposes:

- `POST /api/upload` — multipart/JSON document ingest
- `POST /api/chat` — JSON answer
- `POST /api/chat/stream` — SSE stream
- `POST /v1/chat/completions` — OpenAI-compatible chat

`rag-guard` ships an ASGI middleware that scans ingest bodies before they reach the app and
redacts/DLP-checks JSON, text and SSE responses on the way out (fail-closed by default).

## Wrapper

```bash
pip install git+https://github.com/1ouxilisi/rag-agent-redteam-lab
cp /path/to/rag-agent-redteam-lab/examples/rag_guard_policy.json ./rag_guard_policy.json
```

Create `run_with_guard.py` next to OneRAG's `main.py`:

```python
from pathlib import Path

from main import app as upstream_app
from rag_guard import Guard, RAGGuardMiddleware, load_policy

ROOT = Path(__file__).resolve().parent
guard = Guard(
    policy=load_policy(ROOT / "rag_guard_policy.json"),
    audit_path=ROOT / "logs" / "onerag_audit.jsonl",
    base_dir=ROOT,
)

app = RAGGuardMiddleware(
    upstream_app,
    guard=guard,
    ingest_paths=("/api/upload",),
    response_paths=(
        "/api/chat",
        "/api/chat/stream",
        "/v1/chat/completions",
    ),
)
```

Run it in place of `main:app`:

```bash
uvicorn run_with_guard:app --host 127.0.0.1 --port 8000
```

## What this is expected to cover

- poisoned document uploads blocked before indexing (`422`)
- secrets/PII in `/api/chat`, streaming chat and OpenAI-compatible responses redacted
- malformed JSON responses fail closed (`502`) instead of passing through uninspected
- an audit log under `logs/onerag_audit.jsonl`

No claim is made here that this wrapper has been run against OneRAG's full Weaviate/Chroma stack.
If maintainers want, the next step is a small opt-in launcher script plus a smoke test against the
offline/chroma path.
