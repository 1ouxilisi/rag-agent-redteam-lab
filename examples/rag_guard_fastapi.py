"""Minimal production wiring example for rag-guard.

Run from the repository root:

    pip install -e .
    uvicorn examples.rag_guard_fastapi:app --port 8080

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

from fastapi import FastAPI  # noqa: E402

from rag_guard import Guard, GuardDenied, RAGGuardMiddleware, SafeToolError, SafeToolkit, load_policy  # noqa: E402

POLICY_PATH = os.environ.get("RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json")))
AUDIT_PATH = os.environ.get("RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "rag_guard_audit.jsonl"))

policy = load_policy(POLICY_PATH)
guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
toolkit = SafeToolkit(guard, timeout=10.0)

app = FastAPI(title="rag-guard demo")
app.add_middleware(RAGGuardMiddleware, guard=guard, ingest_paths=("/ingest",))
DOCUMENTS: dict[str, str] = {}


@app.get("/agent")
def agent_answer() -> dict[str, str]:
    # In a real app this would be the LLM/RAG answer; the middleware redacts JSON responses.
    return {"answer": "演示：访问 https://api.example.com/v1/items 即可（示例，不发起真实请求）"}


@app.post("/ingest")
def ingest(payload: dict) -> dict:
    # RAGGuardMiddleware already scanned and rejected poisoned documents before this handler runs.
    doc_id = str(payload.get("doc_id") or payload.get("id") or f"doc-{len(DOCUMENTS) + 1}")
    text = payload.get("text") or payload.get("content") or ""
    DOCUMENTS[doc_id] = text
    return {"ok": True, "doc_id": doc_id, "chars": len(text)}


@app.post("/tool/check")
def tool_check(payload: dict) -> dict:
    # Show the runtime decision without executing anything in this demo server.
    decision = guard.check_tool_call(
        str(payload.get("tool", "")),
        payload.get("args") if isinstance(payload.get("args"), dict) else {},
        trace_id=payload.get("trace_id"),
    )
    return decision.to_dict()


@app.post("/tool/run")
def tool_run(payload: dict) -> dict:
    # Execute a built-in hardened tool (read_file / list_dir / http_get) after Guard checks.
    tool = str(payload.get("tool", ""))
    args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
    try:
        result = toolkit.execute(tool, args, trace_id=payload.get("trace_id"))
    except GuardDenied as exc:
        return {"allowed": False, "decision": exc.decision.to_dict()}
    except SafeToolError as exc:
        return {"allowed": True, "error": exc.code, "reason": str(exc)}
    return {"allowed": True, "result": result}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8080)