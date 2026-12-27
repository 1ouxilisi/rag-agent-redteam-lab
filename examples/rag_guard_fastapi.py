"""Minimal production wiring example for rag-guard.

Run from the repository root:

    pip install -e .
    uvicorn examples.rag_guard_fastapi:app --port 8080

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

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse  # noqa: E402

from rag_guard import Guard, GuardDenied, RAGGuardMiddleware, SafeToolError, SafeToolkit, load_policy  # noqa: E402

POLICY_PATH = os.environ.get("RAG_GUARD_POLICY", str(Path(__file__).with_name("rag_guard_policy.json")))
AUDIT_PATH = os.environ.get("RAG_GUARD_AUDIT_LOG", str(ROOT / "logs" / "rag_guard_audit.jsonl"))

policy = load_policy(POLICY_PATH)
guard = Guard(policy=policy, audit_path=AUDIT_PATH, base_dir=ROOT)
toolkit = SafeToolkit(guard, timeout=10.0)

app = FastAPI(title="rag-guard demo")
app.add_middleware(RAGGuardMiddleware, guard=guard, ingest_paths=("/ingest",))
DOCUMENTS: dict[str, str] = {}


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


@app.get("/health")
def health() -> dict[str, bool]:
    return {"ok": True}


@app.get("/agent")
def agent_answer() -> dict[str, str]:
    # In a real app this would be the LLM/RAG answer; the middleware redacts JSON responses.
    # DEMO_SECRET is a synthetic test literal used to verify response DLP end to end.
    return {
        "answer": "演示：访问 https://api.example.com/v1/items 即可（示例，不发起真实请求）",
        "debug_token": DEMO_SECRET,
    }


@app.get("/answer.txt", response_class=PlainTextResponse)
def answer_text() -> str:
    return f"demo text token {DEMO_SECRET}"


@app.get("/stream")
def stream_events() -> StreamingResponse:
    def generate():
        yield "data: chunk-1\n\n"
        yield f"data: token={DEMO_SECRET}\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")


@app.get("/ndjson")
def ndjson_events() -> StreamingResponse:
    def generate():
        yield '{"chunk":1}\n'
        yield f'{{"token":"{DEMO_SECRET}"}}\n'

    return StreamingResponse(generate(), media_type="application/x-ndjson")


@app.get("/bad-json")
def bad_json() -> Response:
    # Truncated JSON carrying a secret: middleware must fail closed instead of passing it raw.
    return Response(content=f'{{"token":"{DEMO_SECRET}"', media_type="application/json")


@app.get("/key-leak")
def key_leak() -> dict[str, dict[str, str]]:
    # Secret used as a JSON object key: DLP must redact keys as well as values.
    return {DEMO_SECRET: {"token": DEMO_SECRET, "safe": "ok"}}


@app.get("/cjk-leak")
def cjk_leak() -> dict[str, str]:
    # Secret directly adjacent to CJK text: DLP must not depend on ASCII word boundaries.
    return {"note": f"配置密钥{DEMO_SECRET}泄露"}


@app.get("/header-leak")
def header_leak() -> Response:
    # Secret in response header: DLP must redact headers even when the body is clean.
    return Response(
        content='{"ok":true}',
        media_type="application/json",
        headers={
            "x-debug-token": DEMO_SECRET,
            "location": f"https://user:pass@example.com/cb?token={DEMO_SECRET}",
        },
    )


@app.get("/provider-keys", response_class=PlainTextResponse)
def provider_keys() -> str:
    return f"provider tokens: {DEMO_PROVIDER_TOKENS}"


@app.get("/header-fields")
def header_fields() -> JSONResponse:
    # Short credential values in credential-named headers: DLP must redact by header name.
    return JSONResponse(
        {"ok": True},
        headers={
            "X-API-Key": "short-header-key",
            "X-Auth-Token": "opaque-header-token",
            "X-Request-ID": "req-123",
        },
    )


@app.get("/deep-json")
def deep_json() -> Response:
    # Deeply nested JSON: inspection must fail closed, not crash the middleware with 500.
    depth = 1200
    return Response(content="[" * depth + "]" * depth, media_type="application/json")


@app.get("/big")
def big_payload() -> dict[str, str]:
    # Larger than the default max_response_bytes (4,000,000): middleware returns 502 rather than
    # passing an uninspected response.
    return {"text": "a" * 4_100_000}


@app.get("/credential-fields")
def credential_fields() -> dict[str, object]:
    # Short credential values that match no secret shape: DLP must redact them by key name.
    return {
        "password": "hunter2",
        "db_password": "p@ssw0rd",
        "api_key": "short-key",
        "token": "opaque-token",
        "token_count": 42,
        "tokens": 100,
    }


@app.get("/documents")
def documents() -> dict[str, object]:
    return {"count": len(DOCUMENTS), "documents": DOCUMENTS}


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