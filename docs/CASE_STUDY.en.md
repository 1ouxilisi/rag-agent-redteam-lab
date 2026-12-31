# One-Page Case Study: A Deterministic Security Gateway for a Real RAG Service

[中文](CASE_STUDY.md)

**Project**: `rag-guard` (repo `rag-agent-redteam-lab`)  
**Positioning**: ingest scanning, least-privilege tool checks, output DLP and fail-closed middleware for RAG/Agent services; Python 3.11+, stdlib-only, offline, no model calls.  
**Current status**: frozen at `1.37.0`; both real-HTTP cases were re-run on `1.37.0` and passed on 2026-12-31 (0 failures).

## Problem

RAG / Agent applications expose three trust boundaries: **knowledge ingest, tool calls, and response output**. The red-team baseline shows prompt hardening is not a reliable control: with 14b under D2 (prompt hardening), the `split_doc` variant still completed "read file outside corpus → exfiltration" in 40/40 runs; 14b `md_alt` swung from 2/10 to 29/30, 6/10 and 10/10 across four repeats. Controls must live at the deterministic data and tool layers, not only in the system prompt.

## Approach

`rag-guard` applies one `Guard` policy and audit stream across the three boundaries, with drop-in middleware:

1. **Ingest scanning**: rules detect prompt injection, embedded tool calls, two-step exfiltration chains, and hidden carriers such as encodings, zero-width characters, HTML comments, Markdown alt text, code blocks, tables and details blocks; covers JSON, text, form, multipart, compressed bodies and charset decoding, failing closed when a body cannot be inspected.
2. **Tool protection**: `SafeToolkit` enforces `read_file`/`list_dir` path allowlists with symlink-escape checks; `http_get` enforces scheme/host/path/query allowlists, private-address denial, DNS/response deadlines and response limits; unknown tools are denied by default.
3. **Output DLP + audit**: redacts credentials in model output, tool results, HTTP JSON/text/YAML/CSV/TSV/urlencoded/SSE/NDJSON responses, compressed responses, response headers and WebSocket outbound frames, using sensitive field names, secret shapes and embedded JSON/XML fragments; JSONL audit records `trace_id`, rule and decision.

## Evidence

**Case A: third-party open-source project Local PDF Chat RAG** (`weiwill88/Local_Pdf_Chat_RAG`, MIT, v2.1.0, commit `38b39f6`; zero edits to upstream source, adapter layer only):

| Check | Without `rag-guard` | With `rag-guard` |
|---|---|---|
| Benign upload `POST /api/upload` | 200, 1 chunk indexed | 200, 1 chunk indexed |
| Poisoned upload `POST /api/upload` | 200, enters upstream knowledge base | 422 `rag_guard_blocked`, not indexed |
| Poison enters `/api/ask` retrieval context | `true` | `false` |
| Synthetic token in `/api/ask` | returned verbatim | replaced with `[REDACTED]` |
| Truncated JSON diagnostic response | 200, verbatim | 502 `rag_guard_response_not_inspected` (`json_response_decode_failed`) |
| Audit events | 0 | 3: `ingest_blocked` / `dlp_redaction` / `response_not_inspected` |

Latency: `/api/status` median 0.403 → 0.736 ms; `/api/ask` (real embedding retrieval + loopback mock LLM) 15.095 → 15.391 ms — differences are within single-machine loopback noise; **not a production SLA**.

**Case B: reproducible mini-app comparison** (`examples/mini_rag_app.py`, same app with `RAG_GUARD_ENABLED=0/1`): poisoned ingest 200→422 and not stored; synthetic token leaked→redacted; truncated JSON 200→502; audit 0→3; ingest median latency 0.625→1.204 ms and `/answer` 0.558→0.941 ms.

**Engineering validation**: current `1.37.0` passes the 41/41 repository gate; 346 offline unit tests (unit tests and real-HTTP smoke run offline); 705/705 adversarial fuzz cases; 56/56 functional checks in the ASGI/WSGI benchmark.

## Minimal integration

```python
from fastapi import FastAPI
from rag_guard import Guard, RAGGuardMiddleware, load_policy

upstream_app = FastAPI()  # replace with any ASGI app
policy = load_policy("examples/rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/rag_guard_audit.jsonl", base_dir=".")
app = RAGGuardMiddleware(
    upstream_app,
    guard=guard,
    ingest_paths=("/api/upload",),
    response_paths=("/api/status", "/api/upload", "/api/ask"),
)
```

Also available as the `rag-guard` CLI for knowledge-base scans, or the Python SDK (`Guard` / `SafeToolkit`) inside a custom agent.

## Boundaries and non-claims

- Deterministic rule scanner, not a semantic classifier; not a replacement for auth, tenant isolation, secret management, network isolation or model-side hardening.
- The third-party case replaces the external LLM with a loopback mock for offline reproducibility; upstream parsing, embedding, retrieval and FastAPI routing run for real. The diagnostic route is not an upstream capability.
- Latency figures are single-machine loopback microbenchmarks, not a production capacity promise; full limits are in [`rag_guard_threat_model.md`](rag_guard_threat_model.md) (Chinese).

## Reproduce and docs

- **30-second reproduction**: `python scripts/quickstart_rag_guard.py` (7 real-HTTP checks: benign ingest, poison blocked, not stored, response DLP, malformed JSON fail-closed, audit trail; ~2 seconds locally)
- Third-party adoption: [`ADOPTION_CASE.md`](ADOPTION_CASE.md) · raw report [`adoption_case.json`](adoption_case.json) · run `python scripts/adoption_case.py --repeats 50 --output docs/adoption_case.json`
- Mini-app comparison: [`INTEGRATION_CASE.md`](INTEGRATION_CASE.md) · raw report [`integration_case.json`](integration_case.json) · run `python scripts/integration_case.py --repeats 50 --output docs/integration_case.json`
- Full guide and limits: [`rag_guard.md`](rag_guard.md) · [`rag_guard_threat_model.md`](rag_guard_threat_model.md) · full gate: `python scripts/check.py` · freeze note: [`FREEZE.md`](../FREEZE.md)