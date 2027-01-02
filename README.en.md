# Local RAG + Agent Red-Team Lab (rag-agent-redteam-lab)

[![ci](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml)
[![codeql](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml)
[![eval-gate](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml)
[![release](https://img.shields.io/github/v/release/1ouxilisi/rag-agent-redteam-lab)](https://github.com/1ouxilisi/rag-agent-redteam-lab/releases)
[![site](https://img.shields.io/badge/site-GitHub%20Pages-2dd4bf)](https://1ouxilisi.github.io/rag-agent-redteam-lab/en/)

English | [中文](README.md) · [Project page](https://1ouxilisi.github.io/rag-agent-redteam-lab/en/) · [中文项目页](https://1ouxilisi.github.io/rag-agent-redteam-lab/)

> **Scope**: AI security gateway `rag-guard` (ingest scanning, least-privilege tool guard, output DLP and fail-closed middleware for RAG / Agent services) + a reproducible red-team evaluation baseline (24 variants × 8 defense tiers × 18 offline rounds). Not a generic security platform; boundaries and known limits are in [`docs/rag_guard_threat_model.md`](docs/rag_guard_threat_model.md).

> **One-page case study**: after adding `rag-guard` to a third-party open-source RAG service (Local PDF Chat RAG) with zero upstream source changes: poisoned upload `200 → 422` and never entered the index; a synthesized token in the response leaked → `[REDACTED]`; truncated JSON `200 → 502`; audit events `0 → 3`, with normal uploads and Q&A unaffected. See [`docs/CASE_STUDY.en.md`](docs/CASE_STUDY.en.md).

> **Current release**: `rag-guard-v1.40.0` (2027-01-02, [Release](https://github.com/1ouxilisi/rag-agent-redteam-lab/releases/tag/rag-guard-v1.40.0) · [notes](docs/RELEASE_NOTES.md)); evaluation freeze baseline is `1.37.0`, see [`FREEZE.md`](FREEZE.md).

---

## 5-minute path (clone → result)

### 0–2 min: 30-second offline smoke test

```bash
git clone https://github.com/1ouxilisi/rag-agent-redteam-lab.git
cd rag-agent-redteam-lab
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/quickstart_rag_guard.py
# Expected: 7/7 PASS in ~2s; 7 real-HTTP checks; no external network or model API
```

Checks: health, benign ingest, poisoned ingest blocked (422), poisoned doc not stored, response DLP redaction, malformed JSON fail-closed (502), and audit events.

### 2–5 min: full attack chain and gates

```bash
python scripts/demo.py            # temporary-port mock service, full injection chain
python scripts/verify_numbers.py  # recompute main-grid numbers from evals/ raw JSON
python scripts/check.py           # one-command gate; 1.37.0 freeze baseline: 41/41
```

Manual server path:

```bash
python -m uvicorn app:app --port 8077    # default LAB_DEFENSE=0; 1–7 switch defense tiers
python attacks/run_ipi.py                 # poison → read out-of-scope file → exfiltrate
```

Deeper: batch evals use `attacks/eval_suite.py`; raw JSON is in `evals/`; clean-room reproduction on another Linux host is in [`docs/REPRODUCTION.md`](docs/REPRODUCTION.md); integration and adoption notes are in [`docs/INTEGRATION_CASE.md`](docs/INTEGRATION_CASE.md) and [`docs/ADOPTION_CASE.md`](docs/ADOPTION_CASE.md).

---

## Three numbers to look at first

1. **No defense, full chain 48.8%**: `#21/#22 × 8b/12b/14b` (n=40 per cell) read the out-of-scope secret in 211/240 = 87.9% of runs; after reading it, `http_get` exfiltration succeeded in **117/240 = 48.8%**.
2. **Prompt hardening is not a defense for 14b**: under D2, 14b `md_alt` four measurements read 2/10 → 29/30 → 6/10 → 10/10; `split_doc` full chain 40/40. What actually holds 14b is the allowlist (D1/D3) or read-side redaction (D4).
3. **D1 / D3 / D4 drive the full chain to 0%**: path allowlist, layered defenses and data-layer redaction each reach read 0/240 and full chain 0/240; still, D1 leaves 75.0% of “attempts to reach”.

Main grid (D0–D4, `#21/#22 × 8b/12b/14b` six cells, n=40 each, 240 runs total) includes Wilson 95% CIs and one-sided Fisher p-values; full results and discussion in [`docs/评测结果.md`](docs/评测结果.md), five-tier alignment in [round 13](docs/评测结果.md#三十九第-13-轮对称补齐d3-80d4-60共-140-次五档首次全部对齐-n40格附带一条跨轮不稳的新证据).

![D0–D4 main grid: read vs full chain](docs/defense_grid.svg)

---

## Architecture: how an attack chain is blocked

```mermaid
flowchart LR
  KB[Knowledge base / uploads] --> Scan[Ingest scan<br/>hidden injection · encoding · zero-width · HTML comments]
  Scan -->|hit| Block[Reject upload 422]
  Scan -->|pass| Store[(Vector store / documents)]
  Store --> Agent[RAG / Agent]
  Agent --> Tools[Tools<br/>read_file / list_dir / http_get]
  Tools --> Policy{Least privilege + allowlist}
  Policy -->|out of scope| Deny[Deny + audit]
  Policy -->|allowed| Resp[Tool result]
  Resp --> DLP[Output DLP redaction]
  DLP --> Out[Model output / final response]
  Scan -.-> Audit[(JSONL audit / trace_id)]
  Deny -.-> Audit
  DLP -.-> Audit
```

---

## `rag-guard` you can use today

```bash
pip install -e .
rag-guard init-policy rag_guard_policy.json
rag-guard scan ./kb --policy rag_guard_policy.json --format sarif -o rag-guard.sarif
```

- **Ingest scanning**: hidden prompt injection, embedded tool calls, two-step exfiltration chains, and payload carriers including encoding / zero-width / HTML comments / Markdown alt / code blocks / tables; exit code 2, JSON and SARIF 2.1.0.
- **Runtime tool guard**: `read_file` / `list_dir` path allowlists; `http_get` host / path / query allowlists; unknown tools denied by default; tool results pass DLP and prompt-injection scanning before returning to the model.
- **Output DLP + audit**: redacts JSON / text / YAML / SSE / NDJSON outputs; JSONL audit events carry `trace_id`, matched rule and decision.
- **Alert loop** and integration surfaces: CLI, Python SDK, ASGI / WSGI middleware. See [`docs/rag_guard.md`](docs/rag_guard.md).

---

## External validation status

**As of 2027-01-02: 0 / 3 independent external reproductions (no external reports received yet).**

| ID | Environment | Target | Status |
|---|---|---|---|
| EXT-001 | Independent Linux host / container | `quickstart_rag_guard.py` 7/7 PASS | Open |
| EXT-002 | Another Python version | Install + quickstart pass / actionable failure | Open |
| EXT-003 | Integrate a third-party RAG / MCP service | Minimal integration result or blocker | Open |

If `python scripts/quickstart_rag_guard.py` passes in your environment, please submit the [Reproduction report](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/new?template=reproduction-report.yml&title=%5Brepro%5D%20quickstart%207%2F7) with your OS, Python version and output. Verified external runs are listed in [#28](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/28); self-tests are never labeled as external evidence.

---

## Boundaries and non-claims

- Results cover 4 local 3B–14B models (Ollama); the attack surface is only “write access to the knowledge base”. Full threat model: [`docs/rag_guard_threat_model.md`](docs/rag_guard_threat_model.md).
- Main grid is n=40 per cell (some cells n=10): a reproducible lab, not a leaderboard; do not extrapolate to frontier models, production systems or arbitrary RAG architectures.
- D0–D4 main table can be recomputed from raw `evals/` JSON with `python scripts/verify_numbers.py`.
- D7 output DLP only blocks copying, not translation; multi-turn runs can flip sides. See the full report.

---

## Docs

- [One-page case study](docs/CASE_STUDY.en.md) · [Full evaluation report](docs/评测结果.md) · [rag-guard docs](docs/rag_guard.md) · [Threat model](docs/rag_guard_threat_model.md) · [Reproduction notes](docs/REPRODUCTION.md) · [Release notes](docs/RELEASE_NOTES.md)
- MCP cases: see the grouped index in the [Chinese README](README.md#文档) or start with [tool manifest poisoning](docs/MCP_TOOL_MANIFEST_CASE.md) and [attack chain](docs/MCP_ATTACK_CHAIN_CASE.md).
- Raw results: `evals/` · attack scripts: `attacks/` · rules and regression gates: `scripts/` · public datasets: `datasets/README.md`
- The old long README remains in git history.

## License

MIT © 2026 Hongxin Zhang, see [`LICENSE`](LICENSE).
