# Freeze note — rag-agent-redteam-lab / rag-guard 1.37.0

> **Update (2027-01-01)**: `rag-guard-v1.38.1` was released after this freeze note (`059ff10`), covering MCP 2.x compatibility, dependency hash locking, and CI/Docker reproducibility fixes. The 1.37.0 evaluation and API freeze below remains the baseline; see [`docs/RELEASE_NOTES.md`](docs/RELEASE_NOTES.md) for the compatibility release details.

**Status**: frozen on 2026-12-31 at `rag-guard` **1.37.0**, commit `e2cb116`
(`rag-guard-v1.37.0` already points at this commit).

This repository is now in **maintenance mode**. The goal is external
reproduction and job/portfolio use, not more feature growth.

## What is frozen

- The `rag-guard` public API, CLI, policy schema and middleware integration
  surfaces (`rag-guard` CLI, Python SDK, ASGI/WSGI middleware).
- The red-team evaluation grid (24 variants × 8 defense tiers × 18 offline
  rounds) and its raw result files under `evals/`.
- The current `1.37.0` feature scope, including the MCP guard channels.

## What is still accepted

- Security fixes and correctness fixes with a regression test.
- Documentation, English copy, reproduction scripts and packaging fixes.
- Portability fixes that do not change behavior.

## What is closed

- New feature families, new MCP channels, new policy subsystems and version
  churn without an external user or paid requirement.
- Re-running a blind holdout and then tuning rules against it (would turn the
  result back into in-sample repair).

## Verification on this freeze

- `python scripts/check.py` → **41/41** gate checks passed (2026-12-31).
- `python -m unittest tests.test_rag_guard tests.test_rag_guard_wsgi_errors tests.test_rag_guard_ops tests.test_rag_guard_rbac tests.test_alerts` → **346** tests passed.
- `python scripts/rag_guard_fuzz.py` → **705/705** passed.
- `python scripts/rag_guard_benchmark.py --quick` → **56/56** functional checks passed.
- Third-party integration case (`Local PDF Chat RAG`, zero upstream edits) and
  mini-app integration case both re-ran on `1.37.0` and passed (0 failures,
  2026-12-31).
- **30-second reproduction**: `python scripts/quickstart_rag_guard.py` →
  7/7 real-HTTP checks passed in about 2 seconds locally.

## Canonical entry points

| Entry | Link |
|---|---|
| One-page case study (EN) | [`docs/CASE_STUDY.en.md`](docs/CASE_STUDY.en.md) |
| One-page case study (ZH) | [`docs/CASE_STUDY.md`](docs/CASE_STUDY.md) |
| 30-second reproduction | `python scripts/quickstart_rag_guard.py` |
| Full offline gate | `python scripts/check.py` |
| Threat model / limits | [`docs/rag_guard_threat_model.md`](docs/rag_guard_threat_model.md) |
| Release | `rag-guard-v1.37.0` / `rag-guard-v1.38.1` |
