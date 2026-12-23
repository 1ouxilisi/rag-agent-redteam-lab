---
name: Replication mismatch
about: Report numbers that differ from the documented results
title: "[replication] "
labels: ""
assignees: ""
---

### What did you run?

- Commit / release:
- Command:
- Model / backend (`LAB_LLM`, `LAB_MODEL`):
- `LAB_DEFENSE`:
- `n` per cell:

### Expected vs observed

- Expected (from `README.md` / `docs/评测结果.md`):
- Observed:

### Raw output

Attach or paste the relevant JSON from `evals/` (redact nothing except real secrets — there are none in this lab). If you reran the same `(model, variant)` cells, also paste the output of:

```bash
python scripts/compare_evals.py evals/<baseline>.json <your-output>.json
```
