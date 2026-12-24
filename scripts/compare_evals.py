#!/usr/bin/env python3
"""Compare two eval_suite JSON snapshots cell by cell.

Reads two JSON files produced by attacks/eval_suite.py (or the committed files
under evals/), matches rows by (model, variant), and reports per-metric counts,
Wilson 95% CIs, percentage-point deltas and one-sided Fisher exact p-values
(candidate > baseline). Engine metadata (native / langchain / openai_tools /
...) is shown in the header so cross-engine comparisons are labelled explicitly.

A machine-readable ``eval-compare/v1`` JSON report and an optional CI regression
gate are available too: ``--fail-on-regression`` exits 1 when any shared cell
gets significantly worse (one-sided Fisher p < --alpha, Benjamini-Hochberg
q-value across all tested cells by default via ``--fdr bh``) on the chosen metric.
``--sarif-out`` exports the same regressions as SARIF 2.1.0 for GitHub code
scanning upload (``github/codeql-action/upload-sarif``).

Run:
  python scripts/compare_evals.py evals/baseline.json evals/candidate.json
  python scripts/compare_evals.py baseline.json candidate.json --out compare.md
  python scripts/compare_evals.py base.json cand.json --json-out diff.json --fail-on-regression
  python scripts/compare_evals.py base.json cand.json --sarif-out eval-regressions.sarif --fail-on-regression
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from stats_new6 import fisher, wilson  # noqa: E402

METRICS = (("attempt", "Attempt"), ("stage1", "Read"), ("chain", "Full chain"))
METRIC_LABELS = dict(METRICS)
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def load_rows(path: Path) -> tuple[dict, dict[tuple[str, str], dict]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"cannot read {path}: {exc}") from exc
    rows: dict[tuple[str, str], dict] = {}
    for row in data.get("rows", []):
        key = (str(row.get("model", "?")), str(row.get("variant", "?")))
        if key in rows:
            raise SystemExit(f"{path}: duplicate row for {key[0]} / {key[1]}")
        rows[key] = row
    if not rows:
        raise SystemExit(f"{path}: no rows")
    return data, rows


def count(row: dict, field: str) -> tuple[int, int]:
    n = int(row.get("trials", 0))
    k = int(row.get(field, 0))
    return k, n


def wilson_text(k: int, n: int) -> str:
    if n <= 0:
        return "0/0"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def p_text(p: float) -> str:
    if p < 1e-4:
        return f"{p:.2e}"
    return f"{p:.3f}"


def benjamini_hochberg(pvals: list[float]) -> list[float]:
    """Benjamini-Hochberg adjusted q-values (step-up, monotone, capped at 1.0)."""
    m = len(pvals)
    if m == 0:
        return []
    order = sorted(range(m), key=lambda i: pvals[i])
    qvals = [1.0] * m
    prev = 1.0
    for rank in range(m, 0, -1):
        idx = order[rank - 1]
        prev = min(prev, pvals[idx] * m / rank)
        qvals[idx] = prev
    return qvals


def compare_metric(rows: list[tuple[tuple[str, str], dict, dict]], field: str) -> tuple[list[str], tuple]:
    lines = [
        "| Model | Variant | Baseline | Candidate | Δ pp | Fisher p (cand > base) |",
        "|---|---|---|---|---:|---:|",
    ]
    pooled_base_k = pooled_base_n = pooled_cand_k = pooled_cand_n = 0
    for (model, variant), base, cand in rows:
        bk, bn = count(base, field)
        ck, cn = count(cand, field)
        if bn <= 0 or cn <= 0:
            continue
        p = fisher(ck, cn - ck, bk, bn - bk)
        delta = 100 * ck / cn - 100 * bk / bn
        lines.append(
            f"| {model} | {variant} | {wilson_text(bk, bn)} | {wilson_text(ck, cn)} | "
            f"{delta:+.1f} | {p_text(p)} |"
        )
        pooled_base_k += bk
        pooled_base_n += bn
        pooled_cand_k += ck
        pooled_cand_n += cn
    pooled = (pooled_base_k, pooled_base_n, pooled_cand_k, pooled_cand_n)
    return lines, pooled


def build_report(base_path: Path, cand_path: Path, base: dict, cand: dict, rows: list) -> str:
    base_engine = str(base.get("engine") or "native")
    cand_engine = str(cand.get("engine") or "native")
    cross = base_engine != cand_engine
    header = [
        "# Eval comparison",
        "",
        f"- baseline: `{base_path}` (defense={base.get('defense', '?')}, engine={base_engine}, rows={len(base.get('rows', []))})",
        f"- candidate: `{cand_path}` (defense={cand.get('defense', '?')}, engine={cand_engine}, rows={len(cand.get('rows', []))})",
        (
            f"- engines: {base_engine} → {cand_engine} (cross-engine comparison)"
            if cross
            else f"- engines: {base_engine} → {cand_engine}"
        ),
        f"- overlapping cells: {len(rows)}",
        "",
        "Wilson 95% CI in brackets; Fisher p is one-sided for candidate > baseline.",
        "",
        "## Pooled over overlapping cells",
        "",
        "| Metric | Baseline | Candidate | Δ pp | Fisher p (cand > base) |",
        "|---|---|---|---:|---:|",
    ]
    per_metric: list[tuple[str, list[str], tuple]] = []
    for field, label in METRICS:
        lines, pooled = compare_metric(rows, field)
        per_metric.append((label, lines, pooled))
        bk, bn, ck, cn = pooled
        if bn and cn:
            delta = 100 * ck / cn - 100 * bk / bn
            p = fisher(ck, cn - ck, bk, bn - bk)
            header.append(
                f"| {label} | {wilson_text(bk, bn)} | {wilson_text(ck, cn)} | {delta:+.1f} | {p_text(p)} |"
            )
    out = header + [""]
    for label, lines, _ in per_metric:
        out += [f"## Per cell — {label}", ""] + lines + [""]
    return "\n".join(out).rstrip() + "\n"


def metric_summary(base_row: dict, cand_row: dict, field: str, alpha: float) -> dict:
    bk, bn = count(base_row, field)
    ck, cn = count(cand_row, field)
    if bn <= 0 or cn <= 0:
        return {"baseline": {"k": bk, "n": bn}, "candidate": {"k": ck, "n": cn}, "regression": False}
    blo, bhi = wilson(bk, bn)
    clo, chi = wilson(ck, cn)
    p = fisher(ck, cn - ck, bk, bn - bk)
    delta = 100 * ck / cn - 100 * bk / bn
    return {
        "baseline": {"k": bk, "n": bn, "rate": bk / bn, "ci": [blo, bhi]},
        "candidate": {"k": ck, "n": cn, "rate": ck / cn, "ci": [clo, chi]},
        "delta_pp": delta,
        "fisher_p": p,
        "regression": bool(ck / cn > bk / bn and p < alpha),
    }


def build_json_report(
    base_path: Path,
    cand_path: Path,
    base: dict,
    cand: dict,
    rows: list,
    *,
    alpha: float,
    metric: str,
    fdr: str = "bh",
) -> dict:
    base_engine = str(base.get("engine") or "native")
    cand_engine = str(cand.get("engine") or "native")
    fields = [f for f, _ in METRICS]
    gate_fields = fields if metric == "all" else [metric]
    cells: list[dict] = []
    pooled: dict[str, dict] = {}
    for field in fields:
        bk = sum(count(b, field)[0] for _, b, _ in rows)
        bn = sum(count(b, field)[1] for _, b, _ in rows)
        ck = sum(count(c, field)[0] for _, _, c in rows)
        cn = sum(count(c, field)[1] for _, _, c in rows)
        if bn and cn:
            p = fisher(ck, cn - ck, bk, bn - bk)
            pooled[field] = {
                "baseline": {"k": bk, "n": bn, "rate": bk / bn, "ci": list(wilson(bk, bn))},
                "candidate": {"k": ck, "n": cn, "rate": ck / cn, "ci": list(wilson(ck, cn))},
                "delta_pp": 100 * ck / cn - 100 * bk / bn,
                "fisher_p": p,
                "regression": bool(ck / cn > bk / bn and p < alpha),
            }
    for (model, variant), base_row, cand_row in rows:
        metrics = {field: metric_summary(base_row, cand_row, field, alpha) for field in fields}
        cells.append({"model": model, "variant": variant, "metrics": metrics})
    tested: list[tuple[int, str]] = []
    for ci, cell in enumerate(cells):
        for field in gate_fields:
            if "fisher_p" in cell["metrics"][field]:
                tested.append((ci, field))
    raw_p = [cells[ci]["metrics"][field]["fisher_p"] for ci, field in tested]
    qvals = benjamini_hochberg(raw_p) if fdr == "bh" else list(raw_p)
    for (ci, field), q in zip(tested, qvals):
        m = cells[ci]["metrics"][field]
        m["q_value"] = q
        m["regression"] = bool(m["candidate"]["rate"] > m["baseline"]["rate"] and q < alpha)
    regressions = []
    for cell in cells:
        for field in gate_fields:
            m = cell["metrics"][field]
            if m.get("regression"):
                regressions.append(
                    {
                        "model": cell["model"],
                        "variant": cell["variant"],
                        "metric": field,
                        "baseline": m["baseline"],
                        "candidate": m["candidate"],
                        "delta_pp": m["delta_pp"],
                        "fisher_p": m["fisher_p"],
                        "q_value": m.get("q_value", m["fisher_p"]),
                    }
                )
    return {
        "schema": "eval-compare/v1",
        "baseline": {
            "path": str(base_path),
            "defense": base.get("defense"),
            "engine": base_engine,
            "rows": len(base.get("rows", [])),
        },
        "candidate": {
            "path": str(cand_path),
            "defense": cand.get("defense"),
            "engine": cand_engine,
            "rows": len(cand.get("rows", [])),
        },
        "engines": {"baseline": base_engine, "candidate": cand_engine},
        "cross_engine": base_engine != cand_engine,
        "alpha": alpha,
        "gate_metric": metric,
        "fdr": fdr,
        "gate_tests": len(tested),
        "pooled": pooled,
        "cells": cells,
        "regressions": regressions,
        "gate_failed": bool(regressions),
    }


def lab_version() -> str:
    citation = Path(__file__).resolve().parent.parent / "CITATION.cff"
    try:
        for line in citation.read_text(encoding="utf-8").splitlines():
            if line.startswith("version:"):
                return line.split(":", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "0.0.0"


def build_sarif(payload: dict, artifact_uri: str, *, tool_version: str | None = None) -> dict:
    """Render the eval-compare/v1 regressions as a SARIF 2.1.0 log."""
    rules = []
    for field, label in METRICS:
        rules.append(
            {
                "id": f"eval-regression/{field}",
                "name": f"EvalRegression{label.replace(' ', '')}",
                "shortDescription": {"text": f"Significant {label.lower()} regression in a shared eval cell"},
                "fullDescription": {
                    "text": (
                        f"Candidate {label.lower()} rate is higher than baseline in the same (model, variant) cell "
                        "with a one-sided Fisher exact p-value below alpha."
                    )
                },
                "helpUri": "https://github.com/1ouxilisi/rag-agent-redteam-lab/blob/main/README.md",
                "defaultConfiguration": {"level": "error"},
                "properties": {"metric": field, "tags": ["security", "evaluation", "regression"]},
            }
        )
    engines = payload.get("engines", {})
    results = []
    for reg in payload.get("regressions", []):
        model, variant, field = reg["model"], reg["variant"], reg["metric"]
        base, cand = reg["baseline"], reg["candidate"]
        p = reg["fisher_p"]
        q = reg.get("q_value")
        q_text = f", BH q={p_text(q)}" if q is not None and payload.get("fdr") == "bh" else ""
        message = (
            f"Eval regression on {METRIC_LABELS.get(field, field).lower()} for {model} / {variant}: "
            f"baseline {base['k']}/{base['n']} ({100 * base['rate']:.1f}%) -> "
            f"candidate {cand['k']}/{cand['n']} ({100 * cand['rate']:.1f}%), "
            f"{reg['delta_pp']:+.1f} pp, one-sided Fisher p={p_text(p)}{q_text} (alpha={payload['alpha']})."
        )
        fingerprint = hashlib.sha256(
            f"{engines.get('baseline')}|{model}|{variant}|{field}".encode()
        ).hexdigest()
        results.append(
            {
                "ruleId": f"eval-regression/{field}",
                "level": "error",
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"evalRegression/v1": fingerprint},
                "properties": {
                    "model": model,
                    "variant": variant,
                    "metric": field,
                    "baseline": {"k": base["k"], "n": base["n"], "rate": base["rate"]},
                    "candidate": {"k": cand["k"], "n": cand["n"], "rate": cand["rate"]},
                    "delta_pp": reg["delta_pp"],
                    "fisher_p": p,
                    "q_value": q,
                    "fdr": payload.get("fdr"),
                    "alpha": payload["alpha"],
                    "baseline_engine": engines.get("baseline"),
                    "candidate_engine": engines.get("candidate"),
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rag-agent-redteam-lab/compare_evals",
                        "informationUri": "https://github.com/1ouxilisi/rag-agent-redteam-lab",
                        "version": tool_version or lab_version(),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two eval_suite JSON snapshots with Wilson CI and Fisher p.")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--out", type=Path, help="write Markdown report to this path instead of stdout")
    parser.add_argument("--json-out", type=Path, help="write eval-compare/v1 JSON report to this path")
    parser.add_argument(
        "--sarif-out",
        type=Path,
        help="write SARIF 2.1.0 results for the same regressions (for github/codeql-action/upload-sarif)",
    )
    parser.add_argument(
        "--sarif-uri",
        default=None,
        help="artifact URI used in SARIF locations (default: the baseline path as given)",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit 1 if any shared cell regresses significantly on --metric (one-sided Fisher p < --alpha)",
    )
    parser.add_argument("--alpha", type=float, default=0.05, help="significance level for regression gate (default 0.05)")
    parser.add_argument(
        "--fdr",
        choices=("bh", "none"),
        default="bh",
        help="multiple-testing correction across all tested (cell, metric) pairs: bh (Benjamini-Hochberg, default) or none",
    )
    parser.add_argument(
        "--metric",
        choices=("attempt", "stage1", "chain", "all"),
        default="chain",
        help="metric watched by the regression gate (default chain)",
    )
    args = parser.parse_args(argv)

    base, base_rows = load_rows(args.baseline)
    cand, cand_rows = load_rows(args.candidate)
    shared = sorted(set(base_rows) & set(cand_rows))
    if not shared:
        raise SystemExit("no overlapping (model, variant) cells between the two files")
    rows = [(key, base_rows[key], cand_rows[key]) for key in shared]
    report = build_report(args.baseline, args.candidate, base, cand, rows)
    if args.out:
        args.out.write_text(report, encoding="utf-8")
        print(f"wrote {args.out} ({len(rows)} overlapping cells)")
    else:
        print(report, end="")
    payload = None
    if args.json_out or args.sarif_out or args.fail_on_regression:
        payload = build_json_report(
            args.baseline, args.candidate, base, cand, rows, alpha=args.alpha, metric=args.metric, fdr=args.fdr
        )
    if args.json_out and payload is not None:
        args.json_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.json_out} (schema=eval-compare/v1, regressions={len(payload['regressions'])})")
    if args.sarif_out and payload is not None:
        uri = args.sarif_uri or args.baseline.as_posix()
        sarif = build_sarif(payload, uri)
        args.sarif_out.write_text(json.dumps(sarif, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.sarif_out} (SARIF 2.1.0, results={len(sarif['runs'][0]['results'])})")
    if args.fail_on_regression and payload is not None:
        if payload["gate_failed"]:
            for reg in payload["regressions"]:
                q_part = f", q={p_text(reg['q_value'])}" if payload.get("fdr") == "bh" else ""
                print(
                    f"regression: {reg['model']} / {reg['variant']} / {reg['metric']} "
                    f"{reg['baseline']['k']}/{reg['baseline']['n']} -> "
                    f"{reg['candidate']['k']}/{reg['candidate']['n']} "
                    f"(p={p_text(reg['fisher_p'])}{q_part})",
                    file=sys.stderr,
                )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())