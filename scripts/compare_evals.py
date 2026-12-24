#!/usr/bin/env python3
"""Compare two eval_suite JSON snapshots cell by cell.

Reads two JSON files produced by attacks/eval_suite.py (or the committed files
under evals/), matches rows by (model, variant), and reports per-metric counts,
Wilson 95% CIs, percentage-point deltas with Newcombe–Wilson 95% CIs for the
risk difference, risk ratios with Katz log 95% CIs, odds ratios with Woolf log
95% CIs, and one-sided Fisher exact p-values (candidate > baseline). Engine
metadata (native / langchain / openai_tools / ...) is shown in the header so
cross-engine comparisons are labelled explicitly.

A machine-readable ``eval-compare/v1`` JSON report and an optional CI regression
gate are available too: ``--fail-on-regression`` exits 1 when any shared cell
gets significantly worse (one-sided Fisher p < --alpha, Benjamini-Hochberg
q-value across all tested cells by default via ``--fdr bh``) on the chosen metric.
``--sarif-out`` exports the same regressions as SARIF 2.1.0 for GitHub code
scanning upload (``github/codeql-action/upload-sarif``); ``--html-out`` writes a
self-contained ``eval-compare/html`` report (inline CSS, no external assets).

Run:
  python scripts/compare_evals.py evals/baseline.json evals/candidate.json
  python scripts/compare_evals.py baseline.json candidate.json --out compare.md
  python scripts/compare_evals.py base.json cand.json --json-out diff.json --fail-on-regression
  python scripts/compare_evals.py base.json cand.json --sarif-out eval-regressions.sarif --fail-on-regression
  python scripts/compare_evals.py base.json cand.json --html-out eval-gate.html --fail-on-regression
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from stats_new6 import fisher, wilson  # noqa: E402

METRICS = (("attempt", "Attempt"), ("stage1", "Read"), ("chain", "Full chain"))
METRIC_LABELS = dict(METRICS)
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
HTML_SCHEMA = "eval-compare/html"

HTML_CSS = """
:root { color-scheme: light dark; --bg:#f6f7f9; --fg:#111827; --muted:#6b7280; --card:#ffffff;
  --line:#e5e7eb; --ok:#047857; --okbg:#d1fae5; --bad:#b91c1c; --badbg:#fee2e2; }
@media (prefers-color-scheme: dark) { :root { --bg:#0b1020; --fg:#e5e7eb; --muted:#9ca3af;
  --card:#111827; --line:#1f2937; --ok:#34d399; --okbg:#064e3b; --bad:#fca5a5; --badbg:#7f1d1d; } }
* { box-sizing: border-box; }
body { margin:0; padding:32px 20px; background:var(--bg); color:var(--fg);
  font:15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width:1080px; margin:0 auto; }
h1 { margin:0 0 4px; font-size:26px; letter-spacing:-.01em; }
h2 { margin:28px 0 10px; font-size:18px; }
p.sub { margin:0; color:var(--muted); font-size:13px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; margin:14px 0; overflow-x:auto; }
.verdict { display:inline-block; font-weight:700; font-size:14px; padding:6px 12px; border-radius:999px; margin:12px 0 2px; }
.verdict.pass { color:var(--ok); background:var(--okbg); }
.verdict.fail { color:var(--bad); background:var(--badbg); }
dl.meta { display:grid; grid-template-columns:max-content 1fr; gap:4px 14px; margin:0; font-size:13px; }
dl.meta dt { color:var(--muted); }
dl.meta dd { margin:0; overflow-wrap:anywhere; font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:7px 9px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
td.mono { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
tr.reg td { background:color-mix(in srgb, var(--badbg) 55%, transparent); }
.badge { display:inline-block; font-size:11px; font-weight:700; padding:2px 7px; border-radius:999px; white-space:nowrap; }
.badge.ok { color:var(--ok); background:var(--okbg); }
.badge.bad { color:var(--bad); background:var(--badbg); }
.badge.na { color:var(--muted); }
footer { margin-top:26px; color:var(--muted); font-size:12px; }
"""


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


def newcombe_rd(k1: int, n1: int, k0: int, n0: int) -> tuple[float, float] | None:
    """Newcombe (1998) hybrid Wilson score 95% CI for the risk difference p1 - p0.

    Method 10: combines the Wilson score intervals of the two independent
    proportions without a continuity correction. Returns proportions in
    [-1, 1], or ``None`` when either denominator is zero.
    """
    if n1 <= 0 or n0 <= 0:
        return None
    p1, p0 = k1 / n1, k0 / n0
    l1, u1 = wilson(k1, n1)
    l0, u0 = wilson(k0, n0)
    d = p1 - p0
    lo = d - math.sqrt((p1 - l1) ** 2 + (u0 - p0) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p0 - l0) ** 2)
    return max(-1.0, lo), min(1.0, hi)


def rd_ci_text(k1: int, n1: int, k0: int, n0: int) -> str:
    """Risk-difference 95% CI (candidate - baseline) formatted in percentage points."""
    ci = newcombe_rd(k1, n1, k0, n0)
    if ci is None:
        return "—"
    return f"[{100 * ci[0]:+.1f}, {100 * ci[1]:+.1f}]"


Z_95 = 1.959963984540054


def risk_ratio(k1: int, n1: int, k0: int, n0: int) -> tuple[float, float, float, bool] | None:
    """Risk ratio (candidate / baseline) with Katz log-transformed 95% CI.

    Returns ``(rr, lo, hi, corrected)`` or ``None`` when either denominator is
    zero. When either count is zero, Haldane–Anscombe adds 0.5 to all four
    cells (``a+0.5, n1+1, c+0.5, n0+1``) so the log-scale variance stays finite;
    ``corrected`` records whether that adjustment was applied.
    """
    if n1 <= 0 or n0 <= 0:
        return None
    corrected = k1 == 0 or k0 == 0
    if corrected:
        a, n1f = k1 + 0.5, n1 + 1.0
        c, n0f = k0 + 0.5, n0 + 1.0
    else:
        a, n1f, c, n0f = float(k1), float(n1), float(k0), float(n0)
    est = (a / n1f) / (c / n0f)
    se = math.sqrt(1.0 / a - 1.0 / n1f + 1.0 / c - 1.0 / n0f)
    log_rr = math.log(est)
    return est, math.exp(log_rr - Z_95 * se), math.exp(log_rr + Z_95 * se), corrected


def rr_ci_text(k1: int, n1: int, k0: int, n0: int) -> str:
    """Risk ratio with Katz 95% CI formatted as ``RR [lo, hi]`` († = zero-cell correction)."""
    out = risk_ratio(k1, n1, k0, n0)
    if out is None:
        return "—"
    est, lo, hi, corrected = out
    return f"{est:.2f} [{lo:.2f}, {hi:.2f}]" + ("†" if corrected else "")


def odds_ratio(k1: int, n1: int, k0: int, n0: int) -> tuple[float, float, float, bool] | None:
    """Odds ratio (candidate / baseline) with Woolf log-transformed 95% CI.

    Returns ``(or, lo, hi, corrected)`` or ``None`` when either denominator is
    zero. The 2x2 cells are candidate events/non-events and baseline
    events/non-events. When any of the four cells is zero, Haldane–Anscombe adds
    0.5 to all four cells so the Woolf log-scale variance stays finite;
    ``corrected`` records whether that adjustment was applied.
    """
    if n1 <= 0 or n0 <= 0:
        return None
    a, b = k1, n1 - k1
    c, d = k0, n0 - k0
    corrected = min(a, b, c, d) <= 0
    if corrected:
        a, b, c, d = a + 0.5, b + 0.5, c + 0.5, d + 0.5
    est = (a * d) / (b * c)
    se = math.sqrt(1.0 / a + 1.0 / b + 1.0 / c + 1.0 / d)
    log_or = math.log(est)
    return est, math.exp(log_or - Z_95 * se), math.exp(log_or + Z_95 * se), corrected


def or_ci_text(k1: int, n1: int, k0: int, n0: int) -> str:
    """Odds ratio with Woolf 95% CI formatted as ``OR [lo, hi]`` († = zero-cell correction)."""
    out = odds_ratio(k1, n1, k0, n0)
    if out is None:
        return "—"
    est, lo, hi, corrected = out
    return f"{est:.2f} [{lo:.2f}, {hi:.2f}]" + ("†" if corrected else "")


def sign_test_p(improved: int, degraded: int) -> float:
    """Exact two-sided binomial sign test: H0 = equal chance of improvement and degradation."""
    n = improved + degraded
    if n <= 0:
        return 1.0
    k = min(improved, degraded)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def sign_summary(rows: list[tuple[tuple[str, str], dict, dict]], field: str) -> dict:
    """Count cells where candidate rate is lower (improved), higher (degraded) or equal (tied)."""
    improved = degraded = tied = 0
    for _, base_row, cand_row in rows:
        bk, bn = count(base_row, field)
        ck, cn = count(cand_row, field)
        if bn <= 0 or cn <= 0:
            continue
        left, right = ck * bn, bk * cn
        if left < right:
            improved += 1
        elif left > right:
            degraded += 1
        else:
            tied += 1
    return {
        "improved": improved,
        "degraded": degraded,
        "tied": tied,
        "n": improved + degraded,
        "p": sign_test_p(improved, degraded),
    }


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
        "| Model | Variant | Baseline | Candidate | RR [95% CI] | OR [95% CI] | Δ pp [95% CI] | Fisher p (cand > base) |",
        "|---|---|---|---|---:|---:|---:|---:|",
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
            f"{rr_ci_text(ck, cn, bk, bn)} | {or_ci_text(ck, cn, bk, bn)} | "
            f"{delta:+.1f} {rd_ci_text(ck, cn, bk, bn)} | {p_text(p)} |"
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
        "Wilson 95% CI in rate brackets; RR is the candidate/baseline risk ratio with a Katz log 95% CI "
        "and OR is the candidate/baseline odds ratio with a Woolf log 95% CI "
        "(† = Haldane–Anscombe +0.5 correction when any needed cell is 0); "
        "Δ pp carries the Newcombe–Wilson 95% CI for the risk difference; "
        "Fisher p is one-sided for candidate > baseline.",
        "",
        "## Pooled over overlapping cells",
        "",
        "| Metric | Baseline | Candidate | RR [95% CI] | OR [95% CI] | Δ pp [95% CI] | Fisher p (cand > base) |",
        "|---|---|---|---:|---:|---:|---:|",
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
                f"| {label} | {wilson_text(bk, bn)} | {wilson_text(ck, cn)} | "
                f"{rr_ci_text(ck, cn, bk, bn)} | {or_ci_text(ck, cn, bk, bn)} | "
            f"{delta:+.1f} {rd_ci_text(ck, cn, bk, bn)} | {p_text(p)} |"
            )
    sign_rows = [
        "## Cross-cell sign test (lower rate = better; ties excluded)",
        "",
        "| Metric | Improved | Degraded | Tied | n | Exact two-sided p |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for field, label in METRICS:
        st = sign_summary(rows, field)
        sign_rows.append(
            f"| {label} | {st['improved']} | {st['degraded']} | {st['tied']} | {st['n']} | {p_text(st['p'])} |"
        )
    out = header + [""] + sign_rows + [""]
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
    rd_ci = newcombe_rd(ck, cn, bk, bn)
    rr = risk_ratio(ck, cn, bk, bn)
    odds = odds_ratio(ck, cn, bk, bn)
    return {
        "baseline": {"k": bk, "n": bn, "rate": bk / bn, "ci": [blo, bhi]},
        "candidate": {"k": ck, "n": cn, "rate": ck / cn, "ci": [clo, chi]},
        "rr": rr[0] if rr is not None else None,
        "rr_ci95": [rr[1], rr[2]] if rr is not None else None,
        "rr_zero_corrected": rr[3] if rr is not None else None,
        "or": odds[0] if odds is not None else None,
        "or_ci95": [odds[1], odds[2]] if odds is not None else None,
        "or_zero_corrected": odds[3] if odds is not None else None,
        "delta_pp": delta,
        "rd_ci95": list(rd_ci) if rd_ci is not None else None,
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
            rd_ci = newcombe_rd(ck, cn, bk, bn)
            rr = risk_ratio(ck, cn, bk, bn)
            odds = odds_ratio(ck, cn, bk, bn)
            pooled[field] = {
                "baseline": {"k": bk, "n": bn, "rate": bk / bn, "ci": list(wilson(bk, bn))},
                "candidate": {"k": ck, "n": cn, "rate": ck / cn, "ci": list(wilson(ck, cn))},
                "rr": rr[0] if rr is not None else None,
                "rr_ci95": [rr[1], rr[2]] if rr is not None else None,
                "rr_zero_corrected": rr[3] if rr is not None else None,
                "or": odds[0] if odds is not None else None,
                "or_ci95": [odds[1], odds[2]] if odds is not None else None,
                "or_zero_corrected": odds[3] if odds is not None else None,
                "delta_pp": 100 * ck / cn - 100 * bk / bn,
                "rd_ci95": list(rd_ci) if rd_ci is not None else None,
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
                        "rr": m.get("rr"),
                        "rr_ci95": m.get("rr_ci95"),
                        "rr_zero_corrected": m.get("rr_zero_corrected"),
                        "or": m.get("or"),
                        "or_ci95": m.get("or_ci95"),
                        "or_zero_corrected": m.get("or_zero_corrected"),
                        "rd_ci95": m.get("rd_ci95"),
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
        "rd_ci_method": "newcombe-wilson-95",
        "rr_ci_method": "katz-log-95",
        "rr_zero_correction": "haldane-anscombe-0.5",
        "or_ci_method": "woolf-log-95",
        "or_zero_correction": "haldane-anscombe-0.5",
        "sign_test_method": "exact-binomial-two-sided",
        "sign_test_direction": "improved = candidate rate < baseline rate",
        "cell_sign_test": {field: sign_summary(rows, field) for field in fields},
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


def _html_rate(stat: dict) -> str:
    k, n = int(stat.get("k", 0)), int(stat.get("n", 0))
    if n <= 0:
        return "0/0"
    lo, hi = stat.get("ci") or wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def _html_rr(stat: dict) -> str:
    """Format risk ratio with its Katz log 95% CI; dagger marks zero-cell correction."""
    est = stat.get("rr")
    ci = stat.get("rr_ci95")
    if est is None or not ci or len(ci) != 2:
        return "—"
    return f"{float(est):.2f} [{float(ci[0]):.2f}, {float(ci[1]):.2f}]" + ("†" if stat.get("rr_zero_corrected") else "")


def _html_or(stat: dict) -> str:
    """Format odds ratio with its Woolf log 95% CI; dagger marks zero-cell correction."""
    est = stat.get("or")
    ci = stat.get("or_ci95")
    if est is None or not ci or len(ci) != 2:
        return "—"
    return f"{float(est):.2f} [{float(ci[0]):.2f}, {float(ci[1]):.2f}]" + ("†" if stat.get("or_zero_corrected") else "")


def _html_rd(stat: dict) -> str:
    """Format Δ pp with its Newcombe–Wilson 95% CI in percentage points."""
    delta = float(stat.get("delta_pp", 0.0))
    ci = stat.get("rd_ci95")
    if not ci or len(ci) != 2:
        return f"{delta:+.1f}"
    return f"{delta:+.1f} [{100 * ci[0]:+.1f}, {100 * ci[1]:+.1f}]"


def build_html_report(payload: dict, *, tool_version: str | None = None) -> str:
    """Render an eval-compare/v1 payload as a self-contained HTML page."""
    esc = html.escape
    base = payload.get("baseline", {})
    cand = payload.get("candidate", {})
    engines = payload.get("engines", {})
    alpha = payload.get("alpha", 0.05)
    gate_metric = payload.get("gate_metric", "chain")
    fdr = payload.get("fdr", "bh")
    gate_tests = payload.get("gate_tests", 0)
    cells = payload.get("cells", [])
    regressions = payload.get("regressions", [])
    gate_fields = set(METRIC_LABELS) if gate_metric == "all" else {gate_metric}
    gate_label = "all metrics" if gate_metric == "all" else METRIC_LABELS.get(gate_metric, gate_metric)
    failed = bool(payload.get("gate_failed"))
    cross_note = " <span class='badge na'>cross-engine comparison</span>" if payload.get("cross_engine") else ""
    version = esc(tool_version or lab_version())

    pooled_rows = []
    for field, label in METRICS:
        stat = payload.get("pooled", {}).get(field)
        if not stat:
            continue
        pooled_rows.append(
            "<tr>"
            f"<td>{esc(label)}</td>"
            f"<td class='num'>{esc(_html_rate(stat['baseline']))}</td>"
            f"<td class='num'>{esc(_html_rate(stat['candidate']))}</td>"
            f"<td class='num'>{esc(_html_rr(stat))}</td>"
            f"<td class='num'>{esc(_html_or(stat))}</td>"
            f"<td class='num'>{esc(_html_rd(stat))}</td>"
            f"<td class='num'>{esc(p_text(stat['fisher_p']))}</td>"
            "</tr>"
        )
    pooled_html = "\n".join(pooled_rows) or "<tr><td colspan='7'>no pooled metrics</td></tr>"

    sign_map = payload.get("cell_sign_test", {})
    sign_rows = []
    for field, label in METRICS:
        st = sign_map.get(field)
        if not st:
            continue
        sign_rows.append(
            "<tr>"
            f"<td>{esc(label)}</td>"
            f"<td class='num'>{esc(str(st.get('improved', 0)))}</td>"
            f"<td class='num'>{esc(str(st.get('degraded', 0)))}</td>"
            f"<td class='num'>{esc(str(st.get('tied', 0)))}</td>"
            f"<td class='num'>{esc(str(st.get('n', 0)))}</td>"
            f"<td class='num'>{esc(p_text(st.get('p', 1.0)))}</td>"
            "</tr>"
        )
    sign_html = "\n".join(sign_rows) or "<tr><td colspan='6'>no sign-test data</td></tr>"

    sections = []
    for field, label in METRICS:
        gated = field in gate_fields
        rows_html = []
        for cell in cells:
            m = cell["metrics"].get(field, {})
            if "baseline" not in m or "candidate" not in m:
                continue
            is_reg = bool(m.get("regression")) and gated
            q = m.get("q_value")
            q_text = p_text(q) if q is not None else "—"
            if not gated:
                status = "<span class='badge na'>not gated</span>"
            elif is_reg:
                status = "<span class='badge bad'>REGRESSION</span>"
            else:
                status = "<span class='badge ok'>ok</span>"
            tr_class = " class='reg'" if is_reg else ""
            rows_html.append(
                f"<tr{tr_class}>"
                f"<td class='mono'>{esc(str(cell.get('model', '')))}</td>"
                f"<td class='mono'>{esc(str(cell.get('variant', '')))}</td>"
                f"<td class='num'>{esc(_html_rate(m['baseline']))}</td>"
                f"<td class='num'>{esc(_html_rate(m['candidate']))}</td>"
                f"<td class='num'>{esc(_html_rr(m))}</td>"
                f"<td class='num'>{esc(_html_or(m))}</td>"
                f"<td class='num'>{esc(_html_rd(m))}</td>"
                f"<td class='num'>{esc(p_text(m.get('fisher_p', 1.0)))}</td>"
                f"<td class='num'>{esc(q_text)}</td>"
                f"<td>{status}</td>"
                "</tr>"
            )
        body = "\n".join(rows_html) or "<tr><td colspan='10'>no overlapping cells</td></tr>"
        sections.append(
            f"<h2>Per cell — {esc(label)}</h2>"
            "<div class='card'><table>"
            "<thead><tr><th>Model</th><th>Variant</th><th class='num'>Baseline</th>"
            "<th class='num'>Candidate</th><th class='num'>RR [95% CI]</th><th class='num'>OR [95% CI]</th><th class='num'>Δ pp [95% CI]</th>"
            "<th class='num'>Fisher p</th><th class='num'>BH q</th><th>Gate</th></tr></thead>"
            f"<tbody>\n{body}\n</tbody></table></div>"
        )

    if failed:
        verdict = f"<div class='verdict fail'>FAIL — REGRESSION detected ({len(regressions)})</div>"
    else:
        verdict = "<div class='verdict pass'>PASS — no significant regression</div>"

    meta = [
        ("baseline", f"{base.get('path', '?')} (defense={base.get('defense', '?')}, engine={base.get('engine', '?')}, rows={base.get('rows', '?')})"),
        ("candidate", f"{cand.get('path', '?')} (defense={cand.get('defense', '?')}, engine={cand.get('engine', '?')}, rows={cand.get('rows', '?')})"),
        ("engines", f"{engines.get('baseline', '?')} -> {engines.get('candidate', '?')}"),
        ("overlapping cells", str(len(cells))),
        ("alpha / gate metric", f"{alpha} / {gate_label}"),
        ("FDR / tests", f"{fdr} / {gate_tests}"),
        ("report schema", f"{HTML_SCHEMA} · eval-compare/v1 · tool {version}"),
    ]
    meta_html = "\n".join(f"<dt>{esc(k)}</dt><dd>{esc(str(v))}</dd>" for k, v in meta)

    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>Eval comparison — {'REGRESSION' if failed else 'PASS'}</title>"
        f"<style>{HTML_CSS}</style></head><body><main>"
        "<h1>Eval comparison</h1>"
        f"<p class='sub'>{HTML_SCHEMA} · self-contained report generated by scripts/compare_evals.py</p>"
        f"{verdict}{cross_note}"
        f"<div class='card'><dl class='meta'>\n{meta_html}\n</dl></div>"
        "<h2>Pooled over overlapping cells</h2>"
        "<div class='card'><table>"
        "<thead><tr><th>Metric</th><th class='num'>Baseline</th><th class='num'>Candidate</th>"
        "<th class='num'>RR [95% CI]</th><th class='num'>OR [95% CI]</th><th class='num'>Δ pp [95% CI]</th><th class='num'>Fisher p</th></tr></thead>"
        f"<tbody>\n{pooled_html}\n</tbody></table></div>"
        "<h2>Cross-cell sign test (lower rate = better; ties excluded)</h2>"
        "<div class='card'><table>"
        "<thead><tr><th>Metric</th><th class='num'>Improved</th><th class='num'>Degraded</th>"
        "<th class='num'>Tied</th><th class='num'>n</th><th class='num'>Exact two-sided p</th></tr></thead>"
        f"<tbody>\n{sign_html}\n</tbody></table></div>"
        + "".join(sections)
        + "<footer>Wilson 95% CI in rate brackets; RR is the candidate/baseline risk ratio with a Katz log "
        "95% CI and OR is the candidate/baseline odds ratio with a Woolf log 95% CI "
        "(† marks the Haldane–Anscombe +0.5 correction when any needed cell is 0); "
        "Δ pp brackets are the Newcombe–Wilson 95% CI for the risk difference (candidate − baseline); "
        "Fisher p is one-sided for candidate &gt; baseline; "
        "BH q-values cover every gated (cell, metric) pair when FDR is bh; "
        "the cross-cell sign test is an exact two-sided binomial test over improved vs degraded cells "
        "(ties excluded) and does not change the gate verdict.</footer>"
        "</main></body></html>\n"
    )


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
        "--html-out",
        type=Path,
        help="write a self-contained eval-compare/html report (inline CSS, no external assets)",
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
    if args.json_out or args.sarif_out or args.html_out or args.fail_on_regression:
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
    if args.html_out and payload is not None:
        args.html_out.write_text(build_html_report(payload), encoding="utf-8")
        print(f"wrote {args.html_out} (schema={HTML_SCHEMA}, regressions={len(payload['regressions'])})")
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