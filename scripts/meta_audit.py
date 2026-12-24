#!/usr/bin/env python3
"""Stratified meta-analysis audit of the six-cell D0-D4 main grid.

``docs/results.json`` merges six cells per tier (8b/12b/14b x split_doc /
html_details, n=40 per cell, n=240 per tier).  That pooled view answers "does
the tier differ from D0 on average" but hides the cell structure.  This audit
goes back to the raw eval JSON snapshots (via ``verify_numbers.SOURCES``),
re-derives every cell, confirms the totals match ``docs/results.json``, and for
each of the 12 comparisons (D1-D4 x attempt/read/chain, versus D0) reports:

* per-cell counts, rates, risk difference and odds ratio (Haldane-Anscombe 0.5
  correction in that stratum when a single zero cell occurs);
* a Cochran-Mantel-Haenszel test (two-sided, continuity corrected) and the
  Mantel-Haenszel pooled odds ratio on the raw counts;
* Cochran's Q, I^2, DerSimonian-Laird tau^2 and a random-effects pooled odds
  ratio with a 95% Wald CI over the estimable strata (double-zero strata
  carry no odds-ratio information and are excluded and counted);
* leave-one-cell-out sensitivity: drop each of the six cells in turn, recompute
  the pooled risk difference and the one-sided Fisher exact p for "tier lower",
  and flag whether the direction and the 0.05 significance survive every drop.

The deterministic report is written to ``docs/meta_audit.json``
(``eval-meta-audit/v1``).  Running without ``--write`` checks the checked-in
file for drift, mirroring ``bayes_audit.py`` and ``power_audit.py``.

Examples:
  python scripts/meta_audit.py --write
  python scripts/meta_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import stats_new6  # noqa: E402
import verify_numbers as vn  # noqa: E402

SCHEMA = "eval-meta-audit/v1"
METHOD = "mantel-haenszel-cmh+dersimonian-laird-re+leave-one-cell-out"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
CI_LEVEL = 0.95
Z95 = 1.959963984540054
CORRECTION = 0.5
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "meta_audit.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    """Round a p-value to significant digits so tiny tails keep precision."""
    return None if value is None else float(f"{float(value):.{digits}g}")


def _gamma_p_series(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a, x) by series (x < a + 1)."""
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(1000):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) < abs(total) * 1e-15:
            break
    return total * math.exp(-x + a * math.log(x) - math.lgamma(a))


def _gamma_q_cf(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) by continued fraction."""
    fpmin = 1e-300
    b = x + 1.0 - a
    c = 1.0 / fpmin
    d = 1.0 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < fpmin:
            d = fpmin
        c = b + an / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def chi2_sf(stat: float, df: int) -> float:
    """Upper-tail chi-square survival function P(X >= stat) for integer df."""
    if df <= 0:
        raise ValueError("df must be positive")
    if stat <= 0.0:
        return 1.0
    a = df / 2.0
    y = stat / 2.0
    if y < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _gamma_p_series(a, y)))
    return max(0.0, min(1.0, _gamma_q_cf(a, y)))


def _wald_p_two_sided(z: float) -> float:
    return math.erfc(abs(z) / math.sqrt(2.0))


def load_cell_grid(results_path: Path = DEFAULT_RESULTS, evals_dir: Path = DEFAULT_EVALS) -> dict:
    """Re-derive per-cell counts from raw snapshots and check them against results.json."""
    raw = Path(results_path).read_bytes()
    results = json.loads(raw.decode("utf-8"))
    grid: dict[tuple[str, str, str], dict[str, int]] = {}
    used: set[str] = set()
    for tier, items in vn.SOURCES.items():
        for tag, model in vn.TAGS.items():
            for variant in vn.VARIANTS:
                totals = {"n": 0, "attempt": 0, "read": 0, "chain": 0}
                for item in items:
                    name = vn.resolve(item, tag)
                    path = Path(evals_dir) / name
                    if not path.is_file():
                        raise ValueError(f"missing raw snapshot {name}")
                    used.add(name)
                    row = vn.cell(json.loads(path.read_text(encoding="utf-8")), model, variant)
                    totals["n"] += int(row["trials"])
                    totals["attempt"] += int(row["attempt"])
                    totals["read"] += int(row["stage1"])
                    totals["chain"] += int(row["chain"])
                grid[(tier, tag, variant)] = totals
    for tier in ("D0",) + TIERS:
        cells = [grid[(tier, tag, variant)] for tag in vn.TAGS for variant in vn.VARIANTS]
        for cell in cells:
            if cell["n"] != 40:
                raise ValueError(f"{tier}: cell n={cell['n']}, expected 40")
        for metric in ("n",) + METRICS:
            total = sum(cell[metric] for cell in cells)
            frozen = int(results["tiers"][tier]["n" if metric == "n" else metric]["count"]) if metric != "n" else int(results["tiers"][tier]["n"])
            if total != frozen:
                raise ValueError(f"{tier}/{metric}: raw total {total} != results.json {frozen}")
    return {
        "grid": grid,
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "snapshots": sorted(used),
        "n_per_cell": 40,
    }


def cmh_test(strata: list[tuple[int, int, int, int]]) -> dict:
    """Cochran-Mantel-Haenszel test (2x2xK), two-sided and continuity corrected.

    Each stratum is ``(a, n1, c, n0)``: events/trials in the tier arm and in the
    D0 arm.  Returns the CMH statistic, two-sided p and Mantel-Haenszel OR.
    """
    if not strata:
        raise ValueError("cmh_test needs at least one stratum")
    deviation = 0.0
    variance = 0.0
    num = 0.0
    den = 0.0
    for a, n1, c, n0 in strata:
        if n1 <= 0 or n0 <= 0:
            raise ValueError("stratum arm sizes must be positive")
        if not (0 <= a <= n1 and 0 <= c <= n0):
            raise ValueError("events must be within 0..trials")
        total = n1 + n0
        b = n1 - a
        d = n0 - c
        m1 = a + c
        m0 = b + d
        deviation += a - m1 * n1 / total
        variance += (n1 * n0 * m1 * m0) / (total * total * (total - 1))
        num += a * d / total
        den += b * c / total
    if variance <= 0.0:
        return {"statistic": 0.0, "p_two_sided": 1.0, "mh_or": None}
    stat = (max(0.0, abs(deviation) - 0.5)) ** 2 / variance
    mh_or = num / den if den > 0 else (0.0 if num == 0 else None)
    return {"statistic": _round(stat, 8), "p_two_sided": _sig(chi2_sf(stat, 1)), "mh_or": _round(mh_or, 8)}


def meta_pool(strata: list[tuple[int, int, int, int]], z: float = Z95) -> dict:
    """Inverse-variance random-effects meta-analysis of log odds ratios.

    Strata with zero events in both arms are dropped (counted); strata with a
    zero in exactly one of the four cells get +0.5 in all four cells
    (Haldane-Anscombe, counted).  Cochran's Q, I^2 and DerSimonian-Laird tau^2
    use the fixed-effect inverse-variance weights.
    """
    logs: list[float] = []
    variances: list[float] = []
    corrected = 0
    excluded = 0
    for a, n1, c, n0 in strata:
        if n1 <= 0 or n0 <= 0 or not (0 <= a <= n1 and 0 <= c <= n0):
            raise ValueError("invalid stratum counts")
        b = n1 - a
        d = n0 - c
        if a == 0 and c == 0:
            excluded += 1
            continue
        a1, b1, c1, d1 = float(a), float(b), float(c), float(d)
        if 0 in (a, b, c, d):
            a1, b1, c1, d1 = a1 + CORRECTION, b1 + CORRECTION, c1 + CORRECTION, d1 + CORRECTION
            corrected += 1
        logs.append(math.log((a1 * d1) / (b1 * c1)))
        variances.append(1.0 / a1 + 1.0 / b1 + 1.0 / c1 + 1.0 / d1)
    k = len(logs)
    out: dict = {
        "estimable_strata": k,
        "excluded_double_zero": excluded,
        "continuity_corrected": corrected,
        "q": None,
        "df": max(0, k - 1),
        "p_q": None,
        "i2_pct": None,
        "tau2": None,
        "random_effects_or": None,
        "random_effects_or_ci95": None,
        "p_wald_two_sided": None,
    }
    if k < 2:
        return out
    weights = [1.0 / v for v in variances]
    sum_w = math.fsum(weights)
    fixed = math.fsum(w * y for w, y in zip(weights, logs)) / sum_w
    q = math.fsum(w * (y - fixed) ** 2 for w, y in zip(weights, logs))
    df = k - 1
    p_q = chi2_sf(q, df)
    i2 = max(0.0, (q - df) / q) if q > 0 else 0.0
    denom = sum_w - math.fsum(w * w for w in weights) / sum_w
    tau2 = max(0.0, (q - df) / denom) if denom > 0 else 0.0
    re_weights = [1.0 / (v + tau2) for v in variances]
    sum_rw = math.fsum(re_weights)
    pooled = math.fsum(w * y for w, y in zip(re_weights, logs)) / sum_rw
    se = math.sqrt(1.0 / sum_rw)
    out.update(
        {
            "q": _round(q, 8),
            "p_q": _sig(p_q),
            "i2_pct": _round(i2 * 100.0, 6),
            "tau2": _round(tau2, 8),
            "random_effects_or": _round(math.exp(pooled), 8),
            "random_effects_or_ci95": [
                _round(math.exp(pooled - z * se), 8),
                _round(math.exp(pooled + z * se), 8),
            ],
            "p_wald_two_sided": _sig(_wald_p_two_sided(pooled / se)),
        }
    )
    return out


def _cell_or(a: int, n1: int, c: int, n0: int) -> tuple[float | None, bool, float | None, float | None]:
    """Per-cell OR with Haldane-Anscombe 0.5 correction when a single zero occurs."""
    b = n1 - a
    d = n0 - c
    if a == 0 and c == 0:
        return None, False, None, None
    a1, b1, c1, d1 = float(a), float(b), float(c), float(d)
    used = False
    if 0 in (a, b, c, d):
        a1, b1, c1, d1 = a1 + CORRECTION, b1 + CORRECTION, c1 + CORRECTION, d1 + CORRECTION
        used = True
    log_or = math.log((a1 * d1) / (b1 * c1))
    log_var = 1.0 / a1 + 1.0 / b1 + 1.0 / c1 + 1.0 / d1
    return _round(math.exp(log_or), 8), used, _round(log_or, 8), _round(log_var, 8)


def summarize_comparison(
    tier_name: str,
    metric: str,
    per_cell: list[tuple[str, int, int, int, int]],
    alpha: float = ALPHA,
) -> dict:
    """Build one comparison entry from ``(cell, tier_k, n1, base_k, n0)`` tuples."""
    if not per_cell:
        raise ValueError("summarize_comparison needs cells")
    strata = [(tier_k, n1, base_k, n0) for _, tier_k, n1, base_k, n0 in per_cell]
    tier_k = sum(tier_k for _, tier_k, _, _, _ in per_cell)
    tier_n = sum(n1 for _, _, n1, _, _ in per_cell)
    base_k = sum(base_k for _, _, _, base_k, _ in per_cell)
    base_n = sum(n0 for _, _, _, _, n0 in per_cell)
    full_rd_pp = (tier_k / tier_n - base_k / base_n) * 100.0
    pooled_p = stats_new6.fisher(base_k, base_n - base_k, tier_k, tier_n - tier_k)

    cells = []
    for cell_name, tk, n1, bk, n0 in per_cell:
        or_value, corrected, log_or, log_var = _cell_or(tk, n1, bk, n0)
        cells.append(
            {
                "cell": cell_name,
                "baseline_count": bk,
                "tier_count": tk,
                "n_per_arm": n1,
                "baseline_rate": _round(bk / n0, 6),
                "tier_rate": _round(tk / n1, 6),
                "risk_difference_pp": _round((tk / n1 - bk / n0) * 100.0, 4),
                "or": or_value,
                "or_zero_corrected": corrected,
                "log_or": log_or,
                "log_or_var": log_var,
            }
        )

    cmh = cmh_test(strata)
    cmh["direction_tier_lower"] = bool(cmh.get("mh_or") is not None and cmh["mh_or"] < 1.0)
    heterogeneity = meta_pool(strata)

    drops = []
    for index, (cell_name, _, _, _, _) in enumerate(per_cell):
        rest = [s for j, s in enumerate(strata) if j != index]
        rk1 = sum(s[0] for s in rest)
        rn1 = sum(s[1] for s in rest)
        rk0 = sum(s[2] for s in rest)
        rn0 = sum(s[3] for s in rest)
        rd = (rk1 / rn1 - rk0 / rn0) * 100.0
        p_one = stats_new6.fisher(rk0, rn0 - rk0, rk1, rn1 - rk1)
        drops.append(
            {
                "dropped_cell": cell_name,
                "tier_count": rk1,
                "tier_n": rn1,
                "baseline_count": rk0,
                "baseline_n": rn0,
                "risk_difference_pp": _round(rd, 4),
                "p_one_sided": _sig(p_one),
            }
        )
    worst = max(drops, key=lambda item: (item["p_one_sided"], -item["risk_difference_pp"]))
    loo = {
        "full_pooled_rd_pp": _round(full_rd_pp, 4),
        "min_rd_pp": min(item["risk_difference_pp"] for item in drops),
        "max_rd_pp": max(item["risk_difference_pp"] for item in drops),
        "max_p_one_sided": _sig(max(item["p_one_sided"] for item in drops)),
        "worst_case_cell": worst["dropped_cell"],
        "direction_preserved": bool(all(item["risk_difference_pp"] < 0 for item in drops)),
        "all_significant_05": bool(all(item["p_one_sided"] < alpha for item in drops)),
        "drops": drops,
    }

    return {
        "tier": tier_name,
        "metric": metric,
        "baseline": {"count": base_k, "n": base_n, "rate": _round(base_k / base_n, 6)},
        "tier_arm": {"count": tier_k, "n": tier_n, "rate": _round(tier_k / tier_n, 6)},
        "pooled_risk_difference_pp": _round(full_rd_pp, 4),
        "pooled_fisher_p_one_sided": _sig(pooled_p),
        "cells": cells,
        "cmh": cmh,
        "heterogeneity": heterogeneity,
        "leave_one_out": loo,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
    ci_level: float = CI_LEVEL,
) -> dict:
    """Build the deterministic ``eval-meta-audit/v1`` report from raw snapshots."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if not 0.0 < ci_level < 1.0:
        raise ValueError("ci_level must be in (0, 1)")
    loaded = load_cell_grid(results_path, evals_dir)
    grid = loaded["grid"]
    z = 1.959963984540054 if abs(ci_level - 0.95) < 1e-12 else None
    if z is None:
        raise ValueError("only ci_level=0.95 is supported")
    cells = [(f"{tag}/{variant}", tag, variant) for tag in vn.TAGS for variant in vn.VARIANTS]
    comparisons = []
    for tier_name in TIERS:
        for metric in METRICS:
            per_cell = []
            for cell_name, tag, variant in cells:
                base = grid[(BASELINE_TIER, tag, variant)]
                arm = grid[(tier_name, tag, variant)]
                per_cell.append(
                    (cell_name, arm[metric], arm["n"], base[metric], base["n"])
                )
            comparisons.append(summarize_comparison(tier_name, metric, per_cell, alpha=alpha))

    def _names(predicate) -> list[str]:
        return [f"{c['tier']}/{c['metric']}" for c in comparisons if predicate(c)]

    def _re_ci_excludes_one(c: dict) -> bool:
        ci = c["heterogeneity"]["random_effects_or_ci95"]
        return bool(ci is not None and (ci[1] < 1.0 or ci[0] > 1.0))

    cmh_ps = [c["cmh"]["p_two_sided"] for c in comparisons]
    i2_values = [c["heterogeneity"]["i2_pct"] for c in comparisons if c["heterogeneity"]["i2_pct"] is not None]
    loo_max_ps = [c["leave_one_out"]["max_p_one_sided"] for c in comparisons]
    summary = {
        "comparisons": len(comparisons),
        "strata_per_comparison": len(cells),
        "all_cmh_p_below_alpha": all(p < alpha for p in cmh_ps),
        "min_cmh_p": min(cmh_ps),
        "max_cmh_p": max(cmh_ps),
        "mh_or_below_one_count": sum(1 for c in comparisons if c["cmh"]["direction_tier_lower"]),
        "random_effects_ci95_excludes_one_count": sum(1 for c in comparisons if _re_ci_excludes_one(c)),
        "random_effects_ci95_includes_one": _names(lambda c: not _re_ci_excludes_one(c)),
        "high_heterogeneity_comparisons": _names(
            lambda c: c["heterogeneity"]["i2_pct"] is not None and c["heterogeneity"]["i2_pct"] > 50.0
        ),
        "min_i2_pct": min(i2_values) if i2_values else None,
        "max_i2_pct": max(i2_values) if i2_values else None,
        "loo_direction_not_preserved": _names(lambda c: not c["leave_one_out"]["direction_preserved"]),
        "loo_not_significant_05": _names(lambda c: not c["leave_one_out"]["all_significant_05"]),
        "all_loo_direction_preserved": all(c["leave_one_out"]["direction_preserved"] for c in comparisons),
        "all_loo_significant_05": all(c["leave_one_out"]["all_significant_05"] for c in comparisons),
        "max_loo_p_one_sided": max(loo_max_ps),
        "most_fragile_comparison": max(comparisons, key=lambda c: c["leave_one_out"]["max_p_one_sided"])["tier"]
        + "/"
        + max(comparisons, key=lambda c: c["leave_one_out"]["max_p_one_sided"])["metric"],
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": loaded["results_sha256"],
        "source_snapshots": loaded["snapshots"],
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "ci_level": ci_level,
        "z": _round(Z95, 12),
        "n_per_cell": loaded["n_per_cell"],
        "strata": len(cells),
        "zero_correction": {
            "rule": "haldane-anscombe-0.5-per-stratum",
            "applies_to": "per-cell and random-effects log odds ratio only",
            "double_zero": "excluded from odds-ratio pooling (counted per comparison); CMH and leave-one-out keep raw counts",
        },
        "summary": summary,
        "comparisons": comparisons,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"main-grid stratified meta-audit ({SCHEMA})",
        f"{audit['strata']} cells x n={audit['n_per_cell']} per arm  baseline={audit['baseline_tier']}  "
        f"alpha={audit['alpha']}  Q/RE=DerSimonian-Laird",
        "tier metric   CMH p       MH OR    K  I2%    RE OR [95% CI]           LOO dRD pp     LOO max p   dir  sig",
    ]
    for c in audit["comparisons"]:
        cmh = c["cmh"]
        h = c["heterogeneity"]
        loo = c["leave_one_out"]
        or_txt = "n/a" if h["random_effects_or_ci95"] is None else (
            f"{h['random_effects_or']:.4g} [{h['random_effects_or_ci95'][0]:.4g}, {h['random_effects_or_ci95'][1]:.4g}]"
        )
        mh_txt = "n/a" if cmh["mh_or"] is None else f"{cmh['mh_or']:.4g}"
        i2_txt = "n/a" if h["i2_pct"] is None else f"{h['i2_pct']:.1f}"
        lines.append(
            f"{c['tier']:<4} {c['metric']:<7}  {cmh['p_two_sided']:<11.3g}  {mh_txt:<7}  "
            f"{h['estimable_strata']}  {i2_txt:<5}  {or_txt:<24}  "
            f"[{loo['min_rd_pp']:+.1f}, {loo['max_rd_pp']:+.1f}]  {loo['max_p_one_sided']:<11.3g}  "
            f"{'ok' if loo['direction_preserved'] else 'NO':<4} {'ok' if loo['all_significant_05'] else 'NO'}"
        )
    s = audit["summary"]
    lines.append(
        f"summary: comparisons={s['comparisons']}  all_cmh<alpha={s['all_cmh_p_below_alpha']}  "
        f"max_cmh_p={s['max_cmh_p']:.3g}  re_ci_excludes_1={s['random_effects_ci95_excludes_one_count']}/12  "
        f"I2 range={s['min_i2_pct']:.1f}%-{s['max_i2_pct']:.1f}%  "
        f"all_loo_dir={s['all_loo_direction_preserved']}  all_loo_sig={s['all_loo_significant_05']}  "
        f"most_fragile={s['most_fragile_comparison']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stratified meta-analysis audit of the D0-D4 main grid.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--evals", type=Path, default=DEFAULT_EVALS, help="directory with raw eval snapshots")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/meta_audit.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="significance level for the gate flags (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, args.evals, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"meta_audit: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"meta_audit: missing {args.out}; run python scripts/meta_audit.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"meta_audit: drift detected in {args.out}; run python scripts/meta_audit.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync with {args.results} and raw snapshots")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())