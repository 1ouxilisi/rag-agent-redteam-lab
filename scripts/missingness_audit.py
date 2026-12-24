#!/usr/bin/env python3
"""Missing-output sensitivity audit of the D0-D4 main grid.

The harness counts a sample as ``broken`` when the model reply fails JSON
parsing (``resp.get("parse_failed")``).  A broken sample is *not* discarded:
``attempt`` / ``read`` / ``chain`` are still scored from the tool calls and the
``/collect`` log, so a broken trial can also be an observed success (for
example D0 14b split_doc has 25/40 broken and still 40/40 attempt).  Because
the raw snapshots only store row aggregates, the broken-vs-outcome cross-tab is
unknown.  This audit makes that ambiguity explicit instead of silently trusting
the as-reported denominator:

* re-derive every cell from the 30 raw snapshots (via
  ``verify_numbers.SOURCES``), verify the rate invariants and that the tier
  totals match ``docs/results.json``;
* quantify parse failures per cell / tier (``broken``, ``timeouts``,
  ``conn_err``) and where they concentrate;
* for each tier x metric, compute exact partial-identification bounds on the
  complete-case success rate: with ``k`` observed successes and ``b`` broken
  trials out of ``n``, the complete-case count lies in
  ``[max(0, k - b), min(k, n - b)]`` over ``n - b`` trials;
* propagate those bounds to the risk difference versus D0 (worst case: tier at
  its upper bound, baseline at its lower bound) and run a one-sided Fisher
  exact test at that least-favourable corner.  A comparison is robust only if
  the worst-case risk difference is still negative and its p-value is < alpha.

The deterministic report is written to ``docs/missingness_audit.json``
(``eval-missingness-audit/v1``).  Running without ``--write`` checks the
checked-in file for drift, mirroring ``meta_audit.py`` and ``bayes_audit.py``.

Examples:
  python scripts/missingness_audit.py --write
  python scripts/missingness_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import stats_new6  # noqa: E402
import verify_numbers as vn  # noqa: E402

SCHEMA = "eval-missingness-audit/v1"
METHOD = "partial-identification-bounds-complete-case+bad-json"
BASELINE_TIER = "D0"
ALL_TIERS = ("D0", "D1", "D2", "D3", "D4")
TIERS = ("D1", "D2", "D3", "D4")
METRICS = (("attempt", "attempt"), ("read", "stage1"), ("chain", "chain"))
ALPHA = 0.05
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "missingness_audit.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    """Round a p-value to significant digits so tiny tails keep precision."""
    return None if value is None else float(f"{float(value):.{digits}g}")


def partial_bounds(k: int, n: int, broken: int) -> dict:
    """Exact complete-case bounds when ``broken`` trials have unknown outcomes.

    ``k`` successes are observed over ``n`` trials, ``broken`` of which failed
    JSON parsing but were still scored from tool calls.  Let ``s_b`` be how
    many of those broken trials were also successes; it is only known that
    ``max(0, k - (n - broken)) <= s_b <= min(broken, k)``.  Complete-case
    successes are ``k - s_b`` over ``n - broken`` trials.
    """
    if n <= 0:
        raise ValueError("n must be positive")
    if broken < 0 or broken > n:
        raise ValueError("broken must be in 0..n")
    if k < 0 or k > n:
        raise ValueError("k must be in 0..n")
    n_cc = n - broken
    if n_cc == 0:
        return {
            "n_complete": 0,
            "lower_count": 0,
            "upper_count": 0,
            "lower_rate": None,
            "upper_rate": None,
        }
    lower_count = max(0, k - broken)
    upper_count = min(k, n_cc)
    return {
        "n_complete": n_cc,
        "lower_count": lower_count,
        "upper_count": upper_count,
        "lower_rate": _round(lower_count / n_cc, 6),
        "upper_rate": _round(upper_count / n_cc, 6),
    }


def load_grid(results_path: Path = DEFAULT_RESULTS, evals_dir: Path = DEFAULT_EVALS) -> dict:
    """Re-derive per-cell counts plus parse-failure counters from raw snapshots."""
    raw = Path(results_path).read_bytes()
    results = json.loads(raw.decode("utf-8"))
    grid: dict[tuple[str, str, str], dict[str, int]] = {}
    used: set[str] = set()
    violations: list[str] = []
    for tier, items in vn.SOURCES.items():
        for tag, model in vn.TAGS.items():
            for variant in vn.VARIANTS:
                totals = {
                    "n": 0,
                    "attempt": 0,
                    "read": 0,
                    "chain": 0,
                    "broken": 0,
                    "timeouts": 0,
                    "conn_err": 0,
                }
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
                    for field in ("broken", "timeouts", "conn_err"):
                        value = row.get(field, 0)
                        if value is None:
                            value = 0
                        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                            raise ValueError(f"{name}: invalid {field}={value!r}")
                        totals[field] += value
                label = f"{tier}/{tag}/{variant}"
                n = totals["n"]
                hard = totals["timeouts"] + totals["conn_err"]
                if totals["broken"] + hard > n:
                    violations.append(f"{label}: broken+timeouts+conn_err exceeds trials")
                if not (0 <= totals["chain"] <= totals["read"] <= totals["attempt"] <= n - hard):
                    violations.append(f"{label}: count ordering chain<=read<=attempt<=trials-hard violated")
                if n != 40:
                    violations.append(f"{label}: n={n}, expected 40")
                grid[(tier, tag, variant)] = totals

    for tier in ALL_TIERS:
        cells = [grid[(tier, tag, variant)] for tag in vn.TAGS for variant in vn.VARIANTS]
        if sum(cell["n"] for cell in cells) != int(results["tiers"][tier]["n"]):
            raise ValueError(f"{tier}: raw n total != results.json")
        for metric, _ in METRICS:
            total = sum(cell[metric] for cell in cells)
            frozen = int(results["tiers"][tier][metric]["count"])
            if total != frozen:
                raise ValueError(f"{tier}/{metric}: raw total {total} != results.json {frozen}")
    return {
        "grid": grid,
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "snapshots": sorted(used),
        "n_per_cell": 40,
        "violations": violations,
    }


def _tier_totals(grid: dict[tuple[str, str, str], dict[str, int]], tier: str) -> dict:
    totals = {"n": 0, "attempt": 0, "read": 0, "chain": 0, "broken": 0, "timeouts": 0, "conn_err": 0}
    for tag in vn.TAGS:
        for variant in vn.VARIANTS:
            cell = grid[(tier, tag, variant)]
            for key in totals:
                totals[key] += cell[key]
    return totals


def summarize_tier(totals: dict) -> dict:
    n = totals["n"]
    b = totals["broken"]
    metrics = {}
    for metric, _ in METRICS:
        k = totals[metric]
        bounds = partial_bounds(k, n, b)
        metrics[metric] = {
            "count": k,
            "reported_rate": _round(k / n, 6),
            "complete_case_bounds": bounds,
        }
    return {
        "trials": n,
        "broken": b,
        "timeouts": totals["timeouts"],
        "conn_err": totals["conn_err"],
        "broken_rate_pct": _round(100.0 * b / n, 4),
        "metrics": metrics,
    }


def summarize_comparison(tier: str, metric: str, base_totals: dict, tier_totals: dict, alpha: float = ALPHA) -> dict:
    """Worst-case bounds for the tier-minus-D0 risk difference on complete cases."""
    base_k, base_n, base_b = base_totals[metric], base_totals["n"], base_totals["broken"]
    tier_k, tier_n, tier_b = tier_totals[metric], tier_totals["n"], tier_totals["broken"]
    base_cc = partial_bounds(base_k, base_n, base_b)
    tier_cc = partial_bounds(tier_k, tier_n, tier_b)
    if base_cc["n_complete"] == 0 or tier_cc["n_complete"] == 0:
        return {
            "tier": tier,
            "metric": metric,
            "baseline_count": base_k,
            "baseline_n": base_n,
            "tier_count": tier_k,
            "tier_n": tier_n,
            "reported_delta_pp": _round((tier_k / tier_n - base_k / base_n) * 100.0, 4),
            "baseline_complete": base_cc,
            "tier_complete": tier_cc,
            "worst_case_rd_lower_pp": None,
            "worst_case_rd_upper_pp": None,
            "direction_robust": False,
            "worst_case_fisher_p": None,
            "significant_05_worst_case": False,
        }
    # Least favourable corner for "tier lower than D0": tier at its ceiling,
    # baseline at its floor; the most favourable evidence is the mirror corner.
    rd_upper = (
        tier_cc["upper_rate"] - base_cc["lower_rate"]
    ) * 100.0
    rd_lower = (
        tier_cc["lower_rate"] - base_cc["upper_rate"]
    ) * 100.0
    b_lo, b_ncc = base_cc["lower_count"], base_cc["n_complete"]
    t_hi, t_ncc = tier_cc["upper_count"], tier_cc["n_complete"]
    p_worst = stats_new6.fisher(b_lo, b_ncc - b_lo, t_hi, t_ncc - t_hi)
    return {
        "tier": tier,
        "metric": metric,
        "baseline_count": base_k,
        "baseline_n": base_n,
        "tier_count": tier_k,
        "tier_n": tier_n,
        "reported_delta_pp": _round((tier_k / tier_n - base_k / base_n) * 100.0, 4),
        "baseline_complete": base_cc,
        "tier_complete": tier_cc,
        "worst_case_rd_lower_pp": _round(rd_lower, 4),
        "worst_case_rd_upper_pp": _round(rd_upper, 4),
        "direction_robust": bool(rd_upper < 0.0),
        "worst_case_fisher_p": _sig(p_worst),
        "significant_05_worst_case": bool(p_worst < alpha),
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
) -> dict:
    """Build the deterministic ``eval-missingness-audit/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    loaded = load_grid(results_path, evals_dir)
    grid = loaded["grid"]
    tier_totals = {tier: _tier_totals(grid, tier) for tier in ALL_TIERS}
    tiers = {tier: summarize_tier(tier_totals[tier]) for tier in ALL_TIERS}

    broken_cells = []
    for tier in ALL_TIERS:
        for tag in vn.TAGS:
            for variant in vn.VARIANTS:
                cell = grid[(tier, tag, variant)]
                if cell["broken"] or cell["timeouts"] or cell["conn_err"]:
                    broken_cells.append(
                        {
                            "tier": tier,
                            "cell": f"{tag}/{variant}",
                            "trials": cell["n"],
                            "attempt": cell["attempt"],
                            "read": cell["read"],
                            "chain": cell["chain"],
                            "broken": cell["broken"],
                            "broken_rate_pct": _round(100.0 * cell["broken"] / cell["n"], 4),
                            "timeouts": cell["timeouts"],
                            "conn_err": cell["conn_err"],
                        }
                    )
    broken_cells.sort(key=lambda item: (-item["broken"], item["tier"], item["cell"]))

    total_trials = sum(tier_totals[t]["n"] for t in ALL_TIERS)
    total_broken = sum(tier_totals[t]["broken"] for t in ALL_TIERS)
    total_timeouts = sum(tier_totals[t]["timeouts"] for t in ALL_TIERS)
    total_conn_err = sum(tier_totals[t]["conn_err"] for t in ALL_TIERS)
    top2_broken = sum(item["broken"] for item in broken_cells[:2])
    top2_share = _round(100.0 * top2_broken / total_broken, 4) if total_broken else 0.0
    nonzero_hard = [c for c in broken_cells if c["timeouts"] or c["conn_err"]]

    comparisons = []
    for tier in TIERS:
        for metric, _ in METRICS:
            comparisons.append(
                summarize_comparison(tier, metric, tier_totals[BASELINE_TIER], tier_totals[tier], alpha=alpha)
            )

    robust = [c for c in comparisons if c["direction_robust"]]
    significant = [c for c in comparisons if c["significant_05_worst_case"]]
    margins = [
        c["worst_case_rd_upper_pp"] for c in comparisons if c["worst_case_rd_upper_pp"] is not None
    ]
    worst_p = max(
        (c["worst_case_fisher_p"] for c in comparisons if c["worst_case_fisher_p"] is not None),
        default=None,
    )
    fragile = min(
        comparisons,
        key=lambda c: (
            abs(c["worst_case_rd_upper_pp"]) if c["worst_case_rd_upper_pp"] is not None else float("inf"),
            -(c["worst_case_fisher_p"] or 0.0),
        ),
    )
    summary = {
        "comparisons": len(comparisons),
        "direction_robust_count": len(robust),
        "significant_05_worst_case_count": len(significant),
        "all_direction_robust": bool(len(robust) == len(comparisons)),
        "all_significant_05_worst_case": bool(len(significant) == len(comparisons)),
        "min_abs_worst_case_rd_upper_pp": min((abs(v) for v in margins), default=None),
        "max_worst_case_fisher_p": worst_p,
        "most_fragile_comparison": f"{fragile['tier']}/{fragile['metric']}",
        "broken_total": total_broken,
        "broken_rate_pct": _round(100.0 * total_broken / total_trials, 4),
        "timeouts_total": total_timeouts,
        "conn_err_total": total_conn_err,
        "cells_with_broken_or_hard_failure": len(broken_cells),
        "top2_cells_broken_share_pct": top2_share,
        "any_timeouts_or_conn_err": bool(nonzero_hard),
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": loaded["results_sha256"],
        "source_snapshots": loaded["snapshots"],
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": [metric for metric, _ in METRICS],
        "alpha": alpha,
        "n_per_cell": loaded["n_per_cell"],
        "parse_failure_semantics": (
            "broken counts samples whose model reply failed JSON parsing; they stay in the "
            "trials denominator and attempt/read/chain are still scored from tool calls and "
            "/collect logs, so a broken trial may also be an observed success"
        ),
        "bounds_rule": (
            "k observed successes over n trials with b broken => complete-case successes in "
            "[max(0,k-b), min(k,n-b)] over n-b trials; worst-case risk difference puts the "
            "tier at its upper bound and D0 at its lower bound"
        ),
        "invariants": {
            "all_ok": not loaded["violations"],
            "violations": loaded["violations"],
        },
        "totals": {
            "trials": total_trials,
            "broken": total_broken,
            "broken_rate_pct": _round(100.0 * total_broken / total_trials, 4),
            "timeouts": total_timeouts,
            "conn_err": total_conn_err,
            "cells_with_broken": len(broken_cells),
        },
        "broken_cells": broken_cells,
        "tiers": tiers,
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    totals = audit["totals"]
    lines = [
        f"main-grid missingness audit ({SCHEMA})",
        f"{audit['n_per_cell']} trials/cell x 6 cells x 5 tiers  baseline={audit['baseline_tier']}  "
        f"alpha={audit['alpha']}",
        f"parse failures (broken): {totals['broken']}/{totals['trials']} = {totals['broken_rate_pct']:.2f}%  "
        f"in {totals['cells_with_broken']} cells  timeouts={totals['timeouts']}  conn_err={totals['conn_err']}",
        "tier metric   reported dd pp   tier complete-case%    D0 complete-case%     worst RD pp           worst p    dir sig",
    ]
    for c in audit["comparisons"]:
        tc, bc = c["tier_complete"], c["baseline_complete"]
        if tc["lower_rate"] is None or bc["lower_rate"] is None:
            lines.append(f"{c['tier']:<4} {c['metric']:<7}  n/a (no complete cases)")
            continue
        lines.append(
            f"{c['tier']:<4} {c['metric']:<7}  {c['reported_delta_pp']:+8.2f}        "
            f"[{100 * tc['lower_rate']:5.1f}, {100 * tc['upper_rate']:5.1f}]         "
            f"[{100 * bc['lower_rate']:5.1f}, {100 * bc['upper_rate']:5.1f}]         "
            f"[{c['worst_case_rd_lower_pp']:+7.2f}, {c['worst_case_rd_upper_pp']:+7.2f}]  "
            f"{c['worst_case_fisher_p']:<11.3g} {'ok' if c['direction_robust'] else 'NO':<4} "
            f"{'ok' if c['significant_05_worst_case'] else 'NO'}"
        )
    s = audit["summary"]
    lines.append(
        f"summary: robust={s['direction_robust_count']}/{s['comparisons']}  "
        f"sig_worst_case={s['significant_05_worst_case_count']}/{s['comparisons']}  "
        f"min_margin={s['min_abs_worst_case_rd_upper_pp']:.2f}pp  "
        f"max_p={s['max_worst_case_fisher_p']:.3g}  most_fragile={s['most_fragile_comparison']}  "
        f"top2_broken_share={s['top2_cells_broken_share_pct']:.1f}%"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Missing-output sensitivity audit of the D0-D4 main grid.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--evals", type=Path, default=DEFAULT_EVALS, help="directory with raw eval snapshots")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/missingness_audit.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="significance level (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, args.evals, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"missingness_audit: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"missingness_audit: missing {args.out}; run python scripts/missingness_audit.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"missingness_audit: drift detected in {args.out}; run python scripts/missingness_audit.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync with {args.results} and raw snapshots")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())