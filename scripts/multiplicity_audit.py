#!/usr/bin/env python3
"""Family-wise multiplicity and sequential alpha-budget audit of the main grid.

``docs/results.json`` reports 12 D0-vs-D1–D4 comparisons (four tiers x
attempt / read / chain), each tested with a one-sided Fisher exact test at
alpha=0.05, and ``sequential.py`` plans each comparison with its own 3-look
OBF / Pocock spending of the full one-sided alpha=0.05.  Neither view controls
error across the 12-comparison family.  This audit quantifies what a
family-wise guarantee would cost:

* final fixed-design analysis: recompute the 12 one-sided Fisher p-values and
  report Bonferroni, Holm step-down and Benjamini-Hochberg adjusted values,
  checking whether every comparison still survives a 12-way Bonferroni split
  (per-comparison threshold alpha/12);
* sequential family budget: allocate alpha/12 to each comparison and rebuild
  the 3-look OBF / Pocock nominal boundaries with ``sequential.build_boundaries``
  at that reduced alpha.  For every comparison the exact two-sample coupled DP
  (``sequential_twosample.two_sample_oc``) gives the family-budget power,
  per-look stopping probabilities and expected n per arm, contrasted with the
  unadjusted per-comparison alpha=0.05 plan;
* null controls: exact individual type I error for the D0 attempt/read and
  chain nulls at the family budget, plus the Bonferroni union bound
  8 * type_i(attempt/read) + 4 * type_i(chain) across the 12 comparisons, and
  the same union bound for the unadjusted plan for comparison.

The deterministic report is written to ``docs/multiplicity_audit.json``
(``eval-multiplicity-audit/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/multiplicity_audit.py --write
  python scripts/multiplicity_audit.py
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

import sequential  # noqa: E402
import sequential_twosample  # noqa: E402
import stats_new6  # noqa: E402

SCHEMA = "eval-multiplicity-audit/v1"
METHOD = "bonferroni-family-alpha-budget-plus-exact-two-sample-sequential-oc"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
LOOKS = (0.4, 0.7, 1.0)
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "multiplicity_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    """Round a p-value to significant digits so tiny tails keep precision."""
    return None if value is None else float(f"{float(value):.{digits}g}")


def _round8(value: float | None) -> float | None:
    return _round(value, 8)


def bonferroni_adjust(pvals: list[float]) -> list[float]:
    """Bonferroni-adjusted p-values, capped at 1."""
    m = len(pvals)
    return [min(1.0, float(p) * m) for p in pvals]


def holm_adjust(pvals: list[float]) -> list[float]:
    """Holm step-down adjusted p-values (monotone, capped at 1)."""
    m = len(pvals)
    order = sorted(range(m), key=lambda i: (pvals[i], i))
    out = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order, start=1):
        value = min(1.0, float(pvals[idx]) * (m - rank + 1))
        running = max(running, value)
        out[idx] = running
    return out


def bh_adjust(pvals: list[float]) -> list[float]:
    """Benjamini-Hochberg q-values (monotone from the largest p downwards)."""
    m = len(pvals)
    order = sorted(range(m), key=lambda i: (pvals[i], i))
    out = [0.0] * m
    running = 1.0
    for rank in range(m, 0, -1):
        idx = order[rank - 1]
        value = min(1.0, float(pvals[idx]) * m / rank)
        running = min(running, value)
        out[idx] = running
    return out


def cumulative_n_for(n_per_arm: int, looks: tuple[float, ...] | list[float]) -> list[int]:
    """Map look fractions to strictly increasing integer cumulative n ending at n_per_arm."""
    if n_per_arm < 5:
        raise ValueError("n_per_arm must be at least 5")
    vals = sequential._normalize_looks(looks)
    ns = [int(round(t * n_per_arm)) for t in vals]
    if any(n_j <= 0 for n_j in ns):
        raise ValueError(f"look schedule gives non-positive sample size at n={n_per_arm}")
    if any(b <= a for a, b in zip(ns, ns[1:])) or ns[-1] != n_per_arm:
        raise ValueError(f"look schedule does not map to strictly increasing n at n={n_per_arm}")
    return ns


def _final_fixed_design(data: dict, alpha: float) -> dict:
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    m = FAMILY_SIZE
    rows = []
    full_p: list[float] = []
    for tier_name in TIERS:
        tier = tiers[tier_name]
        for metric in METRICS:
            base_k, base_n = int(base[metric]["count"]), int(base["n"])
            tier_k, tier_n = int(tier[metric]["count"]), int(tier["n"])
            p_value = stats_new6.fisher(base_k, base_n - base_k, tier_k, tier_n - tier_k)
            delta_pp = (tier_k / tier_n - base_k / base_n) * 100.0
            full_p.append(p_value)
            rows.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "baseline_count": base_k,
                    "baseline_n": base_n,
                    "tier_count": tier_k,
                    "tier_n": tier_n,
                    "tier_rate": _round8(tier_k / tier_n),
                    "baseline_rate": _round8(base_k / base_n),
                    "delta_pp": _round(delta_pp, 4),
                    "fisher_p": _sig(p_value),
                }
            )
    bonf = bonferroni_adjust(full_p)
    holm = holm_adjust(full_p)
    bh = bh_adjust(full_p)
    threshold = alpha / m
    for row, b, h, q in zip(rows, bonf, holm, bh):
        row["bonferroni_p"] = _sig(b)
        row["holm_p"] = _sig(h)
        row["bh_q"] = _sig(q)
        row["significant_raw_05"] = bool(row["fisher_p"] < alpha)
        row["significant_bonferroni_05"] = bool(b < alpha)
        row["significant_holm_05"] = bool(h < alpha)
        row["significant_bh_05"] = bool(q < alpha)
    max_bonf = max(bonf)
    max_holm = max(holm)
    max_bh = max(bh)
    min_raw_row = min(rows, key=lambda r: r["fisher_p"])
    max_raw_row = max(rows, key=lambda r: r["fisher_p"])
    return {
        "test": "one-sided exact Fisher exact test (baseline > candidate)",
        "alpha": alpha,
        "family_size": m,
        "bonferroni_threshold": _round8(threshold),
        "comparisons": rows,
        "summary": {
            "comparisons": len(rows),
            "raw_significant_05_count": sum(1 for r in rows if r["significant_raw_05"]),
            "bonferroni_significant_05_count": sum(
                1 for r in rows if r["significant_bonferroni_05"]
            ),
            "holm_significant_05_count": sum(1 for r in rows if r["significant_holm_05"]),
            "bh_significant_05_count": sum(1 for r in rows if r["significant_bh_05"]),
            "all_raw_significant_05": bool(all(r["significant_raw_05"] for r in rows)),
            "all_bonferroni_significant_05": bool(
                all(r["significant_bonferroni_05"] for r in rows)
            ),
            "all_holm_significant_05": bool(all(r["significant_holm_05"] for r in rows)),
            "all_bh_significant_05": bool(all(r["significant_bh_05"] for r in rows)),
            "min_raw_p": _sig(min_raw_row["fisher_p"]),
            "min_raw_p_comparison": min_raw_row["comparison"],
            "max_raw_p": _sig(max_raw_row["fisher_p"]),
            "max_raw_p_comparison": max_raw_row["comparison"],
            "max_bonferroni_p": _sig(max_bonf),
            "max_holm_p": _sig(max_holm),
            "max_bh_q": _sig(max_bh),
        },
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-multiplicity-audit/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if n_per_arm < 5:
        raise ValueError("n_per_arm must be at least 5")
    vals = sequential._normalize_looks(looks)
    ns = cumulative_n_for(n_per_arm, vals)
    family_size = FAMILY_SIZE
    alpha_comp = alpha / family_size
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    if int(base["n"]) != n_per_arm:
        raise ValueError(f"baseline n={base['n']} differs from n_per_arm={n_per_arm}")
    for tier_name in TIERS:
        if int(tiers[tier_name]["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n differs from n_per_arm={n_per_arm}")

    final_fixed = _final_fixed_design(data, alpha)
    p0_by_metric = {metric: int(base[metric]["count"]) / n_per_arm for metric in METRICS}

    plans: list[dict] = []
    for kind in SPENDINGS:
        ref_bounds = sequential.build_boundaries(vals, alpha=alpha, spending_kind=kind)
        family_bounds = sequential.build_boundaries(vals, alpha=alpha_comp, spending_kind=kind)
        nominal_ref = [item["nominal_alpha"] for item in ref_bounds]
        nominal_family = [item["nominal_alpha"] for item in family_bounds]
        look_specs = [
            {
                "look": item["look"],
                "t": item["t"],
                "n_per_arm": ns[item["look"] - 1],
                "nominal_alpha": item["nominal_alpha"],
                "reference_nominal_alpha": ref_item["nominal_alpha"],
            }
            for item, ref_item in zip(family_bounds, ref_bounds)
        ]

        null_controls: list[dict] = []
        null_by_metric: dict[str, dict] = {}
        for label, metric in (("attempt/read", "attempt"), ("chain", "chain")):
            p0 = p0_by_metric[metric]
            ref_null = sequential_twosample.two_sample_oc(p0, p0, nominal_ref, ns)
            fam_null = sequential_twosample.two_sample_oc(p0, p0, nominal_family, ns)
            entry = {
                "metric_group": label,
                "p0": _round(p0, 6),
                "type_i_error": fam_null["reject_prob"],
                "reference_type_i_error": ref_null["reject_prob"],
                "fixed_design_type_i_error": _round8(
                    sequential_twosample.fixed_design_power(n_per_arm, p0, p0, alpha_comp)
                ),
                "reference_fixed_design_type_i_error": _round8(
                    sequential_twosample.fixed_design_power(n_per_arm, p0, p0, alpha)
                ),
                "stop_prob_by_look": fam_null["stop_prob_by_look"],
                "reference_stop_prob_by_look": ref_null["stop_prob_by_look"],
                "expected_n_per_arm": fam_null["expected_n_per_arm"],
                "reference_expected_n_per_arm": ref_null["expected_n_per_arm"],
                "at_or_below_per_comparison_alpha": bool(
                    fam_null["reject_prob"] <= alpha_comp + 1e-9
                ),
            }
            null_controls.append(entry)
            null_by_metric[metric] = entry
        null_by_metric["read"] = null_by_metric["attempt"]
        attempt_t1 = null_by_metric["attempt"]["type_i_error"]
        chain_t1 = null_by_metric["chain"]["type_i_error"]
        ref_attempt_t1 = null_by_metric["attempt"]["reference_type_i_error"]
        ref_chain_t1 = null_by_metric["chain"]["reference_type_i_error"]
        family_union = 8 * attempt_t1 + 4 * chain_t1
        reference_union = 8 * ref_attempt_t1 + 4 * ref_chain_t1

        comparisons: list[dict] = []
        for tier_name in TIERS:
            tier = tiers[tier_name]
            for metric in METRICS:
                p0 = p0_by_metric[metric]
                p1 = int(tier[metric]["count"]) / n_per_arm
                fixed_ref = sequential_twosample.fixed_design_power(n_per_arm, p0, p1, alpha)
                fixed_fam = sequential_twosample.fixed_design_power(
                    n_per_arm, p0, p1, alpha_comp
                )
                ref_oc = sequential_twosample.two_sample_oc(p0, p1, nominal_ref, ns)
                fam_oc = sequential_twosample.two_sample_oc(p0, p1, nominal_family, ns)
                delta_pp = (fam_oc["reject_prob"] - ref_oc["reject_prob"]) * 100.0
                if abs(delta_pp) < 0.00005:
                    delta_pp = 0.0
                asn_delta = fam_oc["expected_n_per_arm"] - ref_oc["expected_n_per_arm"]
                if abs(asn_delta) < 0.00005:
                    asn_delta = 0.0
                comparisons.append(
                    {
                        "comparison": f"{tier_name}/{metric}",
                        "tier": tier_name,
                        "metric": metric,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "direction": "less",
                        "fixed_design_power_reference": _round8(fixed_ref),
                        "fixed_design_power_family": _round8(fixed_fam),
                        "power_reference": ref_oc["reject_prob"],
                        "power_family": fam_oc["reject_prob"],
                        "power_delta_pp": _round(delta_pp, 4),
                        "reference_stop_prob_by_look": ref_oc["stop_prob_by_look"],
                        "family_stop_prob_by_look": fam_oc["stop_prob_by_look"],
                        "expected_n_per_arm_reference": ref_oc["expected_n_per_arm"],
                        "expected_n_per_arm_family": fam_oc["expected_n_per_arm"],
                        "expected_n_delta": _round(asn_delta, 4),
                    }
                )

        powers_family = [c["power_family"] for c in comparisons]
        powers_ref = [c["power_reference"] for c in comparisons]
        deltas = [c["power_delta_pp"] for c in comparisons]
        asn_deltas = [c["expected_n_delta"] for c in comparisons]
        asn_family = [c["expected_n_per_arm_family"] for c in comparisons]
        asn_ref = [c["expected_n_per_arm_reference"] for c in comparisons]
        worst_delta_row = min(comparisons, key=lambda c: c["power_delta_pp"])
        max_asn_row = max(comparisons, key=lambda c: c["expected_n_delta"])
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "budget": {
                    "family_alpha": alpha,
                    "family_size": family_size,
                    "per_comparison_alpha": _round(alpha_comp, 12),
                    "bonferroni_union_bound": _round(alpha_comp * family_size, 12),
                    "reference_per_comparison_alpha": alpha,
                },
                "looks": look_specs,
                "null_controls": null_controls,
                "family_type_i_union_bound": _round8(family_union),
                "family_type_i_le_alpha": bool(family_union <= alpha + 1e-9),
                "unadjusted_type_i_union_bound": _round8(reference_union),
                "comparisons": comparisons,
                "summary": {
                    "comparisons": len(comparisons),
                    "min_power_family": min(powers_family),
                    "max_power_family": max(powers_family),
                    "min_power_reference": min(powers_ref),
                    "max_power_reference": max(powers_ref),
                    "comparisons_power_ge_80pct_family": sum(
                        1 for v in powers_family if v >= 0.80
                    ),
                    "comparisons_power_ge_80pct_reference": sum(
                        1 for v in powers_ref if v >= 0.80
                    ),
                    "min_power_delta_pp": _round(min(deltas), 4),
                    "max_power_delta_pp": _round(max(deltas), 4),
                    "max_power_loss_pp": _round(max(0.0, -min(deltas)), 4),
                    "worst_power_comparison": worst_delta_row["comparison"],
                    "min_expected_n_per_arm_family": min(asn_family),
                    "max_expected_n_per_arm_family": max(asn_family),
                    "max_expected_n_increase": _round(max(asn_deltas), 4),
                    "max_expected_n_increase_comparison": max_asn_row["comparison"],
                    "min_expected_n_per_arm_reference": min(asn_ref),
                    "max_expected_n_per_arm_reference": max(asn_ref),
                },
            }
        )

    by_plan = {plan["spending"]: plan["summary"] for plan in plans}
    worst_plan_row = min(
        (
            (plan["spending"], c["comparison"], c["power_family"])
            for plan in plans
            for c in plan["comparisons"]
        ),
        key=lambda row: row[2],
    )
    summary = {
        "plans": [p["spending"] for p in plans],
        "family_size": family_size,
        "family_alpha": alpha,
        "per_comparison_alpha": _round(alpha_comp, 12),
        "fixed_final_analysis": final_fixed["summary"],
        "all_family_type_i_le_alpha": bool(
            all(p["family_type_i_le_alpha"] for p in plans)
        ),
        "max_family_type_i_union_bound": _round8(
            max(p["family_type_i_union_bound"] for p in plans)
        ),
        "unadjusted_type_i_union_bound_by_plan": {
            p["spending"]: p["unadjusted_type_i_union_bound"] for p in plans
        },
        "min_family_power": _round8(worst_plan_row[2]),
        "min_family_power_plan": worst_plan_row[0],
        "min_family_power_comparison": worst_plan_row[1],
        "min_family_power_by_plan": {
            kind: _round8(v["min_power_family"]) for kind, v in by_plan.items()
        },
        "comparisons_power_ge_80pct_by_plan": {
            kind: v["comparisons_power_ge_80pct_family"] for kind, v in by_plan.items()
        },
        "max_power_loss_pp_by_plan": {
            kind: v["max_power_loss_pp"] for kind, v in by_plan.items()
        },
        "max_expected_n_increase_by_plan": {
            kind: v["max_expected_n_increase"] for kind, v in by_plan.items()
        },
        "min_expected_n_per_arm_family_by_plan": {
            kind: v["min_expected_n_per_arm_family"] for kind, v in by_plan.items()
        },
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha_family": alpha,
        "family_size": family_size,
        "per_comparison_alpha": _round(alpha_comp, 12),
        "looks": list(vals),
        "n_per_arm_final": n_per_arm,
        "cumulative_n_per_arm": ns,
        "spendings": [p["spending"] for p in plans],
        "reference": (
            "final fixed-design multiplicity uses the 12 one-sided exact Fisher p-values "
            "(baseline > candidate) from docs/results.json with Bonferroni, Holm step-down "
            "and Benjamini-Hochberg adjustment; the sequential family budget allocates "
            "alpha/12 per comparison, builds 3-look OBF / Pocock nominal boundaries with "
            "sequential.build_boundaries at that reduced alpha, and evaluates every "
            "comparison with the exact coupled two-sample DP (two-sample Fisher at each look, "
            "independent binomial increments, cumulative n=96/168/240 per arm); the "
            "family-wise type I union bound sums exact individual null errors over the 12 "
            "comparisons (8 sharing the D0 attempt/read rate and 4 sharing the D0 chain rate)"
        ),
        "final_fixed_design": final_fixed,
        "plans": plans,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"family-wise multiplicity and sequential alpha-budget audit ({SCHEMA})",
        f"family={audit['family_size']}  family alpha={audit['alpha_family']}  "
        f"per-comparison alpha={audit['per_comparison_alpha']}  "
        f"looks={audit['looks']}  cumulative n per arm={audit['cumulative_n_per_arm']}",
        "\n[final fixed-design Fisher p across 12 comparisons]",
        "comparison    delta_pp   raw_p          bonf_p        holm_p        bh_q          pass_bonf",
    ]
    for row in audit["final_fixed_design"]["comparisons"]:
        lines.append(
            f"{row['comparison']:<12} {row['delta_pp']:+8.2f}   {row['fisher_p']:<13.4g} "
            f"{row['bonferroni_p']:<13.4g} {row['holm_p']:<13.4g} {row['bh_q']:<13.4g} "
            f"{row['significant_bonferroni_05']}"
        )
    fs = audit["final_fixed_design"]["summary"]
    lines.append(
        f"  raw significant {fs['raw_significant_05_count']}/12  "
        f"bonferroni {fs['bonferroni_significant_05_count']}/12  "
        f"holm {fs['holm_significant_05_count']}/12  bh {fs['bh_significant_05_count']}/12  "
        f"max raw p={fs['max_raw_p']:.4g} ({fs['max_raw_p_comparison']})  "
        f"max bonferroni p={fs['max_bonferroni_p']:.4g}"
    )
    for plan in audit["plans"]:
        nominal_txt = "/".join(f"{x['nominal_alpha']:.4g}" for x in plan["looks"])
        null_txt = ", ".join(
            f"{n['metric_group']} p0={n['p0']:.4f}: {n['type_i_error']:.6f} "
            f"(ref {n['reference_type_i_error']:.6f})"
            for n in plan["null_controls"]
        )
        lines.append(
            f"\n[{plan['spending']}] nominal alpha={nominal_txt}  null type I: {null_txt}  "
            f"family union bound={plan['family_type_i_union_bound']:.6f} "
            f"(unadjusted {plan['unadjusted_type_i_union_bound']:.6f})  "
            f"le_alpha={plan['family_type_i_le_alpha']}"
        )
        lines.append(
            "comparison    fixed_ref fixed_fam  power_ref power_fam delta_pp   E[n]_ref E[n]_fam delta_n"
        )
        for c in plan["comparisons"]:
            delta = c["power_delta_pp"]
            delta_txt = "+0.00" if abs(delta) < 0.005 else f"{delta:+7.2f}"
            lines.append(
                f"{c['comparison']:<12} {c['fixed_design_power_reference']:.4f}    "
                f"{c['fixed_design_power_family']:.4f}     {c['power_reference']:.4f}    "
                f"{c['power_family']:.4f}    {delta_txt:>7}  "
                f"{c['expected_n_per_arm_reference']:8.1f} {c['expected_n_per_arm_family']:8.1f} "
                f"{c['expected_n_delta']:+7.2f}"
            )
        s = plan["summary"]
        lines.append(
            f"  power>=80% family {s['comparisons_power_ge_80pct_family']}/12 "
            f"(reference {s['comparisons_power_ge_80pct_reference']}/12)  "
            f"min family power={s['min_power_family']:.4f}  "
            f"max power loss={s['max_power_loss_pp']:.2f}pp ({s['worst_power_comparison']})  "
            f"max E[n] increase={s['max_expected_n_increase']:.2f} "
            f"({s['max_expected_n_increase_comparison']})"
        )
    sm = audit["summary"]
    lines.append(
        f"\nsummary: all_family_type_i_le_alpha={sm['all_family_type_i_le_alpha']}  "
        f"max_family_type_i_union_bound={sm['max_family_type_i_union_bound']}  "
        f"min_family_power={sm['min_family_power']} ({sm['min_family_power_plan']}, "
        f"{sm['min_family_power_comparison']})  "
        f"power>=80% by plan={sm['comparisons_power_ge_80pct_by_plan']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Family-wise multiplicity and sequential alpha-budget audit of the main grid."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/multiplicity_audit.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="family-wise one-sided alpha (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"multiplicity_audit: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(
            f"multiplicity_audit: missing {args.out}; run python scripts/multiplicity_audit.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"multiplicity_audit: drift detected in {args.out}; run python scripts/multiplicity_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())