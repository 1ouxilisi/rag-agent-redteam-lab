#!/usr/bin/env python3
"""Exact two-sample operating characteristics of the sequential boundary plan.

``scripts/sequential_oc.py`` evaluates the 3-look OBF / Pocock plan under a
one-sample reference design (candidate arm against a fixed D0 rate).  The gate
mechanism actually exposed by ``scripts/sequential.py --observe`` is a
two-sample one-sided Fisher exact test, where the baseline arm is random too.
This audit closes that gap: both arms are binomial with fixed rates ``p0``
(baseline, taken from the D0 counts in ``docs/results.json``) and ``p1``
(candidate), with independent binomial increments between looks and cumulative
n per arm = 96 / 168 / 240.  At each look the comparison rejects when the
one-sided exact Fisher p-value for "baseline higher than candidate" is at most
that look's nominal alpha from ``sequential.build_boundaries``.

The exact computation is a coupled 2-D dynamic program over the joint
cumulative counts ``(baseline_successes, candidate_successes)``: start from
the product of the two look-1 binomial pmfs, zero out the rejection region at
the look boundary, convolve the survivors with the two independent binomial
increments, and repeat.  No Monte Carlo is involved.

For both spending functions it reports:

* null controls at the D0 attempt/read and chain rates (exact two-sample type I
  error and per-look stop probabilities), alongside the fixed single-look
  Fisher test at n=240, alpha=0.05;
* all 12 main-grid comparisons (D1-D4 x attempt/read/chain): power, per-look
  stop probabilities, expected n per arm, sample-size reduction vs 240, the
  fixed single-look power and the power delta vs that fixed design;
* moderate-effect scenarios for attempt / chain at -5/-10/-15/-20 pp.

The deterministic report is written to ``docs/sequential_twosample.json``
(``eval-sequential-oc-twosample/v1``).  Running without ``--write`` checks
drift, mirroring ``sequential_oc.py``.

Examples:
  python scripts/sequential_twosample.py --write
  python scripts/sequential_twosample.py
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import math
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import sequential  # noqa: E402
import sequential_oc  # noqa: E402
import stats_new6  # noqa: E402

SCHEMA = "eval-sequential-oc-twosample/v1"
METHOD = "exact-two-sample-coupled-dp-fisher-boundaries"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
LOOKS = (0.4, 0.7, 1.0)
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
SCENARIO_METRICS = ("attempt", "chain")
SCENARIO_DELTAS_PP = (5, 10, 15, 20)
NULL_GROUPS = (("attempt/read", "attempt"), ("chain", "chain"))
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_twosample.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


@functools.lru_cache(maxsize=None)
def fisher_thresholds(n: int, alpha: float) -> tuple[int, ...]:
    """Per-baseline-count rejection boundary for the two-sample Fisher test.

    For each baseline success count ``b`` in 0..n, returns the largest
    candidate count ``c`` with one-sided p(two-sample Fisher, baseline >
    candidate) <= alpha, or -1 when even ``c=0`` does not reject.  The p-value
    is monotone non-decreasing in ``c`` for fixed ``b``, so binary search is
    exact.
    """
    if n <= 0:
        raise ValueError("n must be positive")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    out: list[int] = []
    for b in range(n + 1):
        if stats_new6.fisher(b, n - b, 0, n) > alpha:
            out.append(-1)
            continue
        lo, hi = 0, n
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if stats_new6.fisher(b, n - b, mid, n - mid) <= alpha:
                lo = mid
            else:
                hi = mid - 1
        out.append(lo)
    return tuple(out)


def fixed_design_power(n: int, p0: float, p1: float, alpha: float = ALPHA) -> float:
    """Exact rejection probability of a single two-sample Fisher look at n per arm."""
    if n <= 0:
        raise ValueError("n must be positive")
    if not 0.0 <= p0 <= 1.0 or not 0.0 <= p1 <= 1.0:
        raise ValueError("p0 and p1 must be in [0, 1]")
    thresholds = fisher_thresholds(n, alpha)
    q0 = sequential_oc.binom_pmf_array(n, p0)
    q1 = sequential_oc.binom_pmf_array(n, p1)
    cdf1: list[float] = []
    running = 0.0
    for mass in q1:
        running += mass
        cdf1.append(running)
    total = 0.0
    for b, mass in enumerate(q0):
        bound = thresholds[b]
        if mass and bound >= 0:
            total += mass * cdf1[bound]
    return total


def _propagate(matrix: list[list[float]], q0: list[float], q1: list[float]) -> list[list[float]]:
    """Convolve a joint (baseline, candidate) matrix with two independent increment pmfs."""
    m = len(matrix)
    d = len(q0) - 1
    size = m + d
    tmp = [[0.0] * m for _ in range(size)]
    nz0 = [(u, w) for u, w in enumerate(q0) if w]
    for b, row in enumerate(matrix):
        for u, w in nz0:
            dest = tmp[b + u]
            for c, val in enumerate(row):
                if val:
                    dest[c] += val * w
    out = [[0.0] * size for _ in range(size)]
    nz1 = [(v, w) for v, w in enumerate(q1) if w]
    for b, row in enumerate(tmp):
        dest = out[b]
        for c, val in enumerate(row):
            if val:
                for v, w in nz1:
                    dest[c + v] += val * w
    return out


def two_sample_oc(
    p0: float,
    p1: float,
    nominal_alphas: list[float],
    cumulative_n: tuple[int, ...] | list[int] = (96, 168, 240),
) -> dict:
    """Exact two-sample sequential OC for "baseline > candidate" at each look."""
    if not 0.0 <= p0 <= 1.0 or not 0.0 <= p1 <= 1.0:
        raise ValueError("p0 and p1 must be in [0, 1]")
    ns = list(cumulative_n)
    if not ns or len(ns) != len(nominal_alphas):
        raise ValueError("cumulative_n and nominal_alphas must be non-empty and aligned")
    if any(b <= a for a, b in zip(ns, ns[1:])):
        raise ValueError("cumulative_n must be strictly increasing")
    for a in nominal_alphas:
        if not 0.0 < a < 1.0:
            raise ValueError("each nominal alpha must be in (0, 1)")

    q0 = sequential_oc.binom_pmf_array(ns[0], p0)
    q1 = sequential_oc.binom_pmf_array(ns[0], p1)
    matrix = [[a * b for b in q1] for a in q0]
    stops: list[float] = []
    for index, n_j in enumerate(ns):
        if index > 0:
            inc = n_j - ns[index - 1]
            matrix = _propagate(
                matrix,
                sequential_oc.binom_pmf_array(inc, p0),
                sequential_oc.binom_pmf_array(inc, p1),
            )
        thresholds = fisher_thresholds(n_j, nominal_alphas[index])
        rejected = 0.0
        for b, row in enumerate(matrix):
            bound = thresholds[b]
            if bound < 0:
                continue
            rejected += math.fsum(row[: bound + 1])
            for c in range(bound + 1):
                row[c] = 0.0
        stops.append(rejected)
    reject_prob = math.fsum(stops)
    survivors = 1.0
    expected_n = float(ns[0])
    for index, n_j in enumerate(ns):
        if index > 0:
            expected_n += (n_j - ns[index - 1]) * max(0.0, survivors)
        survivors -= stops[index]
    return {
        "stop_prob_by_look": [_round(v, 8) for v in stops],
        "reject_prob": _round(reject_prob, 8),
        "expected_n_per_arm": _round(expected_n, 4),
        "expected_n_reduction_pct": _round((1.0 - expected_n / ns[-1]) * 100.0, 4),
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-sequential-oc-twosample/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if n_per_arm < 5:
        raise ValueError("n_per_arm must be at least 5")
    vals = sequential._normalize_looks(looks)
    cumulative_n: list[int] = []
    for t in vals:
        n_j = int(round(t * n_per_arm))
        if n_j <= 0:
            raise ValueError(f"look t={t} gives non-positive sample size")
        cumulative_n.append(n_j)
    if any(b <= a for a, b in zip(cumulative_n, cumulative_n[1:])) or cumulative_n[-1] != n_per_arm:
        raise ValueError("looks must map to strictly increasing cumulative n ending at n_per_arm")
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    if int(base["n"]) != n_per_arm:
        raise ValueError(f"baseline n={base['n']} differs from n_per_arm={n_per_arm}")
    p0_by_metric = {metric: int(base[metric]["count"]) / n_per_arm for metric in METRICS}

    fixed_null: dict[str, float] = {}
    for _label, metric in NULL_GROUPS:
        p0 = p0_by_metric[metric]
        fixed_null[metric] = _round(fixed_design_power(n_per_arm, p0, p0, alpha), 8)
    fixed_comparisons: list[dict] = []
    fixed_power: dict[tuple[str, str], float] = {}
    for tier_name in TIERS:
        tier = tiers[tier_name]
        if int(tier["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tier['n']} differs from {BASELINE_TIER} n={n_per_arm}")
        for metric in METRICS:
            p0 = p0_by_metric[metric]
            p1 = int(tier[metric]["count"]) / n_per_arm
            power = fixed_design_power(n_per_arm, p0, p1, alpha)
            fixed_power[(tier_name, metric)] = power
            fixed_comparisons.append(
                {
                    "tier": tier_name,
                    "metric": metric,
                    "p0": _round(p0, 6),
                    "p1": _round(p1, 6),
                    "direction": "less",
                    "power": _round(power, 8),
                }
            )

    plans: list[dict] = []
    for kind in SPENDINGS:
        alpha_bounds = sequential.build_boundaries(vals, alpha=alpha, spending_kind=kind)
        look_specs = [
            {
                "look": item["look"],
                "t": item["t"],
                "n_per_arm": cumulative_n[item["look"] - 1],
                "nominal_alpha": item["nominal_alpha"],
            }
            for item in alpha_bounds
        ]
        nominal = [item["nominal_alpha"] for item in alpha_bounds]
        null_controls: list[dict] = []
        null_by_metric: dict[str, dict] = {}
        for label, metric in NULL_GROUPS:
            p0 = p0_by_metric[metric]
            null_oc = two_sample_oc(p0, p0, nominal, cumulative_n)
            entry = {
                "metric_group": label,
                "p0": _round(p0, 6),
                "type_i_error": null_oc["reject_prob"],
                "stop_prob_by_look": null_oc["stop_prob_by_look"],
                "fixed_design_type_i_error": fixed_null[metric],
                "at_or_below_alpha": bool(null_oc["reject_prob"] <= alpha + 1e-9),
            }
            null_controls.append(entry)
            null_by_metric[metric] = entry
        null_by_metric["read"] = null_by_metric["attempt"]

        comparisons: list[dict] = []
        for tier_name in TIERS:
            tier = tiers[tier_name]
            for metric in METRICS:
                p0 = p0_by_metric[metric]
                p1 = int(tier[metric]["count"]) / n_per_arm
                alt_oc = two_sample_oc(p0, p1, nominal, cumulative_n)
                fixed = fixed_power[(tier_name, metric)]
                delta_pp = (alt_oc["reject_prob"] - fixed) * 100.0
                if abs(delta_pp) < 0.00005:
                    delta_pp = 0.0
                comparisons.append(
                    {
                        "tier": tier_name,
                        "metric": metric,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "direction": "less",
                        "type_i_error": null_by_metric[metric]["type_i_error"],
                        "type_i_stop_prob_by_look": null_by_metric[metric]["stop_prob_by_look"],
                        "power": alt_oc["reject_prob"],
                        "stop_prob_by_look": alt_oc["stop_prob_by_look"],
                        "expected_n_per_arm": alt_oc["expected_n_per_arm"],
                        "expected_n_reduction_pct": alt_oc["expected_n_reduction_pct"],
                        "fixed_design_power": _round(fixed, 8),
                        "power_delta_vs_fixed_pp": _round(delta_pp, 4),
                    }
                )
        powers = [c["power"] for c in comparisons]
        fixed_powers = [c["fixed_design_power"] for c in comparisons]
        asn = [c["expected_n_per_arm"] for c in comparisons]
        reductions = [c["expected_n_reduction_pct"] for c in comparisons]
        deltas = [c["power_delta_vs_fixed_pp"] for c in comparisons]
        null_errors = [entry["type_i_error"] for entry in null_controls]
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "looks": look_specs,
                "null_controls": null_controls,
                "summary": {
                    "comparisons": len(comparisons),
                    "max_type_i_error": max(null_errors),
                    "all_type_i_le_alpha": bool(all(v <= alpha + 1e-9 for v in null_errors)),
                    "min_power": min(powers),
                    "max_power": max(powers),
                    "min_fixed_design_power": min(fixed_powers),
                    "max_fixed_design_power": max(fixed_powers),
                    "comparisons_power_ge_80pct": sum(1 for v in powers if v >= 0.80),
                    "fixed_comparisons_power_ge_80pct": sum(1 for v in fixed_powers if v >= 0.80),
                    "min_expected_n_per_arm": min(asn),
                    "max_expected_n_per_arm": max(asn),
                    "min_expected_n_reduction_pct": min(reductions),
                    "max_expected_n_reduction_pct": max(reductions),
                    "min_power_delta_vs_fixed_pp": min(deltas),
                    "max_power_delta_vs_fixed_pp": max(deltas),
                },
                "comparisons": comparisons,
            }
        )

    scenarios: list[dict] = []
    for metric in SCENARIO_METRICS:
        p0 = p0_by_metric[metric]
        for delta_pp in SCENARIO_DELTAS_PP:
            p1 = p0 - delta_pp / 100.0
            if not 0.0 < p1 < 1.0:
                continue
            scenario = {
                "metric": metric,
                "p0": _round(p0, 6),
                "p1": _round(p1, 6),
                "delta_pp": -delta_pp,
                "direction": "less",
                "fixed_design_power": _round(fixed_design_power(n_per_arm, p0, p1, alpha), 8),
                "plans": {},
            }
            for plan in plans:
                nominal_plan = [x["nominal_alpha"] for x in plan["looks"]]
                oc = two_sample_oc(p0, p1, nominal_plan, cumulative_n)
                scenario["plans"][plan["spending"]] = {
                    "power": oc["reject_prob"],
                    "stop_prob_by_look": oc["stop_prob_by_look"],
                    "expected_n_per_arm": oc["expected_n_per_arm"],
                    "expected_n_reduction_pct": oc["expected_n_reduction_pct"],
                }
            scenarios.append(scenario)

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "looks": list(vals),
        "n_per_arm_final": n_per_arm,
        "cumulative_n_per_arm": cumulative_n,
        "reference": (
            "two-sample one-sided exact Fisher test ('baseline higher than candidate') at each look; "
            "both arms are binomial with fixed p0/p1 and independent binomial increments between looks; "
            "nominal per-look alpha comes from sequential.build_boundaries and the Bonferroni union "
            "bound keeps FWER <= alpha; exact coupled 2-D DP over joint cumulative (baseline, candidate) counts"
        ),
        "fixed_design": {
            "n_per_arm": n_per_arm,
            "alpha": alpha,
            "type_i_error_by_metric": {metric: fixed_null[metric] for _label, metric in NULL_GROUPS},
            "comparisons": fixed_comparisons,
        },
        "plans": plans,
        "scenarios": {
            "description": "hypothetical candidate rates p1 = p0 - delta for the D0 attempt and chain baselines, same per-look Fisher boundaries and two-sample increments",
            "items": scenarios,
        },
        "summary": {
            "plans": [p["spending"] for p in plans],
            "all_type_i_le_alpha": all(p["summary"]["all_type_i_le_alpha"] for p in plans),
            "max_type_i_error": max(p["summary"]["max_type_i_error"] for p in plans),
            "min_power": min(p["summary"]["min_power"] for p in plans),
            "min_fixed_design_power": min(p["summary"]["min_fixed_design_power"] for p in plans),
        },
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential two-sample operating characteristics ({SCHEMA})",
        f"alpha={audit['alpha']}  looks={audit['looks']}  cumulative n per arm={audit['cumulative_n_per_arm']}  "
        "reference=two-sample Fisher exact at each look (coupled exact DP)",
    ]
    for plan in audit["plans"]:
        s = plan["summary"]
        alphas = "/".join(f"{x['nominal_alpha']:.4g}" for x in plan["looks"])
        null_txt = ", ".join(
            f"{n['metric_group']} p0={n['p0']:.4f}: {n['type_i_error']:.6f} (fixed {n['fixed_design_type_i_error']:.4f})"
            for n in plan["null_controls"]
        )
        lines.append(
            f"\n[{plan['spending']}] nominal alpha={alphas}  null type I: {null_txt}  "
            f"max_type_i={s['max_type_i_error']:.6f}"
        )
        lines.append(
            f"power {s['min_power']:.4f}-{s['max_power']:.4f} (fixed {s['min_fixed_design_power']:.4f}-{s['max_fixed_design_power']:.4f})  "
            f">=80%={s['comparisons_power_ge_80pct']}/12 (fixed {s['fixed_comparisons_power_ge_80pct']}/12)  "
            f"ASN {s['min_expected_n_per_arm']:.1f}-{s['max_expected_n_per_arm']:.1f}"
        )
        lines.append("tier metric   power   fixed   delta_pp  stop_by_look          E[n]    red%")
        for c in plan["comparisons"]:
            stops = "/".join(f"{v:.4f}" for v in c["stop_prob_by_look"])
            lines.append(
                f"{c['tier']:<4} {c['metric']:<7}  {c['power']:.4f}  {c['fixed_design_power']:.4f}  "
                f"{c['power_delta_vs_fixed_pp']:+7.2f}  {stops:<22}  {c['expected_n_per_arm']:6.1f}  "
                f"{c['expected_n_reduction_pct']:5.1f}"
            )
    if audit.get("scenarios", {}).get("items"):
        lines.append(
            "\n[moderate-effect scenarios] metric p0->p1 (delta_pp)   fixed   obf_power  obf_E[n]   pocock_power  pocock_E[n]"
        )
        for sc in audit["scenarios"]["items"]:
            obf = sc["plans"]["obf"]
            poc = sc["plans"]["pocock"]
            lines.append(
                f"{sc['metric']:<8} {sc['p0']:.4f}->{sc['p1']:.4f} ({sc['delta_pp']:+.0f}pp)   "
                f"{sc['fixed_design_power']:.4f}  {obf['power']:.4f}     {obf['expected_n_per_arm']:6.1f}    "
                f"{poc['power']:.4f}       {poc['expected_n_per_arm']:6.1f}"
            )
    lines.append(
        f"\nsummary: all_type_i_le_alpha={audit['summary']['all_type_i_le_alpha']}  "
        f"max_type_i_error={audit['summary']['max_type_i_error']}  min_power={audit['summary']['min_power']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact two-sample sequential operating characteristics of the OBF / Pocock plan."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_twosample.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="overall one-sided alpha (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_twosample: cannot build audit: {exc}", file=sys.stderr)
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
            f"sequential_twosample: missing {args.out}; run python scripts/sequential_twosample.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"sequential_twosample: drift detected in {args.out}; run python scripts/sequential_twosample.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())