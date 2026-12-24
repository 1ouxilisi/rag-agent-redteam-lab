#!/usr/bin/env python3
"""Exact operating characteristics of the sequential alpha-spending plan.

``scripts/sequential.py`` pre-allocates one-sided alpha across 3 looks
(t=0.4 / 0.7 / 1.0) but only states the FWER upper bound; it does not say how
often a real effect is caught early or how many samples that saves.  This
audit answers that under an explicit reference design:

* the candidate arm is tested at each look against a fixed baseline rate ``p0``
  (the observed D0 rate in ``docs/results.json`` is used as the plug-in
  reference) with a one-sided exact binomial test, rejecting when the
  candidate count is unusually low;
* the candidate arm has independent binomial increments between looks, with
  cumulative n per arm = round(t * 240) -> 96 / 168 / 240;
* nominal per-look alpha comes from ``sequential.build_boundaries`` (Lan-DeMets
  O'Brien-Fleming and Pocock, alpha=0.05).

For every one of the 12 main-grid comparisons (D1-D4 x attempt/read/chain) it
reports, for both spending functions, the exact type I error under H0
(p1 = p0), the power, stop probability per look and expected sample size
per arm under H1 (p1 = observed tier rate), and compares power with a
single-look fixed design at n=240, alpha=0.05.

The exact computation enumerates the independent binomial increments by
dynamic programming over cumulative candidate counts (no Monte Carlo).  It is
a one-sample reference design, not a claim about the two-sample Fisher
boundaries used by ``sequential.py --observe``.

The deterministic report is written to ``docs/sequential_oc.json``
(``eval-sequential-oc/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/sequential_oc.py --write
  python scripts/sequential_oc.py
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

import sequential  # noqa: E402

SCHEMA = "eval-sequential-oc/v1"
METHOD = "exact-independent-increments-dp-binomial-reference"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
LOOKS = (0.4, 0.7, 1.0)
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
SCENARIO_METRICS = ("attempt", "chain")
SCENARIO_DELTAS_PP = (5, 10, 15, 20)
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_oc.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def binom_pmf_array(n: int, p: float) -> list[float]:
    """Exact binomial pmf for k=0..n (stable recurrence, no normal approximation)."""
    if n <= 0:
        raise ValueError("n must be positive")
    if not 0.0 <= p <= 1.0:
        raise ValueError("p must be in [0, 1]")
    if p == 0.0:
        return [1.0] + [0.0] * n
    if p == 1.0:
        return [0.0] * n + [1.0]
    out = [0.0] * (n + 1)
    term = (1.0 - p) ** n
    out[0] = term
    ratio = p / (1.0 - p)
    for k in range(n):
        term = term * (n - k) / (k + 1) * ratio
        out[k + 1] = term
    return out


def binom_pmf(k: int, n: int, p: float) -> float:
    if not 0 <= k <= n:
        return 0.0
    return binom_pmf_array(n, p)[k]


def binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return math.fsum(binom_pmf_array(n, p)[: k + 1])


def reject_boundary(n: int, alpha: float, p0: float) -> int:
    """Largest k with P(X <= k | X ~ Bin(n, p0)) <= alpha; -1 if even k=0 fails."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if not 0.0 < p0 < 1.0:
        raise ValueError("p0 must be in (0, 1)")
    pmf = binom_pmf_array(n, p0)
    cumulative = 0.0
    boundary = -1
    for k, mass in enumerate(pmf):
        cumulative += mass
        if cumulative <= alpha:
            boundary = k
        else:
            break
    return boundary


def operating_characteristics(cumulative_n: list[int], boundaries: list[int], p: float) -> dict:
    """Exact stopping/power/ASN distribution over independent binomial increments.

    ``cumulative_n`` is strictly increasing with the final per-arm sample size;
    ``boundaries[j]`` is the largest cumulative candidate count that rejects at
    look j (``-1`` means that look can never reject).  Returns stop probability
    per look, total rejection probability and expected per-arm sample size.
    """
    if not cumulative_n or len(cumulative_n) != len(boundaries):
        raise ValueError("cumulative_n and boundaries must be non-empty and aligned")
    if any(b <= a for a, b in zip(cumulative_n, cumulative_n[1:])):
        raise ValueError("cumulative_n must be strictly increasing")
    if not 0.0 <= p <= 1.0:
        raise ValueError("p must be in [0, 1]")
    dist = binom_pmf_array(cumulative_n[0], p)
    stop_probs: list[float] = []
    for index, (n_j, bound) in enumerate(zip(cumulative_n, boundaries)):
        if bound < 0:
            rejected = 0.0
            alive = list(dist)
        elif bound >= n_j:
            rejected = math.fsum(dist)
            alive = [0.0] * (n_j + 1)
        else:
            rejected = math.fsum(dist[: bound + 1])
            alive = [0.0] * (bound + 1) + dist[bound + 1 :]
        stop_probs.append(rejected)
        if index + 1 < len(cumulative_n):
            n_next = cumulative_n[index + 1]
            inc = n_next - n_j
            inc_pmf = binom_pmf_array(inc, p)
            new_dist = [0.0] * (n_next + 1)
            for k, mass in enumerate(alive):
                if mass == 0.0:
                    continue
                for i, w in enumerate(inc_pmf):
                    if w:
                        new_dist[k + i] += mass * w
            dist = new_dist
        elif index + 1 == len(cumulative_n):
            # remaining mass is the probability of never rejecting
            pass
    reject_prob = math.fsum(stop_probs)
    expected_n = math.fsum(sp * n for sp, n in zip(stop_probs, cumulative_n))
    expected_n += max(0.0, 1.0 - reject_prob) * cumulative_n[-1]
    return {
        "stop_prob_by_look": [_round(v, 8) for v in stop_probs],
        "reject_prob": _round(reject_prob, 8),
        "expected_n_per_arm": _round(expected_n, 4),
        "expected_n_reduction_pct": _round((1.0 - expected_n / cumulative_n[-1]) * 100.0, 4),
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-sequential-oc/v1`` report from results.json."""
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

    # Fixed single-look reference at the final sample size.
    fixed_boundaries = {metric: reject_boundary(n_per_arm, alpha, p0_by_metric[metric]) for metric in METRICS}
    fixed_comparisons: list[dict] = []
    fixed_power: dict[tuple[str, str], float] = {}
    for tier_name in TIERS:
        tier = tiers[tier_name]
        if int(tier["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tier['n']} differs from {BASELINE_TIER} n={n_per_arm}")
        for metric in METRICS:
            p0 = p0_by_metric[metric]
            p1 = int(tier[metric]["count"]) / n_per_arm
            bound = fixed_boundaries[metric]
            power = binom_cdf(bound, n_per_arm, p1)
            fixed_power[(tier_name, metric)] = power
            fixed_comparisons.append(
                {
                    "tier": tier_name,
                    "metric": metric,
                    "p0": _round(p0, 6),
                    "p1": _round(p1, 6),
                    "direction": "less",
                    "reject_if_candidate_successes_at_most": bound,
                    "type_i_error": _round(binom_cdf(bound, n_per_arm, p0), 8),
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
        comparisons: list[dict] = []
        for tier_name in TIERS:
            tier = tiers[tier_name]
            for metric in METRICS:
                p0 = p0_by_metric[metric]
                p1 = int(tier[metric]["count"]) / n_per_arm
                bounds = [
                    reject_boundary(n_j, a_j, p0) for n_j, a_j in zip(cumulative_n, nominal)
                ]
                null_oc = operating_characteristics(cumulative_n, bounds, p0)
                alt_oc = operating_characteristics(cumulative_n, bounds, p1)
                fixed = fixed_power[(tier_name, metric)]
                comparisons.append(
                    {
                        "tier": tier_name,
                        "metric": metric,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "direction": "less",
                        "reject_if_candidate_successes_at_most": bounds,
                        "type_i_error": null_oc["reject_prob"],
                        "type_i_stop_prob_by_look": null_oc["stop_prob_by_look"],
                        "power": alt_oc["reject_prob"],
                        "stop_prob_by_look": alt_oc["stop_prob_by_look"],
                        "expected_n_per_arm": alt_oc["expected_n_per_arm"],
                        "expected_n_reduction_pct": alt_oc["expected_n_reduction_pct"],
                        "fixed_design_power": _round(fixed, 8),
                        "power_delta_vs_fixed_pp": _round((alt_oc["reject_prob"] - fixed) * 100.0, 4),
                    }
                )
        null_errors = [c["type_i_error"] for c in comparisons]
        powers = [c["power"] for c in comparisons]
        fixed_powers = [c["fixed_design_power"] for c in comparisons]
        asn = [c["expected_n_per_arm"] for c in comparisons]
        reductions = [c["expected_n_reduction_pct"] for c in comparisons]
        deltas = [c["power_delta_vs_fixed_pp"] for c in comparisons]
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "looks": look_specs,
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
        fixed_bound = fixed_boundaries[metric]
        bounds_by_kind = {}
        for plan in plans:
            nominal_plan = [x["nominal_alpha"] for x in plan["looks"]]
            bounds_by_kind[plan["spending"]] = [
                reject_boundary(n_j, a_j, p0) for n_j, a_j in zip(cumulative_n, nominal_plan)
            ]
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
                "fixed_design_power": _round(binom_cdf(fixed_bound, n_per_arm, p1), 8),
                "plans": {},
            }
            for kind in SPENDINGS:
                oc = operating_characteristics(cumulative_n, bounds_by_kind[kind], p1)
                scenario["plans"][kind] = {
                    "reject_if_candidate_successes_at_most": bounds_by_kind[kind],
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
            "one-sided exact binomial test of the candidate arm against the fixed D0 observed rate p0 "
            "(plug-in reference), independent binomial increments between looks; this is a one-sample "
            "reference design, not the two-sample Fisher boundaries evaluated by sequential.py --observe"
        ),
        "fixed_design": {
            "n_per_arm": n_per_arm,
            "alpha": alpha,
            "boundaries_by_metric": fixed_boundaries,
            "comparisons": fixed_comparisons,
        },
        "plans": plans,
        "scenarios": {
            "description": "hypothetical candidate rates p1 = p0 - delta for the D0 attempt and chain baselines, same boundaries and increments; illustrates power/ASN where effects are moderate",
            "items": scenarios,
        },
        "summary": {
            "plans": [p["spending"] for p in plans],
            "all_type_i_le_alpha": all(p["summary"]["all_type_i_le_alpha"] for p in plans),
            "max_type_i_error": max(p["summary"]["max_type_i_error"] for p in plans),
            "min_power": min(p["summary"]["min_power"] for p in plans),
        },
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential operating characteristics ({SCHEMA})",
        f"alpha={audit['alpha']}  looks={audit['looks']}  cumulative n per arm={audit['cumulative_n_per_arm']}  "
        f"reference={audit['baseline_tier']} plug-in rate (exact binomial)",
    ]
    for plan in audit["plans"]:
        s = plan["summary"]
        alphas = "/".join(f"{x['nominal_alpha']:.4g}" for x in plan["looks"])
        lines.append(
            f"\n[{plan['spending']}] nominal alpha={alphas}  max_type_i={s['max_type_i_error']:.6f}  "
            f"power {s['min_power']:.4f}-{s['max_power']:.4f} (fixed {s['min_fixed_design_power']:.4f}-{s['max_fixed_design_power']:.4f})  "
            f">=80%={s['comparisons_power_ge_80pct']}/12 (fixed {s['fixed_comparisons_power_ge_80pct']}/12)  "
            f"ASN {s['min_expected_n_per_arm']:.1f}-{s['max_expected_n_per_arm']:.1f}"
        )
        lines.append("tier metric   bounds        power   fixed   delta_pp  stop_by_look          E[n]    red%")
        for c in plan["comparisons"]:
            stops = "/".join(f"{v:.4f}" for v in c["stop_prob_by_look"])
            lines.append(
                f"{c['tier']:<4} {c['metric']:<7}  {str(c['reject_if_candidate_successes_at_most']):<12}  "
                f"{c['power']:.4f}  {c['fixed_design_power']:.4f}  {c['power_delta_vs_fixed_pp']:+7.2f}  "
                f"{stops:<22}  {c['expected_n_per_arm']:6.1f}  {c['expected_n_reduction_pct']:5.1f}"
            )
    if audit.get("scenarios", {}).get("items"):
        lines.append("\n[moderate-effect scenarios] metric p0->p1 (delta_pp)   fixed   obf_power  obf_E[n]   pocock_power  pocock_E[n]")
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
    parser = argparse.ArgumentParser(description="Exact operating characteristics of the sequential plan.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_oc.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="family-wise one-sided alpha (default 0.05)")
    parser.add_argument("--looks", type=str, default="0.4,0.7,1.0", help="comma-separated look fractions ending at 1")
    parser.add_argument("--n-per-arm", type=int, default=N_PER_ARM, help="final per-arm sample size (default 240)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        looks = sequential._parse_looks(args.looks)
        audit = build_audit(args.results, alpha=args.alpha, looks=looks, n_per_arm=args.n_per_arm)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_oc: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"sequential_oc: missing {args.out}; run python scripts/sequential_oc.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"sequential_oc: drift detected in {args.out}; run python scripts/sequential_oc.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())