#!/usr/bin/env python3
"""Exact two-sample sequential sample-size planning for observed main-grid effects.

``scripts/sequential_design.py`` fixed n=240 per arm and asked how much the
minimum detectable effect inflates.  This audit answers the inverse planning
question: at the observed effects used by ``scripts/sequential_schedule.py``
(D1 ``attempt`` 87.9% -> 75.0% and D2 ``chain`` 48.8% -> 16.7%), what is the
smallest final n per arm for the 3-look OBF / Pocock two-sample sequential
Fisher plan to reach 80% / 90% power, compared with the exact fixed
single-look design from ``scripts/power.py``?

For each scenario and target power:

* the fixed design's smallest n comes from ``power.minimal_n``;
* the sequential design reuses the coupled exact DP of
  ``sequential_twosample.py`` under the 3 looks t=0.4 / 0.7 / 1.0
  (nominal alphas from ``sequential.build_boundaries``).  Integer look sizes
  are ``round(t * n)``; binary search on the exact power curve finds the first
  n reaching the target, and the result is locally certified by recording
  ``power(n-1) < target``;
* at the chosen sequential n we report actual achieved power, cumulative
  look sizes, null type I error at p0=p0, per-look stopping probabilities and
  expected n per arm under the target alternative, plus sample-size inflation
  versus the fixed design and savings versus the reference n=240.

The deterministic report is written to ``docs/sequential_sample_size.json``
(``eval-sequential-sample-size/v1``).  Running without ``--write`` checks
drift, mirroring ``sequential_design.py``.

Examples:
  python scripts/sequential_sample_size.py --write
  python scripts/sequential_sample_size.py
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

import power  # noqa: E402
import sequential  # noqa: E402
import sequential_twosample  # noqa: E402

SCHEMA = "eval-sequential-sample-size/v1"
METHOD = "exact-two-sample-coupled-dp-minimal-n-bisection"
BASELINE_TIER = "D0"
SCENARIOS = (("D1/attempt", "D1", "attempt"), ("D2/chain", "D2", "chain"))
POWER_TARGETS = (0.8, 0.9)
ALPHA = 0.05
LOOKS = (0.4, 0.7, 1.0)
REFERENCE_N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
MIN_N = 5
MAX_N = 600
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_sample_size.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def cumulative_n_for(n_per_arm: int, looks: tuple[float, ...] | list[float]) -> list[int]:
    """Map look fractions to strictly increasing integer cumulative n ending at n_per_arm."""
    if n_per_arm < MIN_N:
        raise ValueError(f"n_per_arm must be at least {MIN_N}")
    vals = sequential._normalize_looks(looks)
    ns = [int(round(t * n_per_arm)) for t in vals]
    if any(n_j <= 0 for n_j in ns):
        raise ValueError(f"look schedule gives non-positive sample size at n={n_per_arm}")
    if any(b <= a for a, b in zip(ns, ns[1:])) or ns[-1] != n_per_arm:
        raise ValueError(f"look schedule does not map to strictly increasing n at n={n_per_arm}")
    return ns


@functools.lru_cache(maxsize=None)
def _oc_at(
    n_per_arm: int,
    p0: float,
    p1: float,
    nominal_alphas: tuple[float, ...],
    looks: tuple[float, ...],
) -> dict:
    ns = cumulative_n_for(n_per_arm, looks)
    return sequential_twosample.two_sample_oc(p0, p1, list(nominal_alphas), ns)


def minimal_sequential_n(
    p0: float,
    p1: float,
    nominal_alphas: tuple[float, ...] | list[float],
    looks: tuple[float, ...] | list[float] = LOOKS,
    target_power: float = 0.8,
    min_n: int = MIN_N,
    max_n: int = MAX_N,
    hint_n: int | None = None,
) -> dict:
    """Smallest final n per arm whose exact sequential power reaches target.

    Uses exponential bracketing (optionally starting from a fixed-design
    ``hint_n`` when the hint itself is below target) followed by binary search
    on exact power evaluations.  The result records ``power_at_n_minus_1`` so
    the boundary ``power(n-1) < target <= power(n)`` is auditable.
    """
    if not 0.0 <= p0 <= 1.0 or not 0.0 <= p1 <= 1.0:
        raise ValueError("p0 and p1 must be in [0, 1]")
    if not p1 < p0:
        raise ValueError("minimal_sequential_n expects p1 < p0")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if min_n < MIN_N or max_n < min_n:
        raise ValueError("require min_n >= 5 and max_n >= min_n")
    nominal = tuple(float(a) for a in nominal_alphas)
    vals = sequential._normalize_looks(looks)
    if not nominal or len(nominal) != len(vals):
        raise ValueError("nominal_alphas must align with looks")
    if any(not 0.0 < a < 1.0 for a in nominal):
        raise ValueError("each nominal alpha must be in (0, 1)")
    evaluations = 0

    def power_at(n: int) -> float:
        nonlocal evaluations
        evaluations += 1
        return _oc_at(n, p0, p1, nominal, vals)["reject_prob"]

    if hint_n is not None and min_n <= hint_n <= max_n:
        if power_at(hint_n) >= target_power:
            lo, hi = min_n, hint_n
            while lo < hi:
                mid = (lo + hi) // 2
                if power_at(mid) >= target_power:
                    hi = mid
                else:
                    lo = mid + 1
            n = lo
        else:
            lo, hi = hint_n, hint_n
            while hi < max_n and power_at(hi) < target_power:
                lo = hi
                next_hi = max(hi + 1, int(math.ceil(hi * 1.5)))
                hi = min(max_n, next_hi)
            if power_at(hi) < target_power:
                return {
                    "reached": False,
                    "n_per_arm": None,
                    "power_at_n_minus_1": None,
                    "achieved_power": None,
                    "cumulative_n_per_arm": None,
                    "expected_n_per_arm": None,
                    "stop_prob_by_look": None,
                    "power_evaluations": evaluations,
                }
            if power_at(lo) < target_power:
                lo = lo + 1
            while lo < hi:
                mid = (lo + hi) // 2
                if power_at(mid) >= target_power:
                    hi = mid
                else:
                    lo = mid + 1
            n = lo
    else:
        lo = hi = min_n
        while hi < max_n and power_at(hi) < target_power:
            lo = hi
            next_hi = max(hi + 1, int(math.ceil(hi * 1.5)))
            hi = min(max_n, next_hi)
        if power_at(hi) < target_power:
            return {
                "reached": False,
                "n_per_arm": None,
                "power_at_n_minus_1": None,
                "achieved_power": None,
                "cumulative_n_per_arm": None,
                "expected_n_per_arm": None,
                "stop_prob_by_look": None,
                "power_evaluations": evaluations,
            }
        if power_at(lo) < target_power:
            lo = lo + 1
        while lo < hi:
            mid = (lo + hi) // 2
            if power_at(mid) >= target_power:
                hi = mid
            else:
                lo = mid + 1
        n = lo

    while n > min_n and power_at(n - 1) >= target_power:
        n -= 1
    oc = _oc_at(n, p0, p1, nominal, vals)
    prev_power = power_at(n - 1) if n > min_n else None
    return {
        "reached": True,
        "n_per_arm": n,
        "achieved_power": oc["reject_prob"],
        "power_at_n_minus_1": prev_power,
        "cumulative_n_per_arm": cumulative_n_for(n, vals),
        "expected_n_per_arm": oc["expected_n_per_arm"],
        "stop_prob_by_look": oc["stop_prob_by_look"],
        "power_evaluations": evaluations,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    max_n: int = MAX_N,
) -> dict:
    """Build the deterministic ``eval-sequential-sample-size/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if max_n < REFERENCE_N_PER_ARM:
        raise ValueError(f"max_n must be at least {REFERENCE_N_PER_ARM}")
    vals = sequential._normalize_looks(looks)
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    base = data["tiers"][BASELINE_TIER]
    if int(base["n"]) != REFERENCE_N_PER_ARM:
        raise ValueError(f"baseline n={base['n']} differs from reference n={REFERENCE_N_PER_ARM}")
    for _label, tier_name, _metric in SCENARIOS:
        if int(data["tiers"][tier_name]["n"]) != REFERENCE_N_PER_ARM:
            raise ValueError(f"{tier_name} n differs from reference n={REFERENCE_N_PER_ARM}")

    nominal_by_plan: dict[str, tuple[float, ...]] = {}
    spending_meta: list[dict] = []
    for kind in SPENDINGS:
        bounds = sequential.build_boundaries(vals, alpha=alpha, spending_kind=kind)
        nominal = tuple(item["nominal_alpha"] for item in bounds)
        nominal_by_plan[kind] = nominal
        spending_meta.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "nominal_alphas": [item["nominal_alpha"] for item in bounds],
            }
        )

    items: list[dict] = []
    all_reached = True
    max_null_by_plan: dict[str, float] = {}
    inflation_by_plan: dict[str, list[float]] = {kind: [] for kind in SPENDINGS}
    for label, tier_name, metric in SCENARIOS:
        p0 = int(base[metric]["count"]) / REFERENCE_N_PER_ARM
        p1 = int(data["tiers"][tier_name][metric]["count"]) / REFERENCE_N_PER_ARM
        if not p1 < p0:
            raise ValueError(f"{label}: observed p1={p1} is not below p0={p0}")
        for target in POWER_TARGETS:
            fixed = power.minimal_n(p0, p1, alpha, target, "less", max_n)
            fixed_n = fixed["n_per_arm"]
            fixed_prev = None
            if fixed_n is not None and fixed_n > 1:
                fixed_prev = power.exact_power(fixed_n - 1, p0, p1, alpha, "less")
            entry = {
                "scenario": label,
                "tier": tier_name,
                "metric": metric,
                "p0": _round(p0, 6),
                "p1": _round(p1, 6),
                "direction": "less",
                "target_power": target,
                "fixed_design": {
                    "reached": fixed_n is not None,
                    "n_per_arm": fixed_n,
                    "achieved_power": _round(fixed["achieved_power"], 8),
                    "power_at_n_minus_1": _round(fixed_prev, 8),
                },
                "plans": {},
            }
            for kind in SPENDINGS:
                nominal = nominal_by_plan[kind]
                seq = minimal_sequential_n(
                    p0, p1, nominal, vals, target, max_n=max_n, hint_n=fixed_n
                )
                if not seq["reached"]:
                    all_reached = False
                    entry["plans"][kind] = {
                        "reached": False,
                        "n_per_arm": None,
                        "n_total": None,
                        "cumulative_n_per_arm": None,
                        "achieved_power": None,
                        "power_at_n_minus_1": None,
                        "sample_size_inflation": None,
                        "sample_size_inflation_pct": None,
                        "saved_vs_reference_n": None,
                        "fraction_of_reference_n": None,
                        "null_type_i_error": None,
                        "stop_prob_by_look": None,
                        "expected_n_per_arm": None,
                        "expected_n_reduction_pct": None,
                        "power_evaluations": seq["power_evaluations"],
                    }
                    continue
                n = int(seq["n_per_arm"])
                ns = seq["cumulative_n_per_arm"]
                null_oc = sequential_twosample.two_sample_oc(p0, p0, list(nominal), ns)
                null_error = null_oc["reject_prob"]
                max_null_by_plan[kind] = max(max_null_by_plan.get(kind, 0.0), null_error)
                inflation = None
                inflation_pct = None
                if fixed_n is not None:
                    inflation = n - fixed_n
                    inflation_pct = (n / fixed_n - 1.0) * 100.0
                    inflation_by_plan[kind].append(inflation_pct)
                expected_n = seq["expected_n_per_arm"]
                entry["plans"][kind] = {
                    "reached": True,
                    "n_per_arm": n,
                    "n_total": 2 * n,
                    "cumulative_n_per_arm": ns,
                    "achieved_power": _round(seq["achieved_power"], 8),
                    "power_at_n_minus_1": _round(seq["power_at_n_minus_1"], 8),
                    "sample_size_inflation": inflation,
                    "sample_size_inflation_pct": _round(inflation_pct, 4),
                    "saved_vs_reference_n": REFERENCE_N_PER_ARM - n,
                    "fraction_of_reference_n": _round(n / REFERENCE_N_PER_ARM, 4),
                    "null_type_i_error": _round(null_error, 8),
                    "stop_prob_by_look": seq["stop_prob_by_look"],
                    "expected_n_per_arm": expected_n,
                    "expected_n_reduction_pct": _round(
                        (1.0 - expected_n / n) * 100.0, 4
                    ),
                    "power_evaluations": seq["power_evaluations"],
                }
            items.append(entry)

    reached_plans = [
        (item, kind, item["plans"][kind])
        for item in items
        for kind in SPENDINGS
        if item["plans"][kind].get("n_per_arm") is not None
    ]
    max_plan = max(
        reached_plans,
        key=lambda row: (
            row[2]["n_per_arm"],
            row[0]["target_power"],
            row[1],
            row[0]["scenario"],
        ),
        default=None,
    )
    max_n_value = max_plan[2]["n_per_arm"] if max_plan else None
    max_null = max(max_null_by_plan.values(), default=0.0)
    summary = {
        "items": len(items),
        "plans_per_item": len(SPENDINGS),
        "all_targets_reached": bool(all_reached),
        "min_n_per_arm": min(
            (row[2]["n_per_arm"] for row in reached_plans), default=None
        ),
        "max_n_per_arm": max_n_value,
        "max_n_scenario": max_plan[0]["scenario"] if max_plan else None,
        "max_n_target_power": max_plan[0]["target_power"] if max_plan else None,
        "max_n_spending": max_plan[1] if max_plan else None,
        "all_within_reference_n": bool(
            all(row[2]["n_per_arm"] <= REFERENCE_N_PER_ARM for row in reached_plans)
        ),
        "max_sample_size_inflation_pct_by_plan": {
            kind: _round(max(values), 4) if values else None
            for kind, values in inflation_by_plan.items()
        },
        "min_sample_size_inflation_pct_by_plan": {
            kind: _round(min(values), 4) if values else None
            for kind, values in inflation_by_plan.items()
        },
        "max_null_type_i_error": _round(max_null, 8),
        "max_null_type_i_error_by_plan": {
            kind: _round(value, 8) for kind, value in max_null_by_plan.items()
        },
        "all_null_type_i_le_alpha": bool(max_null <= alpha),
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "alpha": alpha,
        "looks": list(vals),
        "reference_n_per_arm": REFERENCE_N_PER_ARM,
        "power_targets": list(POWER_TARGETS),
        "spendings": spending_meta,
        "reference": (
            "fixed design is power.minimal_n (exact unconditional one-sided Fisher at alpha); "
            "sequential n is the first final n per arm whose exact two-sample stepwise Fisher "
            "rejection probability reaches target_power under the 3 looks t=0.4/0.7/1.0 "
            "(cumulative n=round(t*n), nominal alphas from sequential.build_boundaries, "
            "coupled 2-D DP over joint counts), with power_at_n_minus_1 recorded as the "
            "boundary certificate; sample-size inflation is n_seq - n_fixed"
        ),
        "items": items,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential two-sample sample-size planning audit ({SCHEMA})",
        f"alpha={audit['alpha']}  looks={audit['looks']}  reference n per arm={audit['reference_n_per_arm']}  "
        f"targets={audit['power_targets']}",
    ]
    lines.append(
        "scenario    power  fixed_n  | obf_n  infl_n  infl%   power   prev     null    E[n]   | "
        "poc_n  infl_n  infl%   power   prev     null    E[n]"
    )
    for item in audit["items"]:
        fixed = item["fixed_design"]
        obf = item["plans"]["obf"]
        poc = item["plans"]["pocock"]
        lines.append(
            f"{item['scenario']:<11} {item['target_power']:.2f}   {fixed['n_per_arm']:>4}    | "
            f"{obf['n_per_arm']:>4}   {obf['sample_size_inflation']:>+4}   "
            f"{obf['sample_size_inflation_pct']:>5.1f}%  {obf['achieved_power']:.4f}  "
            f"{obf['power_at_n_minus_1']:.4f}  {obf['null_type_i_error']:.5f}  "
            f"{obf['expected_n_per_arm']:>6.1f}  | "
            f"{poc['n_per_arm']:>4}   {poc['sample_size_inflation']:>+4}   "
            f"{poc['sample_size_inflation_pct']:>5.1f}%  {poc['achieved_power']:.4f}  "
            f"{poc['power_at_n_minus_1']:.4f}  {poc['null_type_i_error']:.5f}  "
            f"{poc['expected_n_per_arm']:>6.1f}"
        )
    s = audit["summary"]
    lines.append(
        f"\nsummary: all_targets_reached={s['all_targets_reached']} "
        f"max_n_per_arm={s['max_n_per_arm']} ({s['max_n_scenario']}, "
        f"{s['max_n_target_power']}, {s['max_n_spending']}) "
        f"all_within_reference_n={s['all_within_reference_n']} "
        f"max_inflation_by_plan={s['max_sample_size_inflation_pct_by_plan']} "
        f"max_null_type_i_error={s['max_null_type_i_error']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact two-sample sequential sample-size planning for observed main-grid effects."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_sample_size.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="overall one-sided alpha (default 0.05)")
    parser.add_argument("--max-n", type=int, default=MAX_N, help="maximum per-arm n searched (default 600)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha, max_n=args.max_n)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_sample_size: cannot build audit: {exc}", file=sys.stderr)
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
            f"sequential_sample_size: missing {args.out}; run python scripts/sequential_sample_size.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"sequential_sample_size: drift detected in {args.out}; run python scripts/sequential_sample_size.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())