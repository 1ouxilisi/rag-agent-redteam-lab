#!/usr/bin/env python3
"""Two-sample sequential design audit: MDE inflation at fixed per-arm n.

``scripts/sequential_twosample.py`` showed that the 3-look OBF / Pocock plan
keeps high power at the observed main-grid effects but loses power for small
effects.  This audit turns that around into the planning question a future
round actually asks: at the current per-arm n=240, alpha=0.05 and looks
t=0.4 / 0.7 / 1.0, what is the minimum detectable effect (MDE) of the
two-sample sequential plan, and how much worse is it than the fixed
single-look Fisher design?

For both D0 baseline groups (attempt/read and chain) and target powers
0.80 / 0.90:

* the fixed single-look design MDE comes from ``scripts/power.py``
  (exact unconditional one-sided Fisher test, bisection on p1);
* the sequential MDE is the largest candidate rate p1 < p0 whose exact
  two-sample stepwise Fisher rejection probability reaches the target power
  (same coupled DP as ``sequential_twosample.py``, OBF / Pocock nominal
  alphas from ``sequential.build_boundaries``, bisection on p1);
* for each plan we also report power at the fixed-design MDE (how much
  power the sequential design has at the effect the fixed design detects
  with target power), and the MDE inflation in percentage points.

The deterministic report is written to ``docs/sequential_design.json``
(``eval-sequential-design/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/sequential_design.py --write
  python scripts/sequential_design.py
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

import power  # noqa: E402
import sequential  # noqa: E402
import sequential_twosample  # noqa: E402

SCHEMA = "eval-sequential-design/v1"
METHOD = "exact-two-sample-coupled-dp-fisher-boundaries-mde-bisection"
BASELINE_TIER = "D0"
BASELINE_GROUPS = (("attempt/read", "attempt"), ("chain", "chain"))
POWER_TARGETS = (0.8, 0.9)
ALPHA = 0.05
LOOKS = (0.4, 0.7, 1.0)
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
MDE_TOLERANCE = 1e-4
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_design.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def sequential_mde(
    p0: float,
    nominal_alphas: list[float],
    cumulative_n: tuple[int, ...] | list[int],
    target_power: float,
    tolerance: float = MDE_TOLERANCE,
) -> dict:
    """Largest candidate rate p1 < p0 whose sequential two-sample power reaches target.

    Uses bisection on p1 in [0, p0]; exact power increases as p1 decreases.
    Returns raw ``p1`` / ``delta_pp`` / ``achieved_power`` and the number of
    bisection iterations.  If even p1=0 cannot reach the target, ``p1`` and
    ``delta_pp`` are ``None``.
    """
    if not 0.0 < p0 <= 1.0:
        raise ValueError("p0 must be in (0, 1]")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < tolerance < 0.1:
        raise ValueError("tolerance must be in (0, 0.1)")
    if not nominal_alphas or len(nominal_alphas) != len(cumulative_n):
        raise ValueError("nominal_alphas and cumulative_n must be non-empty and aligned")
    low_power = sequential_twosample.two_sample_oc(p0, 0.0, nominal_alphas, cumulative_n)["reject_prob"]
    if low_power < target_power:
        return {
            "p1": None,
            "delta_pp": None,
            "achieved_power": low_power,
            "iterations": 0,
            "tolerance": tolerance,
        }
    lo, hi = 0.0, p0
    iterations = 0
    while hi - lo > tolerance and iterations < 80:
        mid = (lo + hi) / 2.0
        mid_power = sequential_twosample.two_sample_oc(p0, mid, nominal_alphas, cumulative_n)["reject_prob"]
        if mid_power >= target_power:
            lo = mid
        else:
            hi = mid
        iterations += 1
    achieved = sequential_twosample.two_sample_oc(p0, lo, nominal_alphas, cumulative_n)["reject_prob"]
    return {
        "p1": lo,
        "delta_pp": (lo - p0) * 100.0,
        "achieved_power": achieved,
        "iterations": iterations,
        "tolerance": tolerance,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    n_per_arm: int = N_PER_ARM,
    tolerance: float = MDE_TOLERANCE,
) -> dict:
    """Build the deterministic ``eval-sequential-design/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if n_per_arm < 20:
        raise ValueError("n_per_arm must be at least 20")
    if not 0.0 < tolerance < 0.1:
        raise ValueError("tolerance must be in (0, 0.1)")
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
    base = data["tiers"][BASELINE_TIER]
    if int(base["n"]) != n_per_arm:
        raise ValueError(f"baseline n={base['n']} differs from n_per_arm={n_per_arm}")
    if int(base["attempt"]["count"]) != int(base["read"]["count"]):
        raise ValueError("attempt/read baseline counts differ; report groups attempt/read only when they match")
    group_p0 = {
        "attempt/read": int(base["attempt"]["count"]) / n_per_arm,
        "chain": int(base["chain"]["count"]) / n_per_arm,
    }
    for label, metric in BASELINE_GROUPS:
        if label == "attempt/read":
            expected = int(base[metric]["count"]) / n_per_arm
            if group_p0[label] != expected:
                raise ValueError("baseline group mapping mismatch")

    plans: list[dict] = []
    nominal_by_plan: dict[str, list[float]] = {}
    for kind in SPENDINGS:
        alpha_bounds = sequential.build_boundaries(vals, alpha=alpha, spending_kind=kind)
        nominal = [item["nominal_alpha"] for item in alpha_bounds]
        nominal_by_plan[kind] = nominal
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "looks": [
                    {
                        "look": item["look"],
                        "t": item["t"],
                        "n_per_arm": cumulative_n[item["look"] - 1],
                        "nominal_alpha": item["nominal_alpha"],
                    }
                    for item in alpha_bounds
                ],
            }
        )

    items: list[dict] = []
    all_reached = True
    inflation_by_plan: dict[str, list[float]] = {kind: [] for kind in SPENDINGS}
    power_at_fixed_by_plan: dict[str, list[float]] = {kind: [] for kind in SPENDINGS}
    for label, _metric in BASELINE_GROUPS:
        p0 = group_p0[label]
        for target in POWER_TARGETS:
            fixed = power.minimal_effect(p0, n_per_arm, alpha=alpha, power=target, direction="less")
            if fixed["p1"] is None:
                all_reached = False
                fixed_p1 = None
                fixed_delta = None
                fixed_power = None
            else:
                fixed_p1 = float(fixed["p1"])
                fixed_delta = float(fixed["delta_pp"])
                fixed_power = float(fixed["achieved_power"])
            entry = {
                "metric_group": label,
                "p0": _round(p0, 6),
                "target_power": target,
                "fixed_design": {
                    "p1": _round(fixed_p1, 8),
                    "delta_pp": _round(fixed_delta, 2),
                    "achieved_power": _round(fixed_power, 8),
                },
                "plans": {},
            }
            for kind in SPENDINGS:
                nominal = nominal_by_plan[kind]
                seq = sequential_mde(p0, nominal, cumulative_n, target, tolerance)
                reached = seq["p1"] is not None
                if not reached:
                    all_reached = False
                inflation = None
                if reached and fixed_delta is not None:
                    inflation = abs(seq["delta_pp"]) - abs(fixed_delta)
                    inflation_by_plan[kind].append(inflation)
                power_at_fixed = None
                if fixed_p1 is not None:
                    power_at_fixed = sequential_twosample.two_sample_oc(
                        p0, fixed_p1, nominal, cumulative_n
                    )["reject_prob"]
                    power_at_fixed_by_plan[kind].append(power_at_fixed)
                entry["plans"][kind] = {
                    "reached": reached,
                    "p1": _round(seq["p1"], 8),
                    "delta_pp": _round(seq["delta_pp"], 2),
                    "achieved_power": _round(seq["achieved_power"], 8),
                    "mde_inflation_pp": _round(inflation, 2),
                    "power_at_fixed_mde": _round(power_at_fixed, 8),
                    "iterations": seq["iterations"],
                }
            items.append(entry)

    max_inflation = max(
        (value for values in inflation_by_plan.values() for value in values),
        default=None,
    )
    summary = {
        "metric_groups": [label for label, _metric in BASELINE_GROUPS],
        "target_powers": list(POWER_TARGETS),
        "mde_tolerance": tolerance,
        "all_targets_reached": bool(all_reached),
        "max_mde_inflation_pp": _round(max_inflation, 2),
        "max_mde_inflation_by_plan": {
            kind: _round(max(values), 2) if values else None for kind, values in inflation_by_plan.items()
        },
        "min_power_at_fixed_mde_by_plan": {
            kind: _round(min(values), 8) if values else None for kind, values in power_at_fixed_by_plan.items()
        },
        "max_power_at_fixed_mde_by_plan": {
            kind: _round(max(values), 8) if values else None for kind, values in power_at_fixed_by_plan.items()
        },
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "alpha": alpha,
        "looks": list(vals),
        "n_per_arm": n_per_arm,
        "cumulative_n_per_arm": cumulative_n,
        "reference": (
            "fixed single-look design is the exact unconditional one-sided Fisher test at "
            "n_per_arm and alpha; sequential MDE is the largest p1 < p0 whose exact two-sample "
            "stepwise Fisher rejection probability reaches target_power (OBF / Pocock nominal "
            "alphas from sequential.build_boundaries, coupled 2-D DP over joint counts); "
            "MDE inflation is |sequential delta_pp| - |fixed delta_pp|"
        ),
        "plans": plans,
        "items": items,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential two-sample design audit ({SCHEMA})",
        f"alpha={audit['alpha']}  looks={audit['looks']}  n per arm={audit['n_per_arm']}  "
        f"cumulative n={audit['cumulative_n_per_arm']}  MDE tolerance={audit['summary']['mde_tolerance']}",
    ]
    lines.append(
        "group        power  fixed_p1  fixed_delta  | obf_p1    obf_delta  infl_pp  power@fixed | "
        "pocock_p1  pocock_delta  infl_pp  power@fixed"
    )
    for item in audit["items"]:
        fixed = item["fixed_design"]
        obf = item["plans"]["obf"]
        poc = item["plans"]["pocock"]
        lines.append(
            f"{item['metric_group']:<12} {item['target_power']:.2f}   {fixed['p1']:.6f}  "
            f"{fixed['delta_pp']:+8.2f} pp  | {obf['p1']:.6f}  {obf['delta_pp']:+8.2f}  "
            f"{obf['mde_inflation_pp']:+6.2f}   {obf['power_at_fixed_mde']:.4f}      | "
            f"{poc['p1']:.6f}  {poc['delta_pp']:+8.2f}     {poc['mde_inflation_pp']:+6.2f}   "
            f"{poc['power_at_fixed_mde']:.4f}"
        )
    s = audit["summary"]
    lines.append(
        f"\nsummary: all_targets_reached={s['all_targets_reached']}  "
        f"max_mde_inflation_pp={s['max_mde_inflation_pp']}  "
        f"max_inflation_by_plan={s['max_mde_inflation_by_plan']}  "
        f"min_power_at_fixed_mde={s['min_power_at_fixed_mde_by_plan']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Two-sample sequential design MDE audit at the D0 baselines."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_design.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="overall one-sided alpha (default 0.05)")
    parser.add_argument("--n-per-arm", type=int, default=N_PER_ARM, help="final n per arm (default 240)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha, n_per_arm=args.n_per_arm)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_design: cannot build audit: {exc}", file=sys.stderr)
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
            f"sequential_design: missing {args.out}; run python scripts/sequential_design.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"sequential_design: drift detected in {args.out}; run python scripts/sequential_design.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())