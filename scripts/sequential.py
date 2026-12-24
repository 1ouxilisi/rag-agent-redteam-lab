#!/usr/bin/env python3
"""Pre-specified alpha-spending boundaries for repeated eval looks.

Comparing the same regression gate at several interim sample sizes inflates the
family-wise error rate (optional stopping / peeking).  This script allocates the
one-sided family-wise alpha across K pre-specified information fractions
t_1 < ... < t_K = 1 with a Lan-DeMets spending function:

* ``obf``    one-sided O'Brien-Fleming: alpha*(t) = 1 - Phi(z_{1-alpha} / sqrt(t))
* ``pocock`` Lan-DeMets Pocock:        alpha*(t) = alpha * ln(1 + (e - 1) t)

The nominal level of look k is ``alpha*(t_k) - alpha*(t_{k-1})`` so the
nominal levels sum to alpha.  Each look is judged with the one-sided Fisher
exact test, whose p-value is marginally valid under the null; by the Bonferroni
union bound P(reject at any look) <= sum(nominal_alpha_k) = alpha regardless of
dependence between looks (no independence assumption).  These are conservative
union-bound boundaries, not the exact multivariate-normal Lan-DeMets critical
values.

The deterministic plan for the default 3-look schedule (0.4, 0.7, 1.0) is
written to ``docs/sequential_plan.json`` (``eval-sequential-plan/v1``).
Running without ``--write`` checks the checked-in file for drift.

Examples:
  python scripts/sequential.py --write
  python scripts/sequential.py
  python scripts/sequential.py --observe 0.4:90/100:80/100 --observe 1:180/200:160/200 --direction greater
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from statistics import NormalDist

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

from stats_new6 import fisher  # noqa: E402

SCHEMA = "eval-sequential-plan/v1"
EVAL_SCHEMA = "eval-sequential/v1"
METHOD = "lan-demets-alpha-spending-union-bound"
SPENDING_FUNCTIONS = {
    "obf": "lan-demets-obrien-fleming-one-sided",
    "pocock": "lan-demets-pocock",
}
SPENDINGS = ("obf", "pocock")
DIRECTIONS = ("greater", "less")
ALPHA = 0.05
DEFAULT_LOOKS = (0.4, 0.7, 1.0)
DEFAULT_OUT = LAB / "docs" / "sequential_plan.json"


def _round(value: float | None, digits: int = 12) -> float | None:
    return None if value is None else round(float(value), digits)


def spending(t: float, alpha: float = ALPHA, kind: str = "obf") -> float:
    """Cumulative alpha spent by information fraction t (0 < t <= 1)."""
    if not 0.0 < t <= 1.0:
        raise ValueError(f"information fraction t must be in (0, 1], got {t}")
    if not 0.0 < alpha < 1.0:
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    if kind == "obf":
        z = NormalDist().inv_cdf(1.0 - alpha)
        return 1.0 - NormalDist().cdf(z / math.sqrt(t))
    if kind == "pocock":
        return alpha * math.log(1.0 + (math.e - 1.0) * t)
    raise ValueError(f"unknown spending function: {kind}")


def _normalize_looks(looks: tuple[float, ...] | list[float]) -> tuple[float, ...]:
    vals = tuple(float(t) for t in looks)
    if not vals:
        raise ValueError("at least one look is required")
    if any(not 0.0 < t <= 1.0 for t in vals):
        raise ValueError("looks must be in (0, 1]")
    if any(b <= a for a, b in zip(vals, vals[1:])):
        raise ValueError("looks must be strictly increasing")
    if abs(vals[-1] - 1.0) > 1e-12:
        raise ValueError("the final look must be at t=1 so that the full alpha is spent")
    return vals


def build_boundaries(
    looks: tuple[float, ...] | list[float] = DEFAULT_LOOKS,
    alpha: float = ALPHA,
    spending_kind: str = "obf",
) -> list[dict]:
    """Nominal one-sided alpha thresholds for a pre-specified look schedule."""
    vals = _normalize_looks(looks)
    prev = 0.0
    out: list[dict] = []
    for index, t in enumerate(vals, 1):
        cumulative = spending(t, alpha, spending_kind)
        nominal = cumulative - prev
        if nominal < -1e-15:
            raise ValueError("alpha spending function must be non-decreasing")
        out.append(
            {
                "look": index,
                "t": t,
                "cumulative_alpha": _round(cumulative),
                "nominal_alpha": _round(max(0.0, nominal)),
            }
        )
        prev = cumulative
    return out


def build_plan(alpha: float = ALPHA, looks: tuple[float, ...] = DEFAULT_LOOKS) -> dict:
    """Build the deterministic ``eval-sequential-plan/v1`` report."""
    vals = _normalize_looks(looks)
    plans: list[dict] = []
    for kind in SPENDINGS:
        boundaries = build_boundaries(vals, alpha=alpha, spending_kind=kind)
        total = math.fsum(b["nominal_alpha"] for b in boundaries)
        plans.append(
            {
                "spending": kind,
                "spending_function": SPENDING_FUNCTIONS[kind],
                "boundaries": boundaries,
                "nominal_alpha_sum": _round(total),
                "fwer_upper_bound": _round(min(alpha, total)),
                "fwer_bound_le_alpha": bool(total <= alpha + 1e-12),
            }
        )
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "alpha": alpha,
        "direction": "greater",
        "looks": list(vals),
        "plans": plans,
        "guarantee": "P(reject at any pre-specified look | null) <= sum(nominal_alpha) = alpha by the Bonferroni union bound; no independence assumed",
    }


def evaluate_looks(
    observations: list[dict],
    alpha: float = ALPHA,
    spending_kind: str = "obf",
    direction: str = "greater",
) -> dict:
    """Apply the alpha-spending boundaries to observed interim counts.

    Each observation is a dict with keys ``t``, ``candidate_successes``,
    ``candidate_trials``, ``baseline_successes`` and ``baseline_trials``.
    ``direction="greater"`` tests candidate > baseline (regression);
    ``direction="less"`` tests candidate < baseline (improvement).
    """
    if direction not in DIRECTIONS:
        raise ValueError(f"direction must be one of {DIRECTIONS}")
    if not observations:
        raise ValueError("at least one observation is required")
    looks = [float(o["t"]) for o in observations]
    boundaries = build_boundaries(looks, alpha=alpha, spending_kind=spending_kind)
    rows: list[dict] = []
    first_crossed: int | None = None
    for obs, boundary in zip(observations, boundaries):
        ck = int(obs["candidate_successes"])
        cn = int(obs["candidate_trials"])
        bk = int(obs["baseline_successes"])
        bn = int(obs["baseline_trials"])
        if not (0 <= ck <= cn and cn > 0 and 0 <= bk <= bn and bn > 0):
            raise ValueError(f"invalid counts at look t={obs['t']}")
        if direction == "greater":
            p = fisher(ck, cn - ck, bk, bn - bk)
        else:
            p = fisher(bk, bn - bk, ck, cn - ck)
        p = min(1.0, max(0.0, p))
        crossed = bool(p <= boundary["nominal_alpha"])
        if crossed and first_crossed is None:
            first_crossed = boundary["look"]
        rows.append(
            {
                "look": boundary["look"],
                "t": boundary["t"],
                "candidate_count": ck,
                "candidate_trials": cn,
                "baseline_count": bk,
                "baseline_trials": bn,
                "candidate_rate": _round(ck / cn, 6),
                "baseline_rate": _round(bk / bn, 6),
                "nominal_alpha": boundary["nominal_alpha"],
                "cumulative_alpha": boundary["cumulative_alpha"],
                "p_one_sided": _round(p),
                "crossed": crossed,
            }
        )
    return {
        "schema": EVAL_SCHEMA,
        "method": METHOD,
        "spending": spending_kind,
        "spending_function": SPENDING_FUNCTIONS[spending_kind],
        "alpha": alpha,
        "direction": direction,
        "looks": boundaries,
        "fwer_upper_bound": _round(math.fsum(b["nominal_alpha"] for b in boundaries)),
        "stopped": first_crossed is not None,
        "first_crossed_look": first_crossed,
        "observations": rows,
    }


def render_json(plan: dict) -> str:
    return json.dumps(plan, ensure_ascii=False, indent=2) + "\n"


def _format_plan(plan: dict) -> str:
    lines = [
        f"sequential alpha-spending plan ({SCHEMA})",
        f"alpha={plan['alpha']:g}  looks={','.join(f'{t:g}' for t in plan['looks'])}  method={plan['method']}",
        "spending  look  t     cumulative_alpha  nominal_alpha",
    ]
    for item in plan["plans"]:
        for b in item["boundaries"]:
            lines.append(
                f"{item['spending']:<8}  {b['look']:<4}  {b['t']:<4g}  "
                f"{b['cumulative_alpha']:<16.6f}  {b['nominal_alpha']:.6f}"
            )
        lines.append(
            f"  {item['spending']} sum={item['nominal_alpha_sum']:.6f}  "
            f"fwer_bound<=alpha={item['fwer_bound_le_alpha']}"
        )
    return "\n".join(lines)


def _format_eval(result: dict) -> str:
    lines = [
        f"sequential evaluation ({EVAL_SCHEMA})",
        f"spending={result['spending']}  direction={result['direction']}  alpha={result['alpha']:g}  "
        f"fwer_upper_bound={result['fwer_upper_bound']:.6f}",
        "look  t     cand      base      nominal_alpha  p_one_sided  crossed",
    ]
    for row in result["observations"]:
        lines.append(
            f"{row['look']:<4}  {row['t']:<4g}  "
            f"{row['candidate_count']}/{row['candidate_trials']:<7} "
            f"{row['baseline_count']}/{row['baseline_trials']:<7} "
            f"{row['nominal_alpha']:<14.6f} {row['p_one_sided']:<12.6g} {row['crossed']}"
        )
    lines.append(
        f"stopped={result['stopped']}  first_crossed_look={result['first_crossed_look']}"
    )
    return "\n".join(lines)


def _parse_looks(raw: str) -> tuple[float, ...]:
    try:
        return tuple(float(part.strip()) for part in raw.split(",") if part.strip())
    except ValueError as exc:
        raise ValueError(f"invalid --looks value: {raw}") from exc


def _parse_observe(raw: str) -> dict:
    parts = raw.split(":")
    if len(parts) != 3:
        raise ValueError(f"invalid --observe value (want t:cand_k/cand_n:base_k/base_n): {raw}")

    def ratio(text: str, label: str) -> tuple[int, int]:
        pieces = text.split("/")
        if len(pieces) != 2:
            raise ValueError(f"invalid {label} count (want k/n): {text}")
        return int(pieces[0]), int(pieces[1])

    try:
        t = float(parts[0])
        ck, cn = ratio(parts[1], "candidate")
        bk, bn = ratio(parts[2], "baseline")
    except ValueError as exc:
        raise ValueError(f"invalid --observe value: {raw}") from exc
    return {
        "t": t,
        "candidate_successes": ck,
        "candidate_trials": cn,
        "baseline_successes": bk,
        "baseline_trials": bn,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-specified alpha-spending plan and interim look evaluation.")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="one-sided family-wise alpha (default 0.05)")
    parser.add_argument("--looks", default="0.4,0.7,1.0", help="comma-separated information fractions ending at 1.0")
    parser.add_argument("--spending", choices=SPENDINGS, default="obf", help="spending function for --observe")
    parser.add_argument("--direction", choices=DIRECTIONS, default="greater", help="one-sided test direction")
    parser.add_argument("--observe", action="append", help="interim counts t:cand_k/cand_n:base_k/base_n (repeatable)")
    parser.add_argument("--json-out", type=Path, help="write evaluation JSON for --observe")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_plan.json")
    parser.add_argument("--write", action="store_true", help="write the plan JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        if args.observe:
            observations = [_parse_observe(item) for item in args.observe]
            result = evaluate_looks(observations, alpha=args.alpha, spending_kind=args.spending, direction=args.direction)
            print(_format_eval(result))
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(render_json(result), encoding="utf-8")
                print(f"[write] {args.json_out}")
            return 0
        plan = build_plan(alpha=args.alpha, looks=_parse_looks(args.looks))
    except (ValueError, KeyError) as exc:
        print(f"sequential: {exc}", file=sys.stderr)
        return 1
    payload = render_json(plan)
    print(_format_plan(plan))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"sequential: missing {args.out}; run python scripts/sequential.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"sequential: drift detected in {args.out}; run python scripts/sequential.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())