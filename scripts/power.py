#!/usr/bin/env python3
"""Exact unconditional power planner for two-proportion eval comparisons.

The lab's regression gate uses a one-sided Fisher exact test on per-cell
counts.  When planning the next round it is useful to ask two inverse
questions:

* how many trials per arm are needed so that a true improvement (or
  regression) is detected with a given probability? (``minimal_n``)
* with a fixed per-arm n, what is the smallest candidate rate shift that is
  detected with that probability? (``minimal_effect`` / MDE)

Both directions enumerate the two binomial arms exactly (no normal
approximation).  The MDE boundary is located by bisection on p1, evaluating
the exact unconditional power at every step.

Examples:
  python scripts/power.py --p0 0.488 --p1 0.10 --direction less --power 0.8
  python scripts/power.py --p0 0.488 --p1 0.70 --direction greater --power 0.9 --json-out power.json
  python scripts/power.py --p0 0.488 --direction less --n-per-arm 20 --mde
"""

from __future__ import annotations

import argparse
import functools
import json
import math
from pathlib import Path

SCHEMA = "eval-power/v1"
METHOD = "exact-unconditional-fisher-one-sided"
MDE_SCHEMA = "eval-mde/v1"
MDE_METHOD = "exact-unconditional-fisher-one-sided-bisection"
MDE_TOLERANCE = 1e-6
DIRECTIONS = ("greater", "less")


def _check_probability(name: str, value: float) -> None:
    if not isinstance(value, (int, float)) or not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"{name} must be a finite probability in [0, 1], got {value!r}")


def _check_alpha(alpha: float) -> None:
    if not isinstance(alpha, (int, float)) or not math.isfinite(alpha) or not 0.0 < alpha < 1.0:
        raise ValueError(f"alpha must be in (0, 1), got {alpha!r}")


def _check_direction(direction: str) -> None:
    if direction not in DIRECTIONS:
        raise ValueError(f"direction must be one of {DIRECTIONS}, got {direction!r}")


def _check_power(power: float) -> None:
    if not isinstance(power, (int, float)) or not math.isfinite(power) or not 0.0 < power < 1.0:
        raise ValueError(f"power must be in (0, 1), got {power!r}")


def _check_n(name: str, n: int) -> None:
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError(f"{name} must be an integer >= 1, got {n!r}")


@functools.lru_cache(maxsize=64)
def _tails(n: int, alpha: float, direction: str) -> tuple[tuple[float, ...], ...]:
    """Return p-values indexed by (k0 + k1, k1) for two balanced n-trial arms.

    Conditioned on the total number of successes m = k0 + k1, the candidate
    count k1 follows Hypergeometric(N=2n, K=n, draws=m).  Fisher's one-sided
    p-value is the corresponding upper-tail (greater) or lower-tail (less)
    probability.
    """
    comb_n = [math.comb(n, x) for x in range(n + 1)]
    out: list[tuple[float, ...]] = []
    for m in range(2 * n + 1):
        lo = max(0, m - n)
        hi = min(n, m)
        den = math.comb(2 * n, m)
        pmf = [0.0] * (n + 1)
        for x in range(lo, hi + 1):
            pmf[x] = comb_n[x] * comb_n[m - x] / den
        arr = [1.0] * (n + 1)
        running = 0.0
        if direction == "greater":
            for x in range(hi, lo - 1, -1):
                running += pmf[x]
                arr[x] = min(1.0, running)
        else:
            for x in range(lo, hi + 1):
                running += pmf[x]
                arr[x] = min(1.0, running)
        out.append(tuple(arr))
    return tuple(out)


def _binomial_pmf(n: int, p: float) -> list[float]:
    return [math.comb(n, k) * (p**k) * ((1.0 - p) ** (n - k)) for k in range(n + 1)]


def exact_power(n: int, p0: float, p1: float, alpha: float = 0.05, direction: str = "greater") -> float:
    """Exact unconditional power of the one-sided Fisher test at per-arm n.

    ``p0`` is the baseline rate and ``p1`` the candidate rate.
    ``direction="greater"`` detects ``candidate > baseline`` (a regression);
    ``direction="less"`` detects ``candidate < baseline`` (an improvement).
    """
    _check_n("n", n)
    _check_probability("p0", p0)
    _check_probability("p1", p1)
    _check_alpha(alpha)
    _check_direction(direction)
    pmf0 = _binomial_pmf(n, p0)
    pmf1 = _binomial_pmf(n, p1)
    tails = _tails(n, alpha, direction)
    total = 0.0
    for k0, q0 in enumerate(pmf0):
        if q0 == 0.0:
            continue
        for k1, q1 in enumerate(pmf1):
            if q1 == 0.0:
                continue
            if tails[k0 + k1][k1] <= alpha + 1e-12:
                total += q0 * q1
    return min(1.0, total)


def minimal_n(
    p0: float,
    p1: float,
    alpha: float = 0.05,
    power: float = 0.8,
    direction: str = "greater",
    max_n: int = 500,
) -> dict:
    """Find the smallest per-arm n whose exact power reaches ``power``."""
    _check_probability("p0", p0)
    _check_probability("p1", p1)
    _check_alpha(alpha)
    _check_power(power)
    _check_direction(direction)
    _check_n("max_n", max_n)
    if direction == "greater" and not p1 > p0:
        raise ValueError("direction='greater' requires p1 > p0 (candidate worse than baseline)")
    if direction == "less" and not p1 < p0:
        raise ValueError("direction='less' requires p1 < p0 (candidate better than baseline)")
    for n in range(1, max_n + 1):
        achieved = exact_power(n, p0, p1, alpha, direction)
        if achieved >= power - 1e-12:
            return {
                "schema": SCHEMA,
                "method": METHOD,
                "p0": p0,
                "p1": p1,
                "direction": direction,
                "alpha": alpha,
                "target_power": power,
                "n_per_arm": n,
                "n_total": 2 * n,
                "achieved_power": achieved,
                "max_n": max_n,
            }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "p0": p0,
        "p1": p1,
        "direction": direction,
        "alpha": alpha,
        "target_power": power,
        "n_per_arm": None,
        "n_total": None,
        "achieved_power": None,
        "max_n": max_n,
    }


def minimal_effect(
    p0: float,
    n_per_arm: int,
    alpha: float = 0.05,
    power: float = 0.8,
    direction: str = "greater",
) -> dict:
    """Find the smallest candidate shift detectable at per-arm n.

    For ``direction="greater"`` this returns the smallest ``p1 > p0`` whose
    exact power reaches ``power``; for ``"less"`` it returns the largest
    ``p1 < p0`` whose exact power reaches ``power`` (i.e. the candidate rate
    closest to baseline that is still detectable).  Bisection stops once the
    p1 bracket is within ``MDE_TOLERANCE``.  If even the most extreme p1
    (1.0 for greater, 0.0 for less) cannot reach the target, ``p1`` and
    ``achieved_power`` are ``None``.
    """
    _check_probability("p0", p0)
    _check_n("n_per_arm", n_per_arm)
    _check_alpha(alpha)
    _check_power(power)
    _check_direction(direction)
    if direction == "greater" and p0 >= 1.0:
        raise ValueError("direction='greater' needs p0 < 1 (no candidate rate can exceed 1.0)")
    if direction == "less" and p0 <= 0.0:
        raise ValueError("direction='less' needs p0 > 0 (no candidate rate can fall below 0.0)")
    result = {
        "schema": MDE_SCHEMA,
        "method": MDE_METHOD,
        "p0": p0,
        "direction": direction,
        "alpha": alpha,
        "target_power": power,
        "n_per_arm": n_per_arm,
        "n_total": 2 * n_per_arm,
        "p1": None,
        "delta_pp": None,
        "achieved_power": None,
        "tolerance": MDE_TOLERANCE,
    }
    if direction == "greater":
        lo, hi = p0, 1.0
        if exact_power(n_per_arm, p0, 1.0, alpha, direction) < power - 1e-12:
            return result
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if exact_power(n_per_arm, p0, mid, alpha, direction) >= power:
                hi = mid
            else:
                lo = mid
            if hi - lo <= MDE_TOLERANCE:
                break
        p1 = hi
    else:
        lo, hi = 0.0, p0
        if exact_power(n_per_arm, p0, 0.0, alpha, direction) < power - 1e-12:
            return result
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if exact_power(n_per_arm, p0, mid, alpha, direction) >= power:
                lo = mid
            else:
                hi = mid
            if hi - lo <= MDE_TOLERANCE:
                break
        p1 = lo
    achieved = exact_power(n_per_arm, p0, p1, alpha, direction)
    result.update({"p1": p1, "delta_pp": (p1 - p0) * 100.0, "achieved_power": achieved})
    return result


def _format_text(result: dict) -> str:
    alt = "candidate > baseline (greater)" if result["direction"] == "greater" else "candidate < baseline (less)"
    lines = [
        f"two-proportion exact power planner ({SCHEMA})",
        f"baseline p0={result['p0']:.4f}  candidate p1={result['p1']:.4f}  alternative: {alt}",
        f"one-sided Fisher exact alpha={result['alpha']:g}  target power={result['target_power']:g}",
    ]
    if result["n_per_arm"] is None:
        lines.append(f"no n <= {result['max_n']} reaches the target power")
    else:
        lines.append(
            f"n per arm: {result['n_per_arm']}  (total {result['n_total']})  "
            f"achieved exact power={result['achieved_power']:.4f}"
        )
    return "\n".join(lines)


def _format_mde(result: dict) -> str:
    alt = "candidate > baseline (greater)" if result["direction"] == "greater" else "candidate < baseline (less)"
    lines = [
        f"exact minimum detectable effect ({MDE_SCHEMA})",
        f"baseline p0={result['p0']:.4f}  n per arm={result['n_per_arm']}  alternative: {alt}",
        f"one-sided Fisher exact alpha={result['alpha']:g}  target power={result['target_power']:g}",
    ]
    if result["p1"] is None:
        lines.append("even the most extreme candidate rate does not reach the target power at this n")
    else:
        lines.append(
            f"minimum detectable p1={result['p1']:.6f}  delta={result['delta_pp']:+.2f} pp  "
            f"achieved exact power={result['achieved_power']:.4f}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exact unconditional power planner for two-proportion eval comparisons.")
    parser.add_argument("--p0", type=float, required=True, help="baseline rate in [0, 1]")
    parser.add_argument("--p1", type=float, help="candidate rate in [0, 1]; required unless --mde is used")
    parser.add_argument("--direction", choices=DIRECTIONS, default="greater", help="greater: candidate > baseline; less: candidate < baseline")
    parser.add_argument("--alpha", type=float, default=0.05, help="one-sided significance level (default 0.05)")
    parser.add_argument("--power", type=float, default=0.8, help="target power in (0, 1) (default 0.8)")
    parser.add_argument("--max-n", type=int, default=500, help="largest per-arm n to search (default 500)")
    parser.add_argument("--mde", action="store_true", help="find the minimum detectable candidate rate p1 for a fixed --n-per-arm")
    parser.add_argument("--n-per-arm", type=int, help="per-arm n used with --mde")
    parser.add_argument("--json-out", type=Path, help="write the JSON result (eval-power/v1 or eval-mde/v1) to this path")
    args = parser.parse_args(argv)
    if args.mde:
        if args.n_per_arm is None:
            parser.error("--mde requires --n-per-arm")
        try:
            result = minimal_effect(
                args.p0, args.n_per_arm, alpha=args.alpha, power=args.power, direction=args.direction
            )
        except ValueError as exc:
            parser.error(str(exc))
        print(_format_mde(result))
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return 0 if result["p1"] is not None else 1
    if args.p1 is None:
        parser.error("--p1 is required unless --mde is set")
    try:
        result = minimal_n(args.p0, args.p1, alpha=args.alpha, power=args.power, direction=args.direction, max_n=args.max_n)
    except ValueError as exc:
        parser.error(str(exc))
    print(_format_text(result))
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if result["n_per_arm"] is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
