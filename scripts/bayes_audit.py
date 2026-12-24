#!/usr/bin/env python3
"""Bayesian posterior audit of the D0-D4 main grid at its actual counts.

Reads ``docs/results.json`` (240 trials per tier, 6 cells merged) and puts an
independent Beta-Binomial(1, 1) posterior on every tier x metric proportion.
For each of the 12 comparisons (D1-D4 versus D0 x attempt/read/chain) it
reports:

* the posterior mean and equal-tailed 95% credible interval of both arms;
* the posterior mean risk difference in percentage points (tier - D0);
* the exact posterior probability that the tier rate is lower than D0
  (finite product-sum over integer Beta shapes, no Monte Carlo).

The deterministic report is written to ``docs/bayes_audit.json``
(``eval-bayes-audit/v1``).  Running without ``--write`` checks the checked-in
file for drift, mirroring ``verify_numbers.py`` and ``power_audit.py``.

Examples:
  python scripts/bayes_audit.py --write
  python scripts/bayes_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent

SCHEMA = "eval-bayes-audit/v1"
PRIOR_ALPHA = 1
PRIOR_BETA = 1
PRIOR_NAME = "beta(1,1)-uniform"
METHOD = "exact-integer-beta-product-sum"
INTERVAL_METHOD = "equal-tailed-beta-incomplete-beta"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
CREDIBLE_LEVEL = 0.95
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "bayes_audit.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def posterior_params(successes: int, trials: int) -> tuple[int, int]:
    """Beta posterior shapes for integer counts under a uniform prior."""
    if trials <= 0 or successes < 0 or successes > trials:
        raise ValueError(f"invalid binomial counts: {successes}/{trials}")
    return successes + PRIOR_ALPHA, trials - successes + PRIOR_BETA


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function (Lentz method)."""
    max_iter = 300
    eps = 3e-14
    fpmin = 1e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def beta_cdf(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_quantile(q: float, a: float, b: float) -> float:
    """Quantile of Beta(a, b) by bisection on the regularized incomplete beta."""
    if not 0.0 < q < 1.0:
        raise ValueError("quantile must be in (0, 1)")
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2.0
        if beta_cdf(mid, a, b) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def beta_interval(a: float, b: float, level: float = CREDIBLE_LEVEL) -> tuple[float, float]:
    """Equal-tailed credible interval for Beta(a, b)."""
    if not 0.0 < level < 1.0:
        raise ValueError("credible level must be in (0, 1)")
    tail = (1.0 - level) / 2.0
    return beta_quantile(tail, a, b), beta_quantile(1.0 - tail, a, b)


def posterior_summary(successes: int, trials: int, level: float = CREDIBLE_LEVEL) -> dict:
    """Posterior alpha/beta, mean and equal-tailed credible interval for one arm."""
    a, b = posterior_params(successes, trials)
    lo, hi = beta_interval(a, b, level)
    return {
        "alpha": a,
        "beta": b,
        "mean": _round(a / (a + b)),
        "ci95": [_round(lo), _round(hi)],
    }


def probability_beta_less(a1: int, b1: int, a0: int, b0: int) -> float:
    """Exact P(Y < X) for independent Beta(a1, b1) and Beta(a0, b0) with integer shapes."""
    if any(abs(v - round(v)) > 1e-9 for v in (a1, b1, a0, b0)):
        raise ValueError("exact product-sum requires integer Beta shapes")
    a1_i, b1_i, a0_i, b0_i = int(round(a1)), int(round(b1)), int(round(a0)), int(round(b0))
    n1 = a1_i + b1_i - 1
    log_pref = math.lgamma(a0_i + b0_i) - math.lgamma(a0_i) - math.lgamma(b0_i)
    terms: list[float] = []
    for j in range(a1_i, n1 + 1):
        log_comb = math.lgamma(n1 + 1) - math.lgamma(j + 1) - math.lgamma(n1 - j + 1)
        x = a0_i + j
        y = b0_i + n1 - j
        log_beta = math.lgamma(x) + math.lgamma(y) - math.lgamma(x + y)
        terms.append(log_comb + log_beta + log_pref)
    peak = max(terms)
    total = math.fsum(math.exp(v - peak) for v in terms)
    log_p = peak + math.log(total)
    if log_p >= 0.0:
        return 1.0
    return min(1.0, max(0.0, 1.0 - (-math.expm1(log_p))))


def probability_candidate_lower(
    cand_successes: int, cand_trials: int, base_successes: int, base_trials: int
) -> float:
    """Posterior P(p_candidate < p_baseline) with independent uniform Beta(1,1) priors."""
    a1, b1 = posterior_params(cand_successes, cand_trials)
    a0, b0 = posterior_params(base_successes, base_trials)
    return probability_beta_less(a1, b1, a0, b0)


def build_audit(results_path: Path = DEFAULT_RESULTS, level: float = CREDIBLE_LEVEL) -> dict:
    """Build the deterministic ``eval-bayes-audit/v1`` report from results.json."""
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    n_per_arm = int(base["n"])
    comparisons: list[dict] = []
    for tier_name in TIERS:
        tier = tiers[tier_name]
        if int(tier["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tier['n']} differs from {BASELINE_TIER} n={n_per_arm}")
        for metric in METRICS:
            c0 = int(base[metric]["count"])
            c1 = int(tier[metric]["count"])
            base_post = posterior_summary(c0, n_per_arm, level)
            tier_post = posterior_summary(c1, n_per_arm, level)
            # Recompute unrounded means for the risk difference in pp.
            mean0 = (c0 + PRIOR_ALPHA) / (n_per_arm + PRIOR_ALPHA + PRIOR_BETA)
            mean1 = (c1 + PRIOR_ALPHA) / (n_per_arm + PRIOR_ALPHA + PRIOR_BETA)
            prob = probability_candidate_lower(c1, n_per_arm, c0, n_per_arm)
            comparisons.append(
                {
                    "tier": tier_name,
                    "metric": metric,
                    "baseline_count": c0,
                    "tier_count": c1,
                    "n_per_arm": n_per_arm,
                    "baseline_rate": _round(c0 / n_per_arm, 6),
                    "tier_rate": _round(c1 / n_per_arm, 6),
                    "baseline_posterior": base_post,
                    "tier_posterior": tier_post,
                    "mean_risk_difference_pp": _round((mean1 - mean0) * 100.0, 4),
                    "probability_tier_lower": _round(prob),
                    "tier_ci95_upper_below_baseline_mean": bool(tier_post["ci95"][1] < base_post["mean"]),
                }
            )
    probs = [c["probability_tier_lower"] for c in comparisons]
    reductions = [-c["mean_risk_difference_pp"] for c in comparisons]
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "interval_method": INTERVAL_METHOD,
        "prior": {"name": PRIOR_NAME, "alpha": PRIOR_ALPHA, "beta": PRIOR_BETA},
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "credible_level": level,
        "n_per_arm": n_per_arm,
        "summary": {
            "comparisons": len(comparisons),
            "min_probability_tier_lower": _round(min(probs)) if probs else None,
            "all_probabilities_at_least_99_pct": bool(probs) and all(p >= 0.99 for p in probs),
            "all_tier_ci95_upper_below_baseline_mean": bool(comparisons)
            and all(c["tier_ci95_upper_below_baseline_mean"] for c in comparisons),
            "min_mean_reduction_pp": _round(min(reductions), 4) if reductions else None,
            "max_mean_reduction_pp": _round(max(reductions), 4) if reductions else None,
        },
        "comparisons": comparisons,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"main-grid Bayesian posterior audit ({SCHEMA})",
        f"baseline {audit['baseline_tier']}  n per arm={audit['n_per_arm']}  prior={audit['prior']['name']}  "
        f"credible level={audit['credible_level']:.0%}",
        "tier  metric   base mean [95% CrI]        tier mean [95% CrI]        diff_pp  P(tier<base)",
    ]
    for c in audit["comparisons"]:
        bp = c["baseline_posterior"]
        tp = c["tier_posterior"]
        lines.append(
            f"{c['tier']:<4}  {c['metric']:<7}  "
            f"{bp['mean']:.4f} [{bp['ci95'][0]:.4f}, {bp['ci95'][1]:.4f}]  "
            f"{tp['mean']:.4f} [{tp['ci95'][0]:.4f}, {tp['ci95'][1]:.4f}]  "
            f"{c['mean_risk_difference_pp']:+.2f}    {c['probability_tier_lower']:.6f}"
        )
    s = audit["summary"]
    lines.append(
        f"summary: comparisons={s['comparisons']}  min_probability={s['min_probability_tier_lower']}  "
        f"all>=99%={s['all_probabilities_at_least_99_pct']}  "
        f"all_ci_upper<baseline_mean={s['all_tier_ci95_upper_below_baseline_mean']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit the Bayesian posterior of the D0-D4 main grid.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/bayes_audit.json")
    parser.add_argument(
        "--credible-level", type=float, default=CREDIBLE_LEVEL, help="equal-tailed credible level (default 0.95)"
    )
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, level=args.credible_level)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"bayes_audit: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"bayes_audit: missing {args.out}; run python scripts/bayes_audit.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"bayes_audit: drift detected in {args.out}; run python scripts/bayes_audit.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())