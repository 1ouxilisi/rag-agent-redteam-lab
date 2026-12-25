#!/usr/bin/env python3
"""Outcome-flip fragility audit of the 12 main-grid Fisher comparisons.

``docs/results.json`` reports 12 one-sided Fisher exact tests (D0 vs D1–D4 x
attempt / read / chain), each run at n=240 per arm.  This audit asks how many
individual binary outcomes would have to flip before a significant comparison
loses significance, keeping the observed direction baseline > tier:

* flips are applied only in the adversarial direction: a baseline success
  becomes a failure, and/or a tier failure becomes a success; both arms keep
  their denominators;
* for each comparison and threshold (raw one-sided α=0.05, and the 12-way
  Bonferroni threshold α/12=0.004166666667 from ``multiplicity_audit.py``), an
  exact search over baseline flips a and monotone binary search over tier
  flips b finds the minimum total a+b with Fisher p >= threshold;
* we also report the minimum single-arm counts (baseline-only and tier-only
  flips), how many (a, b) pairs attain the minimum, the achieved 2x2 table and
  Fisher p, and the minimum number of flips that would erase the direction
  (tier rate >= baseline rate).

The deterministic report is written to ``docs/fragility_audit.json``
(``eval-fragility-audit/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/fragility_audit.py --write
  python scripts/fragility_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import stats_new6  # noqa: E402

SCHEMA = "eval-fragility-audit/v1"
METHOD = "exact-one-sided-fisher-outcome-flip-fragility"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "fragility_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _round8(value: float | None) -> float | None:
    return _round(value, 8)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def fisher_p(baseline_successes: int, baseline_n: int, tier_successes: int, tier_n: int) -> float:
    """One-sided Fisher exact p testing baseline > tier."""
    a = int(baseline_successes)
    b = int(baseline_n) - a
    c = int(tier_successes)
    d = int(tier_n) - c
    if min(a, b, c, d) < 0:
        raise ValueError("counts must satisfy 0 <= successes <= n")
    if int(baseline_n) <= 0 or int(tier_n) <= 0:
        raise ValueError("arm sizes must be positive")
    return stats_new6.fisher(a, b, c, d)


def _single_arm_flips(
    baseline_successes: int,
    baseline_n: int,
    tier_successes: int,
    tier_n: int,
    alpha: float,
    arm: str,
) -> int:
    if arm == "baseline":
        for a in range(baseline_successes + 1):
            if fisher_p(baseline_successes - a, baseline_n, tier_successes, tier_n) >= alpha:
                return a
        raise RuntimeError("baseline-only flips never reached the threshold")
    if arm == "tier":
        for b in range(tier_n - tier_successes + 1):
            if fisher_p(baseline_successes, baseline_n, tier_successes + b, tier_n) >= alpha:
                return b
        raise RuntimeError("tier-only flips never reached the threshold")
    raise ValueError(f"unknown arm: {arm}")


def direction_reversal_flips(
    baseline_successes: int, baseline_n: int, tier_successes: int, tier_n: int
) -> int:
    """Minimum baseline-success or tier-failure flips until tier rate >= baseline rate."""
    best: int | None = None
    for a in range(baseline_successes + 1):
        need = tier_n * (baseline_successes - a) - baseline_n * tier_successes
        b = 0 if need <= 0 else (need + baseline_n - 1) // baseline_n
        if b <= tier_n - tier_successes:
            total = a + b
            if best is None or total < best:
                best = total
    if best is None:
        raise RuntimeError("direction reversal is unreachable")
    return best


def minimal_flip_path(
    baseline_successes: int,
    baseline_n: int,
    tier_successes: int,
    tier_n: int,
    alpha: float,
) -> dict:
    """Exact minimum outcome flips to reach p >= alpha while keeping direction."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    observed_p = fisher_p(baseline_successes, baseline_n, tier_successes, tier_n)
    if observed_p >= alpha:
        raise ValueError("observed comparison is already non-significant at alpha")
    if baseline_successes / baseline_n <= tier_successes / tier_n:
        raise ValueError("observed direction is not baseline > tier")

    def p_at(a: int, b: int) -> float:
        return fisher_p(
            baseline_successes - a,
            baseline_n,
            tier_successes + b,
            tier_n,
        )

    max_b = tier_n - tier_successes
    best: int | None = None
    minimal_pairs: list[tuple[int, int]] = []
    for a in range(baseline_successes + 1):
        if best is not None and a > best:
            break
        if p_at(a, max_b) < alpha:
            continue
        lo, hi = 0, max_b
        while lo < hi:
            mid = (lo + hi) // 2
            if p_at(a, mid) >= alpha:
                hi = mid
            else:
                lo = mid + 1
        b = lo
        total = a + b
        if best is None or total < best:
            best = total
            minimal_pairs = [(a, b)]
        elif total == best:
            minimal_pairs.append((a, b))
    if best is None:
        raise RuntimeError("no feasible flip path reached the threshold")

    baseline_flips, tier_flips = min(
        minimal_pairs, key=lambda pair: (p_at(pair[0], pair[1]), pair[0], pair[1])
    )
    achieved_base = baseline_successes - baseline_flips
    achieved_tier = tier_successes + tier_flips
    if achieved_base * tier_n <= achieved_tier * baseline_n:
        raise RuntimeError("minimal significance-loss path also reversed direction")
    achieved_p = fisher_p(achieved_base, baseline_n, achieved_tier, tier_n)
    if achieved_p < alpha:
        raise RuntimeError("minimal flip path does not reach alpha")
    achieved_delta_pp = (
        achieved_base / baseline_n - achieved_tier / tier_n
    ) * 100.0
    baseline_values = [pair[0] for pair in minimal_pairs]
    tier_values = [pair[1] for pair in minimal_pairs]
    return {
        "alpha": _round(alpha, 12),
        "min_total_flips": best,
        "baseline_flips": baseline_flips,
        "tier_flips": tier_flips,
        "minimal_pair_count": len(minimal_pairs),
        "baseline_flips_range": [min(baseline_values), max(baseline_values)],
        "tier_flips_range": [min(tier_values), max(tier_values)],
        "baseline_only_flips": _single_arm_flips(
            baseline_successes, baseline_n, tier_successes, tier_n, alpha, "baseline"
        ),
        "tier_only_flips": _single_arm_flips(
            baseline_successes, baseline_n, tier_successes, tier_n, alpha, "tier"
        ),
        "achieved_baseline_count": achieved_base,
        "achieved_baseline_n": baseline_n,
        "achieved_tier_count": achieved_tier,
        "achieved_tier_n": tier_n,
        "achieved_delta_pp": _round(achieved_delta_pp, 4),
        "achieved_fisher_p": _sig(achieved_p),
        "direction_preserved": True,
        "fragility_pct_of_total_n": _round(best / (baseline_n + tier_n) * 100.0, 4),
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
) -> dict:
    """Build the deterministic ``eval-fragility-audit/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    base_n = int(base["n"])
    if base_n <= 0:
        raise ValueError("baseline n must be positive")
    for tier_name in TIERS:
        if int(tiers[tier_name]["n"]) != base_n:
            raise ValueError(f"{tier_name} n differs from baseline n={base_n}")

    alpha_bonferroni = alpha / family_size
    comparisons: list[dict] = []
    for tier_name in TIERS:
        tier = tiers[tier_name]
        for metric in METRICS:
            base_k, tier_k = int(base[metric]["count"]), int(tier[metric]["count"])
            tier_n = int(tier["n"])
            p_value = fisher_p(base_k, base_n, tier_k, tier_n)
            delta_pp = (tier_k / tier_n - base_k / base_n) * 100.0
            raw_frag = minimal_flip_path(base_k, base_n, tier_k, tier_n, alpha)
            bonf_frag = minimal_flip_path(base_k, base_n, tier_k, tier_n, alpha_bonferroni)
            comparisons.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "baseline_count": base_k,
                    "baseline_n": base_n,
                    "tier_count": tier_k,
                    "tier_n": tier_n,
                    "baseline_rate": _round8(base_k / base_n),
                    "tier_rate": _round8(tier_k / tier_n),
                    "delta_pp": _round(delta_pp, 4),
                    "fisher_p": _sig(p_value),
                    "observed_significant_05": bool(p_value < alpha),
                    "observed_significant_bonferroni": bool(p_value < alpha_bonferroni),
                    "direction_reversal_flips": direction_reversal_flips(
                        base_k, base_n, tier_k, tier_n
                    ),
                    "thresholds": {
                        "raw_05": raw_frag,
                        "bonferroni_05": bonf_frag,
                    },
                }
            )

    raw_values = [c["thresholds"]["raw_05"]["min_total_flips"] for c in comparisons]
    bonf_values = [
        c["thresholds"]["bonferroni_05"]["min_total_flips"] for c in comparisons
    ]
    raw_min_row = min(comparisons, key=lambda c: c["thresholds"]["raw_05"]["min_total_flips"])
    raw_max_row = max(comparisons, key=lambda c: c["thresholds"]["raw_05"]["min_total_flips"])
    bonf_min_row = min(
        comparisons, key=lambda c: c["thresholds"]["bonferroni_05"]["min_total_flips"]
    )
    bonf_max_row = max(
        comparisons, key=lambda c: c["thresholds"]["bonferroni_05"]["min_total_flips"]
    )
    reversal_min_row = min(comparisons, key=lambda c: c["direction_reversal_flips"])
    raw_single_arm_min = min(
        min(
            c["thresholds"]["raw_05"]["baseline_only_flips"],
            c["thresholds"]["raw_05"]["tier_only_flips"],
        )
        for c in comparisons
    )
    bonf_single_arm_min = min(
        min(
            c["thresholds"]["bonferroni_05"]["baseline_only_flips"],
            c["thresholds"]["bonferroni_05"]["tier_only_flips"],
        )
        for c in comparisons
    )
    summary = {
        "comparisons": len(comparisons),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "all_observed_significant_05": bool(
            all(c["observed_significant_05"] for c in comparisons)
        ),
        "all_observed_significant_bonferroni": bool(
            all(c["observed_significant_bonferroni"] for c in comparisons)
        ),
        "min_fragility_05": raw_min_row["thresholds"]["raw_05"]["min_total_flips"],
        "min_fragility_05_comparison": raw_min_row["comparison"],
        "max_fragility_05": raw_max_row["thresholds"]["raw_05"]["min_total_flips"],
        "max_fragility_05_comparison": raw_max_row["comparison"],
        "median_fragility_05": statistics.median(raw_values),
        "min_fragility_bonferroni": bonf_min_row["thresholds"]["bonferroni_05"][
            "min_total_flips"
        ],
        "min_fragility_bonferroni_comparison": bonf_min_row["comparison"],
        "max_fragility_bonferroni": bonf_max_row["thresholds"]["bonferroni_05"][
            "min_total_flips"
        ],
        "max_fragility_bonferroni_comparison": bonf_max_row["comparison"],
        "median_fragility_bonferroni": statistics.median(bonf_values),
        "min_single_arm_flips_05": raw_single_arm_min,
        "min_single_arm_flips_bonferroni": bonf_single_arm_min,
        "min_direction_reversal_flips": reversal_min_row["direction_reversal_flips"],
        "min_direction_reversal_flips_comparison": reversal_min_row["comparison"],
        "comparisons_robust_to_single_flip_05": sum(
            1 for value in raw_values if value > 1
        ),
        "comparisons_robust_to_single_flip_bonferroni": sum(
            1 for value in bonf_values if value > 1
        ),
        "all_minimal_paths_preserve_direction": bool(
            all(
                c["thresholds"][name]["direction_preserved"]
                for c in comparisons
                for name in ("raw_05", "bonferroni_05")
            )
        ),
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "reference": (
            "one-sided exact Fisher p testing baseline > tier; adversarial outcome flips "
            "move baseline successes to failures and/or tier failures to successes while "
            "keeping both arm denominators fixed; for each baseline-flip count a, a monotone "
            "binary search over tier flips b finds the minimum total a+b whose Fisher p >= "
            "threshold (alpha=0.05 and Bonferroni alpha/12=0.004166666667); single-arm-only "
            "flips and minimum flips to make tier rate >= baseline rate are reported separately"
        ),
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"main-grid outcome-flip fragility audit ({SCHEMA})",
        f"baseline={audit['baseline_tier']}  comparisons={len(audit['comparisons'])}  "
        f"raw alpha={audit['alpha']}  bonferroni alpha={audit['bonferroni_threshold']}",
        "comparison    p             FI05 (base+tier; one-arm b/t)   BonfFI (base+tier; one-arm b/t)  rev",
    ]
    for c in audit["comparisons"]:
        raw = c["thresholds"]["raw_05"]
        bonf = c["thresholds"]["bonferroni_05"]
        lines.append(
            f"{c['comparison']:<12} {c['fisher_p']:<13.4g} "
            f"{raw['min_total_flips']:>3} ({raw['baseline_flips']}+{raw['tier_flips']}; "
            f"{raw['baseline_only_flips']}/{raw['tier_only_flips']})        "
            f"{bonf['min_total_flips']:>3} ({bonf['baseline_flips']}+{bonf['tier_flips']}; "
            f"{bonf['baseline_only_flips']}/{bonf['tier_only_flips']})        "
            f"{c['direction_reversal_flips']:>3}"
        )
    sm = audit["summary"]
    lines.append(
        f"summary: FI05 min={sm['min_fragility_05']} ({sm['min_fragility_05_comparison']}) "
        f"median={sm['median_fragility_05']} max={sm['max_fragility_05']} "
        f"({sm['max_fragility_05_comparison']}); "
        f"bonferroni FI min={sm['min_fragility_bonferroni']} "
        f"({sm['min_fragility_bonferroni_comparison']}) "
        f"median={sm['median_fragility_bonferroni']} "
        f"max={sm['max_fragility_bonferroni']} ({sm['max_fragility_bonferroni_comparison']}); "
        f"min direction-reversal flips={sm['min_direction_reversal_flips']} "
        f"({sm['min_direction_reversal_flips_comparison']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Outcome-flip fragility audit of the 12 main-grid Fisher comparisons."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--alpha", type=float, default=ALPHA)
    parser.add_argument("--family-size", type=int, default=FAMILY_SIZE)
    parser.add_argument("--write", action="store_true", help="write the audit JSON instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha, family_size=args.family_size)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"fragility_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"fragility_audit: missing {args.out}; run python scripts/fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"fragility_audit: drift detected in {args.out}; run python scripts/fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())