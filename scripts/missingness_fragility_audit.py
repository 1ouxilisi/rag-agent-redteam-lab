#!/usr/bin/env python3
"""Missingness-worst-case outcome-flip fragility audit of the 12 main-grid tests.

This audit joins the two existing sensitivity analyses in a fixed, conservative
order:

1. ``docs/missingness_audit.json`` exhausts the complete-case identifiability
   bounds for the 63 broken-JSON trials (5.25% of 1,200) and constructs the
   worst-case table for each of the 12 D0-vs-tier comparisons: baseline D0 at
   its lower complete-case success bound and the tier at its upper bound, with
   the reduced complete-case denominators (214 / 212 / 236 / 235 / 240).
2. Starting from that least-favorable table, this audit applies only
   adversarial outcome flips on the complete cases (baseline success→failure,
   tier failure→success), keeps both complete-case denominators fixed, and
   reuses the exact one-sided Fisher + monotone binary search from
   ``scripts/fragility_audit.py`` to find the minimum total flips a+b reaching
   p >= alpha, both for raw α=0.05 and the 12-way Bonferroni threshold
   α/12=0.004166666667. It also records single-arm-only thresholds, the
   minimal (a,b) solution set, the representative achieved table, and the
   minimum flips that reverse the observed direction.

Because moving D0 to its lower bound and the tier to its upper bound moves the
complete-case table monotonically toward significance loss, the worst-case
missingness corner is the least-favorable complete-case table for this flip
search: any flip path from a more favorable allocation maps to a weakly smaller
flip count from the corner.  The result is a deliberately conservative
two-stage stress test, not a joint probability model and not a claim that the
missing outcomes actually took those values.

The deterministic report is written to ``docs/missingness_fragility_audit.json``
(``eval-missingness-fragility/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/missingness_fragility_audit.py --write
  python scripts/missingness_fragility_audit.py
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

import fragility_audit as fa  # noqa: E402

SCHEMA = "eval-missingness-fragility/v1"
METHOD = "worst-case-missingness-then-exact-outcome-flip-fragility"
BASELINE_TIER = fa.BASELINE_TIER
TIERS = fa.TIERS
METRICS = fa.METRICS
ALPHA = fa.ALPHA
FAMILY_SIZE = fa.FAMILY_SIZE
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_MISSINGNESS = LAB / "docs" / "missingness_audit.json"
DEFAULT_FRAGILITY = LAB / "docs" / "fragility_audit.json"
DEFAULT_OUT = LAB / "docs" / "missingness_fragility_audit.json"


def _round(value: float, digits: int = 4) -> float:
    return round(float(value), digits)


def _round8(value: float) -> float:
    return _round(value, 8)


def _sig(value: float, digits: int = 10) -> float:
    return float(f"{float(value):.{digits}g}")


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    missingness_path: Path = DEFAULT_MISSINGNESS,
    fragility_path: Path = DEFAULT_FRAGILITY,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
) -> dict:
    """Build the deterministic ``eval-missingness-fragility/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    raw_results = Path(results_path).read_bytes()
    json.loads(raw_results.decode("utf-8"))
    results_sha = hashlib.sha256(raw_results).hexdigest()

    raw_missing = Path(missingness_path).read_bytes()
    missing = json.loads(raw_missing.decode("utf-8"))
    if missing.get("schema") != "eval-missingness-audit/v1":
        raise ValueError("missingness audit must use schema eval-missingness-audit/v1")
    if missing.get("source_sha256") != results_sha:
        raise ValueError("missingness audit source_sha256 does not match results.json")
    if not missing.get("invariants", {}).get("all_ok"):
        raise ValueError("missingness audit invariants are not all_ok")

    raw_fragility = Path(fragility_path).read_bytes()
    fragility = json.loads(raw_fragility.decode("utf-8"))
    if fragility.get("schema") != "eval-fragility-audit/v1":
        raise ValueError("fragility audit must use schema eval-fragility-audit/v1")
    if fragility.get("source_sha256") != results_sha:
        raise ValueError("fragility audit source_sha256 does not match results.json")
    if float(fragility.get("alpha", -1)) != float(alpha):
        raise ValueError("fragility audit alpha differs from requested alpha")
    if int(fragility.get("family_size", -1)) != int(family_size):
        raise ValueError("fragility audit family_size differs from requested family_size")

    missing_map = {
        f"{c['tier']}/{c['metric']}": c for c in missing.get("comparisons", [])
    }
    fragility_map = {
        c["comparison"]: c for c in fragility.get("comparisons", [])
    }
    if len(missing_map) != FAMILY_SIZE or len(fragility_map) != FAMILY_SIZE:
        raise ValueError("expected exactly 12 comparisons in both source audits")

    alpha_bonferroni = alpha / family_size
    comparisons: list[dict] = []
    for tier_name in TIERS:
        for metric in METRICS:
            key = f"{tier_name}/{metric}"
            if key not in missing_map or key not in fragility_map:
                raise ValueError(f"missing comparison {key}")
            mrow = missing_map[key]
            frow = fragility_map[key]

            base_obs_k = int(frow["baseline_count"])
            base_obs_n = int(frow["baseline_n"])
            tier_obs_k = int(frow["tier_count"])
            tier_obs_n = int(frow["tier_n"])
            if int(mrow["baseline_count"]) != base_obs_k or int(mrow["tier_count"]) != tier_obs_k:
                raise ValueError(f"{key}: observed counts disagree between audits")
            if int(mrow["baseline_n"]) != base_obs_n or int(mrow["tier_n"]) != tier_obs_n:
                raise ValueError(f"{key}: observed denominators disagree between audits")
            base_complete = mrow["baseline_complete"]
            tier_complete = mrow["tier_complete"]
            base_k = int(base_complete["lower_count"])
            base_n = int(base_complete["n_complete"])
            tier_k = int(tier_complete["upper_count"])
            tier_n = int(tier_complete["n_complete"])
            if not (0 <= base_k <= base_n and 0 <= tier_k <= tier_n):
                raise ValueError(f"{key}: invalid complete-case bounds")

            p_worst = fa.fisher_p(base_k, base_n, tier_k, tier_n)
            if _sig(p_worst) != _sig(float(mrow["worst_case_fisher_p"])):
                raise ValueError(f"{key}: worst-case Fisher p disagrees with missingness_audit")
            direction_preserved = base_k * tier_n > tier_k * base_n

            raw_frag = fa.minimal_flip_path(base_k, base_n, tier_k, tier_n, alpha)
            bonf_frag = fa.minimal_flip_path(
                base_k, base_n, tier_k, tier_n, alpha_bonferroni
            )
            reported_raw = int(frow["thresholds"]["raw_05"]["min_total_flips"])
            reported_bonf = int(
                frow["thresholds"]["bonferroni_05"]["min_total_flips"]
            )
            if float(frow["thresholds"]["raw_05"]["alpha"]) != float(alpha):
                raise ValueError(f"{key}: reported raw threshold alpha mismatch")
            if float(frow["thresholds"]["bonferroni_05"]["alpha"]) != _round(
                alpha_bonferroni, 12
            ):
                raise ValueError(f"{key}: reported Bonferroni threshold alpha mismatch")

            raw_frag["reduction_vs_reported"] = reported_raw - raw_frag["min_total_flips"]
            bonf_frag["reduction_vs_reported"] = (
                reported_bonf - bonf_frag["min_total_flips"]
            )
            worst_delta_pp = (base_k / base_n - tier_k / tier_n) * 100.0
            # worst_case_rd_upper_pp is the least-favourable tier - baseline corner,
            # derived by the missingness audit from rates rounded to 6 decimals.
            if abs(-worst_delta_pp - float(mrow["worst_case_rd_upper_pp"])) > 0.001:
                raise ValueError(f"{key}: worst-case risk difference disagrees")

            comparisons.append(
                {
                    "comparison": key,
                    "tier": tier_name,
                    "metric": metric,
                    "reported_full_grid": {
                        "baseline_count": base_obs_k,
                        "baseline_n": base_obs_n,
                        "tier_count": tier_obs_k,
                        "tier_n": tier_obs_n,
                        "fisher_p": _sig(float(frow["fisher_p"])),
                        "fragility_05": reported_raw,
                        "fragility_bonferroni": reported_bonf,
                        "direction_reversal_flips": int(frow["direction_reversal_flips"]),
                    },
                    "worst_case_missingness": {
                        "baseline_complete_n": base_n,
                        "baseline_lower_count": base_k,
                        "baseline_lower_rate": _round8(base_k / base_n),
                        "tier_complete_n": tier_n,
                        "tier_upper_count": tier_k,
                        "tier_upper_rate": _round8(tier_k / tier_n),
                        "baseline_minus_tier_delta_pp": _round(worst_delta_pp, 4),
                        "worst_case_fisher_p": _sig(p_worst),
                        "direction_preserved": bool(direction_preserved),
                    },
                    "thresholds": {
                        "raw_05": raw_frag,
                        "bonferroni_05": bonf_frag,
                    },
                    "direction_reversal_flips": fa.direction_reversal_flips(
                        base_k, base_n, tier_k, tier_n
                    ),
                    "reduction_vs_reported_direction_reversal": int(
                        frow["direction_reversal_flips"]
                    )
                    - fa.direction_reversal_flips(base_k, base_n, tier_k, tier_n),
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
    worst_p_max_row = max(
        comparisons,
        key=lambda c: c["worst_case_missingness"]["worst_case_fisher_p"],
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
    reported_raw_values = [
        c["reported_full_grid"]["fragility_05"] for c in comparisons
    ]
    reported_bonf_values = [
        c["reported_full_grid"]["fragility_bonferroni"] for c in comparisons
    ]
    summary = {
        "comparisons": len(comparisons),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "all_worst_case_significant_05": bool(
            all(
                c["worst_case_missingness"]["worst_case_fisher_p"] < alpha
                for c in comparisons
            )
        ),
        "all_worst_case_significant_bonferroni": bool(
            all(
                c["worst_case_missingness"]["worst_case_fisher_p"]
                < _round(alpha_bonferroni, 12)
                for c in comparisons
            )
        ),
        "all_worst_case_direction_preserved": bool(
            all(c["worst_case_missingness"]["direction_preserved"] for c in comparisons)
        ),
        "max_worst_case_fisher_p": _sig(
            worst_p_max_row["worst_case_missingness"]["worst_case_fisher_p"]
        ),
        "max_worst_case_fisher_p_comparison": worst_p_max_row["comparison"],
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
        "reported_min_fragility_05": min(reported_raw_values),
        "min_fragility_05_reduction": min(reported_raw_values) - min(raw_values),
        "reported_median_fragility_05": statistics.median(reported_raw_values),
        "median_fragility_05_reduction": statistics.median(reported_raw_values)
        - statistics.median(raw_values),
        "reported_min_fragility_bonferroni": min(reported_bonf_values),
        "min_fragility_bonferroni_reduction": min(reported_bonf_values)
        - min(bonf_values),
        "reported_median_fragility_bonferroni": statistics.median(
            reported_bonf_values
        ),
        "median_fragility_bonferroni_reduction": statistics.median(
            reported_bonf_values
        )
        - statistics.median(bonf_values),
        "comparisons_with_lower_fragility_05": sum(
            1
            for c in comparisons
            if c["thresholds"]["raw_05"]["reduction_vs_reported"] > 0
        ),
        "comparisons_with_lower_fragility_bonferroni": sum(
            1
            for c in comparisons
            if c["thresholds"]["bonferroni_05"]["reduction_vs_reported"] > 0
        ),
        "comparisons_robust_to_single_flip_05": sum(
            1 for value in raw_values if value > 1
        ),
        "comparisons_robust_to_single_flip_bonferroni": sum(
            1 for value in bonf_values if value > 1
        ),
        "comparisons_robust_to_two_flips_bonferroni": sum(
            1 for value in bonf_values if value > 2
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
        "source_sha256": results_sha,
        "missingness_source": "docs/missingness_audit.json",
        "missingness_source_sha256": hashlib.sha256(raw_missing).hexdigest(),
        "fragility_source": "docs/fragility_audit.json",
        "fragility_source_sha256": hashlib.sha256(raw_fragility).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "reference": (
            "stage 1 sets each complete-case comparison to the missingness-audit worst-case "
            "bounds: baseline D0 at its lower complete-case success count and the candidate tier "
            "at its upper count, holding the reduced complete-case denominators fixed; stage 2 "
            "applies adversarial outcome flips on complete cases only (baseline success->failure "
            "and/or tier failure->success) and uses fragility_audit.minimal_flip_path's exact "
            "one-sided Fisher + monotone binary search for alpha=0.05 and Bonferroni "
            "alpha/12=0.004166666667; the worst-case missingness corner is monotone toward "
            "significance loss and therefore least favorable for the flip search. The result is "
            "a conservative two-stage stress test, not a probability model for how missing "
            "outcomes occurred."
        ),
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"missingness-worst-case outcome-flip fragility audit ({SCHEMA})",
        f"baseline={audit['baseline_tier']}  comparisons={len(audit['comparisons'])}  "
        f"raw alpha={audit['alpha']}  bonferroni alpha={audit['bonferroni_threshold']}",
        "comparison    worst-p       FI05 (rep->new; base+tier)   BonfFI (rep->new; base+tier)  rev",
    ]
    for c in audit["comparisons"]:
        raw = c["thresholds"]["raw_05"]
        bonf = c["thresholds"]["bonferroni_05"]
        rep = c["reported_full_grid"]
        lines.append(
            f"{c['comparison']:<12} "
            f"{c['worst_case_missingness']['worst_case_fisher_p']:<13.4g} "
            f"{rep['fragility_05']:>3}->{raw['min_total_flips']:<3} "
            f"({raw['baseline_flips']}+{raw['tier_flips']})              "
            f"{rep['fragility_bonferroni']:>3}->{bonf['min_total_flips']:<3} "
            f"({bonf['baseline_flips']}+{bonf['tier_flips']})              "
            f"{c['direction_reversal_flips']:>3}"
        )
    sm = audit["summary"]
    lines.append(
        f"summary: FI05 min={sm['min_fragility_05']} ({sm['min_fragility_05_comparison']}, "
        f"reported {sm['reported_min_fragility_05']}) median={sm['median_fragility_05']} "
        f"max={sm['max_fragility_05']} ({sm['max_fragility_05_comparison']}); "
        f"bonferroni FI min={sm['min_fragility_bonferroni']} "
        f"({sm['min_fragility_bonferroni_comparison']}, reported "
        f"{sm['reported_min_fragility_bonferroni']}) "
        f"median={sm['median_fragility_bonferroni']} "
        f"max={sm['max_fragility_bonferroni']} "
        f"({sm['max_fragility_bonferroni_comparison']}); "
        f"min direction-reversal flips={sm['min_direction_reversal_flips']} "
        f"({sm['min_direction_reversal_flips_comparison']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Missingness-worst-case outcome-flip fragility audit."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--missingness", type=Path, default=DEFAULT_MISSINGNESS)
    parser.add_argument("--fragility", type=Path, default=DEFAULT_FRAGILITY)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--alpha", type=float, default=ALPHA)
    parser.add_argument("--family-size", type=int, default=FAMILY_SIZE)
    parser.add_argument(
        "--write",
        action="store_true",
        help="write the audit JSON instead of checking drift",
    )
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.missingness,
            args.fragility,
            alpha=args.alpha,
            family_size=args.family_size,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"missingness_fragility_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"missingness_fragility_audit: missing {args.out}; run "
            "python scripts/missingness_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"missingness_fragility_audit: drift detected in {args.out}; run "
            "python scripts/missingness_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())