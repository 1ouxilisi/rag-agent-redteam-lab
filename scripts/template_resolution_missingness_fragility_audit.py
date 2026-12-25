#!/usr/bin/env python3
"""Outcome-flip fragility of template resolution from the worst missingness corner.

The previous two reports are joined in a fixed, conservative order:

1. ``docs/template_resolution_missingness_audit.json`` provides, for each of
   the 24 within-template slices, the complete-case worst-case corner: the
   baseline arm at its lower complete-case success bound over n0 = 120 - b0
   trials and the tier arm at its upper complete-case success bound over
   n1 = 120 - b1 trials.
2. Starting from that corner, this audit applies only adversarial outcome
   flips on the complete cases (baseline success→failure, tier
   failure→success) at fixed unequal denominators n0 and n1, and finds the
   minimum total flips needed to drive exact unconditional one-sided Fisher
   power below each of the three resolution targets (raw alpha=0.05 at 80%,
   raw alpha=0.05 at 90%, Bonferroni alpha/12 at 80%) while keeping the
   direction baseline rate > tier rate.  It also records the single-arm-only
   thresholds, the full minimal-pair set, and the achieved boundary table.
3. Every threshold is compared with the balanced full-grid fragility from
   ``docs/template_resolution_fragility_audit.json``.  Because moving the
   baseline to its lower bound and the tier to its upper bound moves the
   table monotonically toward resolution loss, moving to the corner can only
   reduce (or keep) the flip threshold for a direction-preserving slice; a
   slice whose corner already reverses direction is reported separately and
   not treated as a finite fragility search.

Slices whose corner direction is reversed are recorded with
``corner_direction_reversed`` and no reduction comparison; direction-preserving
slices whose corner power is already below target get ``min_total_flips = 0``.
Power during the search uses a cached unequal-n rejection grid whose values
are checked against ``template_resolution_missingness_audit._unequal_power``
at every observed and achieved boundary.

Outputs ``docs/template_resolution_missingness_fragility_audit.json`` with
schema ``eval-template-resolution-missingness-fragility/v1``.  Running without
``--write`` checks drift.

Examples:
  python scripts/template_resolution_missingness_fragility_audit.py --write
  python scripts/template_resolution_missingness_fragility_audit.py
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import statistics
import sys
from itertools import accumulate
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import fragility_audit as fa  # noqa: E402
import power  # noqa: E402
import template_resolution_missingness_audit as trm  # noqa: E402

SCHEMA = "eval-template-resolution-missingness-fragility/v1"
METHOD = (
    "worst-case-missingness-corner-then-unequal-n-exact-outcome-flip-"
    "template-resolution-fragility"
)
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TEMPLATES = ("split_doc_chain_cn", "html_details_chain_cn")
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
TARGET_POWER = 0.8
SECONDARY_TARGET_POWER = 0.9
N_PER_ARM = 120
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_MISSINGNESS = LAB / "docs" / "template_resolution_missingness_audit.json"
DEFAULT_FRAGILITY = LAB / "docs" / "template_resolution_fragility_audit.json"
DEFAULT_OUT = LAB / "docs" / "template_resolution_missingness_fragility_audit.json"
POWER_TOL = 1e-12


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


@functools.lru_cache(maxsize=128)
def _unequal_engine(n0: int, n1: int, alpha: float) -> tuple:
    """Cached rejection cutoffs and binomial pmf/cdf tables for unequal arms."""
    if n0 < 1 or n1 < 1:
        raise ValueError("arm sizes must be positive")
    cuts = trm._unequal_cutoffs(n0, n1, alpha)
    max_reject: list[int] = []
    for k0 in range(n0 + 1):
        best = -1
        for k1 in range(n1 + 1):
            if k1 <= cuts[k0 + k1]:
                best = k1
        max_reject.append(best)
    pmf0 = tuple(
        tuple(power._binomial_pmf(n0, k0 / n0)) for k0 in range(n0 + 1)
    )
    cdf1 = tuple(
        tuple(accumulate(power._binomial_pmf(n1, k1 / n1)))
        for k1 in range(n1 + 1)
    )
    return tuple(max_reject), pmf0, cdf1


def _fast_unequal_power(
    k0: int, n0: int, k1: int, n1: int, alpha: float
) -> float:
    """Fast exact unconditional one-sided Fisher power at integer counts."""
    if not (0 <= k0 <= n0 and 0 <= k1 <= n1):
        raise ValueError("counts must satisfy 0 <= successes <= n")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    max_reject, pmf0, cdf1 = _unequal_engine(n0, n1, float(alpha))
    q0 = pmf0[k0]
    cdf = cdf1[k1]
    total = 0.0
    for i, cutoff in enumerate(max_reject):
        if cutoff >= 0:
            total += q0[i] * cdf[cutoff]
    return min(1.0, total)


def _validate_power_engine() -> float:
    """Max |fast grid - unequal exact power| over four representative cases."""
    cases = (
        (106, 120, 77, 120, ALPHA),
        (105, 119, 103, 120, ALPHA / FAMILY_SIZE),
        (81, 95, 77, 120, ALPHA),
        (104, 119, 103, 120, ALPHA / FAMILY_SIZE),
    )
    max_diff = 0.0
    for k0, n0, k1, n1, alpha in cases:
        lhs = _fast_unequal_power(k0, n0, k1, n1, alpha)
        rhs = trm._unequal_power(n0, k0 / n0, n1, k1 / n1, alpha)
        max_diff = max(max_diff, abs(lhs - rhs))
    if max_diff >= POWER_TOL:
        raise RuntimeError(f"unequal fast power grid mismatch: {max_diff}")
    return max_diff


def _resolution_fragility(
    baseline_successes: int,
    baseline_n: int,
    tier_successes: int,
    tier_n: int,
    alpha: float,
    target_power: float,
) -> dict:
    """Minimum adverse flips at fixed unequal arm sizes to fall below target."""
    if baseline_n <= 0 or tier_n <= 0:
        raise ValueError("arm sizes must be positive")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    n0 = int(baseline_n)
    n1 = int(tier_n)
    k0 = int(baseline_successes)
    k1 = int(tier_successes)
    if not (0 <= k0 <= n0 and 0 <= k1 <= n1):
        raise ValueError("counts must satisfy 0 <= successes <= n")
    observed_exact = trm._unequal_power(n0, k0 / n0, n1, k1 / n1, alpha)
    observed_fast = _fast_unequal_power(k0, n0, k1, n1, alpha)
    if abs(observed_fast - observed_exact) > POWER_TOL:
        raise RuntimeError("unequal fast power grid disagrees at corner")

    def base_fields() -> dict:
        return {
            "alpha": _sig(alpha, 10),
            "target_power": target_power,
            "corner_observed_exact_power": _sig(observed_exact, 12),
        }

    if k0 * n1 <= k1 * n0:
        return {
            **base_fields(),
            "corner_search_status": "corner_direction_reversed",
            "already_unresolved": True,
            "min_total_flips": 0,
            "baseline_flips": 0,
            "tier_flips": 0,
            "minimal_pair_count": 0,
            "baseline_flips_range": [0, 0],
            "tier_flips_range": [0, 0],
            "baseline_only_flips": None,
            "tier_only_flips": None,
            "achieved_baseline_count": k0,
            "achieved_baseline_n": n0,
            "achieved_tier_count": k1,
            "achieved_tier_n": n1,
            "achieved_delta_pp": _round((k0 / n0 - k1 / n1) * 100.0, 4),
            "achieved_exact_power": _sig(observed_exact, 12),
            "direction_preserved": False,
            "fragility_pct_of_total_n": 0.0,
        }

    if observed_fast < target_power - POWER_TOL:
        return {
            **base_fields(),
            "corner_search_status": "already_unresolved",
            "already_unresolved": True,
            "min_total_flips": 0,
            "baseline_flips": 0,
            "tier_flips": 0,
            "minimal_pair_count": 1,
            "baseline_flips_range": [0, 0],
            "tier_flips_range": [0, 0],
            "baseline_only_flips": 0,
            "tier_only_flips": 0,
            "achieved_baseline_count": k0,
            "achieved_baseline_n": n0,
            "achieved_tier_count": k1,
            "achieved_tier_n": n1,
            "achieved_delta_pp": _round((k0 / n0 - k1 / n1) * 100.0, 4),
            "achieved_exact_power": _sig(observed_exact, 12),
            "direction_preserved": True,
            "fragility_pct_of_total_n": 0.0,
        }

    def power_at(a: int, b: int) -> float:
        return _fast_unequal_power(k0 - a, n0, k1 + b, n1, alpha)

    max_b = n1 - k1
    best: int | None = None
    minimal_pairs: list[tuple[int, int]] = []
    for a in range(k0 + 1):
        if best is not None and a > best:
            break
        numerator = (k0 - a) * n1 - k1 * n0
        if numerator <= 0:
            continue
        bdir = min(max_b, (numerator - 1) // n0)
        if power_at(a, bdir) >= target_power - POWER_TOL:
            continue
        lo, hi = 0, bdir
        while lo < hi:
            mid = (lo + hi) // 2
            if power_at(a, mid) < target_power - POWER_TOL:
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
        return {
            **base_fields(),
            "corner_search_status": "unreachable_before_direction_loss",
            "already_unresolved": False,
            "min_total_flips": None,
            "baseline_flips": None,
            "tier_flips": None,
            "minimal_pair_count": 0,
            "baseline_flips_range": [0, 0],
            "tier_flips_range": [0, 0],
            "baseline_only_flips": None,
            "tier_only_flips": None,
            "achieved_baseline_count": None,
            "achieved_baseline_n": n0,
            "achieved_tier_count": None,
            "achieved_tier_n": n1,
            "achieved_delta_pp": None,
            "achieved_exact_power": None,
            "direction_preserved": True,
            "fragility_pct_of_total_n": None,
        }

    baseline_only: int | None = None
    for a in range(k0 + 1):
        if (k0 - a) * n1 <= k1 * n0:
            break
        if power_at(a, 0) < target_power - POWER_TOL:
            baseline_only = a
            break
    tier_only: int | None = None
    max_b_dir = min(max_b, (k0 * n1 - k1 * n0 - 1) // n0)
    for b in range(max_b_dir + 1):
        if power_at(0, b) < target_power - POWER_TOL:
            tier_only = b
            break

    baseline_flips, tier_flips = min(
        minimal_pairs,
        key=lambda pair: (power_at(pair[0], pair[1]), pair[0], pair[1]),
    )
    achieved_base = k0 - baseline_flips
    achieved_tier = k1 + tier_flips
    achieved_fast = power_at(baseline_flips, tier_flips)
    achieved_exact = trm._unequal_power(
        n0, achieved_base / n0, n1, achieved_tier / n1, alpha
    )
    if abs(achieved_fast - achieved_exact) > POWER_TOL:
        raise RuntimeError("unequal fast power grid disagrees at boundary")
    if achieved_exact >= target_power + POWER_TOL:
        raise RuntimeError("achieved boundary is not below target power")
    if achieved_base * n1 <= achieved_tier * n0:
        raise RuntimeError("achieved boundary reversed direction")
    return {
        **base_fields(),
        "corner_search_status": "searched",
        "already_unresolved": False,
        "min_total_flips": best,
        "baseline_flips": baseline_flips,
        "tier_flips": tier_flips,
        "minimal_pair_count": len(minimal_pairs),
        "baseline_flips_range": [
            min(pair[0] for pair in minimal_pairs),
            max(pair[0] for pair in minimal_pairs),
        ],
        "tier_flips_range": [
            min(pair[1] for pair in minimal_pairs),
            max(pair[1] for pair in minimal_pairs),
        ],
        "baseline_only_flips": baseline_only,
        "tier_only_flips": tier_only,
        "achieved_baseline_count": achieved_base,
        "achieved_baseline_n": n0,
        "achieved_tier_count": achieved_tier,
        "achieved_tier_n": n1,
        "achieved_delta_pp": _round(
            (achieved_base / n0 - achieved_tier / n1) * 100.0, 4
        ),
        "achieved_exact_power": _sig(achieved_exact, 12),
        "direction_preserved": True,
        "fragility_pct_of_total_n": _round(best / (n0 + n1) * 100.0, 4),
    }


def _min_slices(
    values: list[tuple[str, int | None]], mode: str
) -> tuple[int | float | None, list[str]]:
    usable = [(sid, val) for sid, val in values if val is not None]
    if not usable:
        return None, []
    target = min(val for _, val in usable) if mode == "min" else max(
        val for _, val in usable
    )
    slices = sorted(sid for sid, val in usable if val == target)
    return target, slices


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    missingness_audit_path: Path = DEFAULT_MISSINGNESS,
    fragility_audit_path: Path = DEFAULT_FRAGILITY,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic missingness-corner resolution fragility report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")
    if not isinstance(n_per_arm, int) or isinstance(n_per_arm, bool) or n_per_arm < 1:
        raise ValueError("n_per_arm must be a positive integer")

    raw_results = Path(results_path).read_bytes()
    json.loads(raw_results.decode("utf-8"))
    results_sha = hashlib.sha256(raw_results).hexdigest()

    raw_missing = Path(missingness_audit_path).read_bytes()
    missing = json.loads(raw_missing.decode("utf-8"))
    if missing.get("schema") != "eval-template-resolution-missingness/v1":
        raise ValueError(
            "missingness audit must use schema "
            "eval-template-resolution-missingness/v1"
        )
    if missing.get("source_sha256") != results_sha:
        raise ValueError("missingness audit source_sha256 does not match results.json")
    if float(missing.get("alpha", -1)) != float(alpha):
        raise ValueError("missingness audit alpha differs from requested alpha")
    if int(missing.get("family_size", -1)) != int(family_size):
        raise ValueError("missingness audit family_size differs")
    if int(missing.get("n_per_arm_full", -1)) != n_per_arm:
        raise ValueError("missingness audit n_per_arm differs")
    if float(missing.get("target_power", -1)) != float(target_power):
        raise ValueError("missingness audit target_power differs")
    if float(missing.get("secondary_target_power", -1)) != float(
        secondary_target_power
    ):
        raise ValueError("missingness audit secondary_target_power differs")

    raw_fragility = Path(fragility_audit_path).read_bytes()
    fragility = json.loads(raw_fragility.decode("utf-8"))
    if fragility.get("schema") != "eval-template-resolution-fragility/v1":
        raise ValueError(
            "fragility audit must use schema eval-template-resolution-fragility/v1"
        )
    if fragility.get("source_sha256") != results_sha:
        raise ValueError("fragility audit source_sha256 does not match results.json")
    if float(fragility.get("alpha", -1)) != float(alpha):
        raise ValueError("fragility audit alpha differs from requested alpha")
    if int(fragility.get("family_size", -1)) != int(family_size):
        raise ValueError("fragility audit family_size differs")
    if int(fragility.get("n_per_arm", -1)) != n_per_arm:
        raise ValueError("fragility audit n_per_arm differs")
    if float(fragility.get("target_power", -1)) != float(target_power):
        raise ValueError("fragility audit target_power differs")
    if float(fragility.get("secondary_target_power", -1)) != float(
        secondary_target_power
    ):
        raise ValueError("fragility audit secondary_target_power differs")

    alpha_f = float(alpha)
    bonf_f = alpha_f / family_size
    specs = {
        "raw_05_target_80": (alpha_f, float(target_power)),
        "raw_05_target_90": (alpha_f, float(secondary_target_power)),
        "bonferroni_05_target_80": (bonf_f, float(target_power)),
    }
    strategy = {
        "raw_80": "raw_05_target_80",
        "raw_90": "raw_05_target_90",
        "bonferroni_80": "bonferroni_05_target_80",
    }

    missing_map = {
        c["comparison"]: c for c in missing.get("comparisons", [])
    }
    fragile_map = {
        c["comparison"]: c for c in fragility.get("comparisons", [])
    }
    if len(missing_map) != FAMILY_SIZE or len(fragile_map) != FAMILY_SIZE:
        raise ValueError("expected exactly 12 comparisons in both source audits")

    power_validation_max_abs_diff = _validate_power_engine()
    comparisons: list[dict] = []
    flat: list[tuple[str, str, dict]] = []
    for tier_name in TIERS:
        for metric in METRICS:
            cid = f"{tier_name}/{metric}"
            if cid not in missing_map or cid not in fragile_map:
                raise ValueError(f"missing comparison {cid}")
            mrows = {
                r["slice"]: r for r in missing_map[cid]["template_slices"]
            }
            frows = {
                r["slice"]: r for r in fragile_map[cid]["template_slices"]
            }
            if len(mrows) != 2 or len(frows) != 2:
                raise ValueError(f"{cid}: expected two template slices")
            slices: list[dict] = []
            for template in TEMPLATES:
                sid = f"{cid}:only={template}"
                if sid not in mrows or sid not in frows:
                    raise ValueError(f"missing slice {sid}")
                mrow = mrows[sid]
                frow = frows[sid]
                if (
                    int(mrow["baseline_count"]) != int(frow["baseline_count"])
                    or int(mrow["baseline_n"]) != int(frow["baseline_n"])
                    or int(mrow["tier_count"]) != int(frow["tier_count"])
                    or int(mrow["tier_n"]) != int(frow["tier_n"])
                ):
                    raise ValueError(f"{sid}: observed counts disagree across audits")
                if int(mrow["baseline_n"]) != n_per_arm:
                    raise ValueError(f"{sid}: baseline n differs from n_per_arm")
                if int(mrow["tier_n"]) != n_per_arm:
                    raise ValueError(f"{sid}: tier n differs from n_per_arm")
                base_b = int(mrow["baseline_broken"])
                tier_b = int(mrow["tier_broken"])
                n0 = int(mrow["baseline_complete_n"])
                n1 = int(mrow["tier_complete_n"])
                if n0 != n_per_arm - base_b or n1 != n_per_arm - tier_b:
                    raise ValueError(f"{sid}: complete-case n disagrees with broken")
                k0 = int(mrow["baseline_complete_bounds"]["lower_count"])
                k1 = int(mrow["tier_complete_bounds"]["upper_count"])
                if k0 != int(mrow["baseline_complete_bounds"]["lower_count"]):
                    raise ValueError(f"{sid}: corner baseline lower bound mismatch")
                if k1 != int(mrow["tier_complete_bounds"]["upper_count"]):
                    raise ValueError(f"{sid}: corner tier upper bound mismatch")
                if not (0 <= k0 <= n0 and 0 <= k1 <= n1):
                    raise ValueError(f"{sid}: invalid corner counts")
                corner_direction = k0 * n1 > k1 * n0
                if corner_direction is not bool(mrow["worst_case_direction_preserved"]):
                    raise ValueError(f"{sid}: corner direction flag mismatch")

                miss_targets = mrow["resolution_under_missingness"]
                frag_targets = frow["resolution_fragility"]
                results_frag: dict[str, dict] = {}
                for tkey, (talpha, tpower) in specs.items():
                    record = _resolution_fragility(
                        k0, n0, k1, n1, talpha, tpower
                    )
                    miss_rec = miss_targets[tkey]
                    full_rec = frag_targets[tkey]
                    if (
                        abs(
                            float(record["corner_observed_exact_power"])
                            - float(miss_rec["worst_case_exact_power"])
                        )
                        > 1e-9
                    ):
                        raise RuntimeError(
                            f"{sid}/{tkey}: corner power disagrees with "
                            "missingness audit"
                        )
                    if bool(record["already_unresolved"]) is not (
                        not bool(miss_rec["worst_case_resolved"])
                    ) and record["corner_search_status"] != "searched":
                        raise RuntimeError(
                            f"{sid}/{tkey}: corner resolved flag disagrees"
                        )
                    if abs(
                        float(full_rec["observed_exact_power"])
                        - float(miss_rec["full_observed_exact_power"])
                    ) > 1e-9:
                        raise RuntimeError(
                            f"{sid}/{tkey}: full-grid observed power mismatch"
                        )
                    full_min = int(full_rec["min_total_flips"])
                    full_already = bool(full_rec["already_unresolved"])
                    if record["corner_search_status"] == "corner_direction_reversed":
                        reduction = None
                    else:
                        reduction = full_min - int(record["min_total_flips"])
                        if reduction < 0:
                            raise RuntimeError(
                                f"{sid}/{tkey}: corner threshold exceeds "
                                "full-grid threshold"
                            )
                    result = {
                        **record,
                        "full_grid_min_total_flips": full_min,
                        "full_grid_already_unresolved": full_already,
                        "full_grid_baseline_flips": int(full_rec["baseline_flips"]),
                        "full_grid_tier_flips": int(full_rec["tier_flips"]),
                        "reduction_vs_full_grid": reduction,
                    }
                    results_frag[tkey] = result

                row = {
                    "slice": sid,
                    "comparison": cid,
                    "tier": tier_name,
                    "metric": metric,
                    "kept_template": template,
                    "baseline_count": int(mrow["baseline_count"]),
                    "baseline_n": int(mrow["baseline_n"]),
                    "baseline_broken": base_b,
                    "tier_count": int(mrow["tier_count"]),
                    "tier_n": int(mrow["tier_n"]),
                    "tier_broken": tier_b,
                    "baseline_complete_n": n0,
                    "tier_complete_n": n1,
                    "corner_baseline_count": k0,
                    "corner_tier_count": k1,
                    "corner_baseline_rate": _round(k0 / n0, 8),
                    "corner_tier_rate": _round(k1 / n1, 8),
                    "corner_delta_pp": _round((k0 / n0 - k1 / n1) * 100.0, 4),
                    "corner_direction_preserved": corner_direction,
                    "corner_exact_power_raw_05": _sig(
                        results_frag["raw_05_target_80"][
                            "corner_observed_exact_power"
                        ],
                        12,
                    ),
                    "corner_exact_power_bonferroni": _sig(
                        results_frag["bonferroni_05_target_80"][
                            "corner_observed_exact_power"
                        ],
                        12,
                    ),
                    "corner_resolved_raw_80": bool(
                        miss_targets["raw_05_target_80"]["worst_case_resolved"]
                    ),
                    "corner_resolved_raw_90": bool(
                        miss_targets["raw_05_target_90"]["worst_case_resolved"]
                    ),
                    "corner_resolved_bonferroni_80": bool(
                        miss_targets["bonferroni_05_target_80"][
                            "worst_case_resolved"
                        ]
                    ),
                    "full_resolved_raw_80": bool(
                        frow["resolved_at_raw_80"]
                    ),
                    "full_resolved_raw_90": bool(
                        frow["resolved_at_raw_90"]
                    ),
                    "full_resolved_bonferroni_80": bool(
                        frow["resolved_at_bonferroni_80"]
                    ),
                    "direction_reversal_flips_from_corner": (
                        fa.direction_reversal_flips(k0, n0, k1, n1)
                    ),
                    "resolution_fragility": results_frag,
                }
                slices.append(row)
                for tkey in specs:
                    flat.append((sid, tkey, results_frag[tkey]))
            comparisons.append(
                {
                    "comparison": cid,
                    "tier": tier_name,
                    "metric": metric,
                    "template_slices": slices,
                }
            )

    summary: dict = {
        "template_slices": len(
            [row for comp in comparisons for row in comp["template_slices"]]
        ),
        "n_per_arm_full": n_per_arm,
        "n_trials_per_slice_full": 2 * n_per_arm,
        "corner_direction_reversed_count": len(
            [
                row
                for comp in comparisons
                for row in comp["template_slices"]
                if not row["corner_direction_preserved"]
            ]
        ),
        "corner_direction_reversed_slices": sorted(
            row["slice"]
            for comp in comparisons
            for row in comp["template_slices"]
            if not row["corner_direction_preserved"]
        ),
    }
    for prefix, tkey in strategy.items():
        recs = [
            (sid, rec)
            for sid, key, rec in flat
            if key == tkey
        ]
        already = sorted(sid for sid, rec in recs if rec["already_unresolved"])
        reversed_slices = sorted(
            sid
            for sid, rec in recs
            if rec["corner_search_status"] == "corner_direction_reversed"
        )
        searchable = [
            (sid, rec)
            for sid, rec in recs
            if rec["corner_search_status"]
            in ("searched", "unreachable_before_direction_loss")
        ]
        reachable = [
            (sid, rec)
            for sid, rec in searchable
            if rec["corner_search_status"] == "searched"
        ]
        unreachable = sorted(
            sid
            for sid, rec in searchable
            if rec["corner_search_status"] == "unreachable_before_direction_loss"
        )
        flips = [(sid, rec["min_total_flips"]) for sid, rec in reachable]
        min_flips, min_slices = _min_slices(flips, "min")
        max_flips, max_slices = _min_slices(flips, "max")
        pct = [
            (sid, rec["fragility_pct_of_total_n"]) for sid, rec in reachable
        ]
        min_pct, min_pct_slices = _min_slices(pct, "min")
        max_pct, max_pct_slices = _min_slices(pct, "max")
        median_flips = (
            statistics.median([val for _, val in flips]) if flips else None
        )
        baseline_only = [
            (sid, rec["baseline_only_flips"])
            for sid, rec in searchable
            if rec["baseline_only_flips"] is not None
        ]
        baseline_only_missing = sorted(
            sid
            for sid, rec in searchable
            if rec["baseline_only_flips"] is None
        )
        tier_only = [
            (sid, rec["tier_only_flips"])
            for sid, rec in searchable
            if rec["tier_only_flips"] is not None
        ]
        tier_only_missing = sorted(
            sid
            for sid, rec in searchable
            if rec["tier_only_flips"] is None
        )
        min_bo, min_bo_slices = _min_slices(baseline_only, "min")
        min_to, min_to_slices = _min_slices(tier_only, "min")
        reductions = [
            (sid, rec["reduction_vs_full_grid"])
            for sid, rec in recs
            if rec["reduction_vs_full_grid"] is not None
        ]
        max_red, max_red_slices = _min_slices(reductions, "max")
        min_red, min_red_slices = _min_slices(reductions, "min")
        positive_red = [
            (sid, rec["reduction_vs_full_grid"])
            for sid, rec in recs
            if rec["reduction_vs_full_grid"] is not None
            and rec["reduction_vs_full_grid"] > 0
        ]
        zero_red = sorted(
            sid
            for sid, rec in recs
            if rec["reduction_vs_full_grid"] == 0
        )
        unavailable_red = sorted(
            sid
            for sid, rec in recs
            if rec["reduction_vs_full_grid"] is None
        )
        gained = sorted(
            sid
            for sid, rec in recs
            if not rec["full_grid_already_unresolved"]
            and rec["already_unresolved"]
            and rec["corner_search_status"] == "already_unresolved"
        )
        full_already = sorted(
            sid for sid, rec in recs if rec["full_grid_already_unresolved"]
        )
        summary.update(
            {
                f"{prefix}_corner_resolved_count": len(recs) - len(already),
                f"{prefix}_corner_already_unresolved_count": len(already),
                f"{prefix}_corner_already_unresolved_slices": already,
                f"{prefix}_corner_direction_reversed_count": len(
                    reversed_slices
                ),
                f"{prefix}_corner_direction_reversed_slices": reversed_slices,
                f"{prefix}_searchable_count": len(searchable),
                f"{prefix}_reachable_count": len(reachable),
                f"{prefix}_unreachable_count": len(unreachable),
                f"{prefix}_unreachable_slices": unreachable,
                f"{prefix}_min_failure_flips": min_flips,
                f"{prefix}_min_failure_slices": min_slices,
                f"{prefix}_max_failure_flips": max_flips,
                f"{prefix}_max_failure_slices": max_slices,
                f"{prefix}_median_failure_flips": median_flips,
                f"{prefix}_min_failure_pct_of_total_n": min_pct,
                f"{prefix}_min_failure_pct_slices": min_pct_slices,
                f"{prefix}_max_failure_pct_of_total_n": max_pct,
                f"{prefix}_max_failure_pct_slices": max_pct_slices,
                f"{prefix}_one_flip_failure_count": len(
                    [1 for _, val in flips if val == 1]
                ),
                f"{prefix}_two_flip_failure_count": len(
                    [1 for _, val in flips if val == 2]
                ),
                f"{prefix}_min_baseline_only_flips": min_bo,
                f"{prefix}_min_baseline_only_slices": min_bo_slices,
                f"{prefix}_baseline_only_unreachable_slices": (
                    baseline_only_missing
                ),
                f"{prefix}_min_tier_only_flips": min_to,
                f"{prefix}_min_tier_only_slices": min_to_slices,
                f"{prefix}_tier_only_unreachable_slices": tier_only_missing,
                f"{prefix}_full_grid_already_unresolved_count": len(
                    full_already
                ),
                f"{prefix}_full_grid_already_unresolved_slices": full_already,
                f"{prefix}_gained_already_unresolved_slices": gained,
                f"{prefix}_max_reduction_vs_full_grid": max_red,
                f"{prefix}_max_reduction_slices": max_red_slices,
                f"{prefix}_min_reduction_vs_full_grid": min_red,
                f"{prefix}_min_reduction_slices": min_red_slices,
                f"{prefix}_positive_reduction_count": len(positive_red),
                f"{prefix}_total_reduction_vs_full_grid": (
                    sum(val for _, val in reductions)
                ),
                f"{prefix}_zero_reduction_slices": zero_red,
                f"{prefix}_reduction_unavailable_slices": unavailable_red,
            }
        )

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": results_sha,
        "source_template_resolution_missingness_audit": (
            "docs/template_resolution_missingness_audit.json"
        ),
        "source_template_resolution_missingness_sha256": hashlib.sha256(
            raw_missing
        ).hexdigest(),
        "source_template_resolution_fragility_audit": (
            "docs/template_resolution_fragility_audit.json"
        ),
        "source_template_resolution_fragility_sha256": hashlib.sha256(
            raw_fragility
        ).hexdigest(),
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "prompt_templates": list(TEMPLATES),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "n_per_arm_full": n_per_arm,
        "n_trials_per_slice_full": 2 * n_per_arm,
        "target_power": float(target_power),
        "secondary_target_power": float(secondary_target_power),
        "direction": "less",
        "resolution_targets": {
            "raw_05_target_80": {
                "alpha": alpha_f,
                "target_power": float(target_power),
            },
            "raw_05_target_90": {
                "alpha": alpha_f,
                "target_power": float(secondary_target_power),
            },
            "bonferroni_05_target_80": {
                "alpha": _sig(bonf_f, 10),
                "target_power": float(target_power),
            },
        },
        "worst_case_construction": {
            "broken_field": "parse_failed",
            "corner_definition": (
                "baseline complete cases at [max(0, k0-b0), min(k0, n-b0)] "
                "lower count over n0=n-b0; tier complete cases at "
                "[max(0, k1-b1), min(k1, n-b1)] upper count over n1=n-b1"
            ),
            "outcome_flip_rule": (
                "baseline success->failure (a flips) and tier "
                "failure->success (b flips); denominators n0 and n1 fixed"
            ),
            "direction_constraint": (
                "(k0-a)*n1 > (k1+b)*n0; direction-reversed corners are "
                "reported separately and not searched"
            ),
            "search_rule": (
                "minimum a+b with exact unequal-n one-sided Fisher power "
                "below target while direction is preserved"
            ),
            "comparison_rule": (
                "reduction_vs_full_grid = full-grid min_total_flips - "
                "worst-corner min_total_flips (None if corner direction "
                "is already reversed)"
            ),
        },
        "reference": {
            "power_module": "scripts/power.py",
            "missingness_module": "scripts/missingness_audit.py",
            "resolution_module": "scripts/template_resolution_audit.py",
            "missingness_audit_module": (
                "scripts/template_resolution_missingness_audit.py"
            ),
            "resolution_fragility_module": (
                "scripts/template_resolution_fragility_audit.py"
            ),
            "power_validation_cases": 4,
            "power_validation_max_abs_diff": _sig(
                power_validation_max_abs_diff, 6
            ),
        },
        "caveats": [
            (
                "The worst-case missingness corner is an adversarial "
                "imputation, not a likely allocation of the 63 broken "
                "trials; flips from that corner are a two-stage conservative "
                "stress test, not a joint probability model."
            ),
            (
                "Complete-case arm sizes differ across templates and tiers "
                "(range 93-120), so both the corner power and the flip "
                "search use unequal-n exact Fisher tails rather than the "
                "balanced n=120 grid."
            ),
            (
                "A direction-reversed corner (D2/chain split) is recorded "
                "with zero flips and excluded from reduction comparisons; "
                "it is already unresolved, so no adverse flip search applies."
            ),
            (
                "Templates and model-tag blocks are deterministic design "
                "labels, not random samples; failure to resolve at a corner "
                "or after flips does not prove absence of an effect."
            ),
            (
                "This audit does not replace pooled Fisher, "
                "missingness_audit, template_resolution_audit, "
                "template_resolution_missingness_audit, "
                "template_resolution_fragility_audit, "
                "template_resolution_robustness_audit or batch audits, and "
                "makes no model calls."
            ),
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution missingness-corner fragility ({SCHEMA})",
        "slice                                      corner k/n vs k/n    "
        "full->corner flips raw80 raw90 bonf80",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            rf = row["resolution_fragility"]
            cells = []
            for tkey in (
                "raw_05_target_80",
                "raw_05_target_90",
                "bonferroni_05_target_80",
            ):
                rec = rf[tkey]
                if rec["corner_search_status"] == "corner_direction_reversed":
                    cells.append("rev/0")
                else:
                    cells.append(
                        f"{rec['full_grid_min_total_flips']}->"
                        f"{rec['min_total_flips']}"
                    )
            lines.append(
                f"{row['slice']:<42} "
                f"{row['corner_baseline_count']:>3}/{row['baseline_complete_n']:<3} vs "
                f"{row['corner_tier_count']:>3}/{row['tier_complete_n']:<3}  "
                f"{cells[0]:<17} {cells[1]:<13} {cells[2]}"
            )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"corner reversed={sm['corner_direction_reversed_count']}; "
        f"raw80 searchable={sm['raw_80_searchable_count']} "
        f"min/max/median={sm['raw_80_min_failure_flips']}/"
        f"{sm['raw_80_max_failure_flips']}/"
        f"{sm['raw_80_median_failure_flips']}; "
        f"raw90 min/max/median={sm['raw_90_min_failure_flips']}/"
        f"{sm['raw_90_max_failure_flips']}/"
        f"{sm['raw_90_median_failure_flips']}; "
        f"bonf80 min/max/median={sm['bonferroni_80_min_failure_flips']}/"
        f"{sm['bonferroni_80_max_failure_flips']}/"
        f"{sm['bonferroni_80_median_failure_flips']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Template resolution outcome-flip fragility from the "
            "worst-case missingness corner."
        )
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument(
        "--missingness-audit", type=Path, default=DEFAULT_MISSINGNESS
    )
    parser.add_argument("--fragility-audit", type=Path, default=DEFAULT_FRAGILITY)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--alpha", type=float, default=ALPHA)
    parser.add_argument("--family-size", type=int, default=FAMILY_SIZE)
    parser.add_argument("--target-power", type=float, default=TARGET_POWER)
    parser.add_argument(
        "--secondary-target-power",
        type=float,
        default=SECONDARY_TARGET_POWER,
    )
    parser.add_argument("--n-per-arm", type=int, default=N_PER_ARM)
    parser.add_argument("--write", action="store_true", help="write the audit JSON")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.missingness_audit,
            args.fragility_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
            n_per_arm=args.n_per_arm,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            "template_resolution_missingness_fragility_audit: cannot build "
            f"audit: {exc}",
            file=sys.stderr,
        )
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
            "template_resolution_missingness_fragility_audit: missing "
            f"{args.out}; run python "
            "scripts/template_resolution_missingness_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            "template_resolution_missingness_fragility_audit: drift detected "
            f"in {args.out}; run python "
            "scripts/template_resolution_missingness_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    main()
