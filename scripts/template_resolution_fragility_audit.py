#!/usr/bin/env python3
"""Outcome-flip fragility of prompt-template replication resolution.

The previous ``template_resolution_audit.py`` report asks whether each of the
24 within-template Fisher slices (120 trials per arm per template) has 80%/90%
exact unconditional power at its observed effect.  This audit turns that
resolution verdict into a fragility measurement:

* resolution-loss fragility: keeping both arm denominators fixed at n=120,
  flip baseline successes to failures and/or tier failures to successes in the
  adversarial direction only, and find the minimum total flips needed to drive
  exact one-sided Fisher power below 80% (raw alpha=0.05), below 90% (raw
  alpha=0.05), and below 80% at Bonferroni alpha/12=0.004166666667, while
  keeping the observed direction baseline rate > tier rate;
* significance-loss fragility for the same slices: minimum adversarial flips
  needed to raise the one-sided Fisher p-value to alpha or above (raw alpha
  and Bonferroni alpha/12), reusing ``fragility_audit.minimal_flip_path``;
* direct comparison: on every resolved slice, does the 80%-power resolution
  criterion fail before the corresponding statistical-significance criterion,
  and by how many flips;
* direction-reversal threshold: minimum adverse flips making tier rate >=
  baseline rate.

Slices that are already unresolved (or already non-significant) get
``min_total_flips = 0``.  Exact power search uses a cached count-grid
evaluation of the same exact unconditional one-sided Fisher test implemented in
``power.py``; every achieved boundary is re-evaluated with
``power.exact_power``.  Outputs ``docs/template_resolution_fragility_audit.json``
with schema ``eval-template-resolution-fragility/v1``; running without
``--write`` checks drift.

Examples:
  python scripts/template_resolution_fragility_audit.py --write
  python scripts/template_resolution_fragility_audit.py
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import statistics
import sys
from fractions import Fraction
from itertools import accumulate
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import fragility_audit as fa  # noqa: E402
import power  # noqa: E402
import template_resolution_audit as tra  # noqa: E402

SCHEMA = "eval-template-resolution-fragility/v1"
METHOD = (
    "exact-unconditional-fisher-template-resolution-outcome-flip-"
    "and-significance-fragility"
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
DEFAULT_EVALS = tra.DEFAULT_EVALS
DEFAULT_RESOLUTION_AUDIT = LAB / "docs" / "template_resolution_audit.json"
DEFAULT_OUT = LAB / "docs" / "template_resolution_fragility_audit.json"
POWER_TOL = 1e-12


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


@functools.lru_cache(maxsize=8)
def _power_engine(n: int, alpha: float) -> tuple:
    """Precompute binomial pmfs/cdfs and Fisher rejection cutoffs for count grids."""
    pmfs = tuple(
        tuple(power._binomial_pmf(n, k / n)) for k in range(n + 1)
    )
    cdfs = tuple(tuple(accumulate(pmf)) for pmf in pmfs)
    tails = power._tails(n, alpha, "less")
    cuts: list[int] = []
    for k0 in range(n + 1):
        best = -1
        seen_reject = False
        for k1 in range(n + 1):
            ok = tails[k0 + k1][k1] <= alpha + 1e-12
            if ok:
                if seen_reject:
                    raise RuntimeError(
                        "Fisher rejection region is not monotone in tier count"
                    )
                best = k1
            else:
                seen_reject = True
        cuts.append(best)
    return pmfs, cdfs, tuple(cuts)


def _fast_power(
    baseline_successes: int,
    tier_successes: int,
    n: int,
    alpha: float,
) -> float:
    """Exact unconditional one-sided Fisher power for integer counts (fast path)."""
    if not (0 <= baseline_successes <= n and 0 <= tier_successes <= n):
        raise ValueError("counts must satisfy 0 <= successes <= n")
    pmfs, cdfs, cuts = _power_engine(n, float(alpha))
    q0 = pmfs[baseline_successes]
    cdf1 = cdfs[tier_successes]
    total = 0.0
    for i, cutoff in enumerate(cuts):
        if cutoff >= 0:
            total += q0[i] * cdf1[cutoff]
    return min(1.0, total)


def _resolution_fragility(
    baseline_successes: int,
    baseline_n: int,
    tier_successes: int,
    tier_n: int,
    alpha: float,
    target_power: float,
) -> dict:
    """Minimum adverse outcome flips to push exact power below target_power."""
    if baseline_n != tier_n:
        raise ValueError("resolution fragility requires balanced arm sizes")
    if baseline_n <= 0:
        raise ValueError("arm size must be positive")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    n = baseline_n
    k0 = int(baseline_successes)
    k1 = int(tier_successes)
    if not (0 <= k0 <= n and 0 <= k1 <= n):
        raise ValueError("counts must satisfy 0 <= successes <= n")
    if k0 * n <= k1 * n:
        raise ValueError("observed direction is not baseline > tier")

    observed_fast = _fast_power(k0, k1, n, alpha)
    observed_exact = power.exact_power(n, k0 / n, k1 / n, alpha, "less")
    if abs(observed_fast - observed_exact) > POWER_TOL:
        raise RuntimeError("fast exact-power grid disagrees with power.exact_power")

    def record(
        *,
        already_unresolved: bool,
        min_total: int,
        baseline_flips: int,
        tier_flips: int,
        pair_count: int,
        baseline_range: tuple[int, int],
        tier_range: tuple[int, int],
        baseline_only: int,
        tier_only: int,
        achieved_base: int,
        achieved_tier: int,
        achieved_power: float,
    ) -> dict:
        if achieved_base * n <= achieved_tier * n:
            raise RuntimeError("resolution-loss path reversed direction")
        return {
            "alpha": _sig(alpha, 10),
            "target_power": target_power,
            "observed_exact_power": _sig(observed_exact, 12),
            "already_unresolved": already_unresolved,
            "min_total_flips": min_total,
            "baseline_flips": baseline_flips,
            "tier_flips": tier_flips,
            "minimal_pair_count": pair_count,
            "baseline_flips_range": [baseline_range[0], baseline_range[1]],
            "tier_flips_range": [tier_range[0], tier_range[1]],
            "baseline_only_flips": baseline_only,
            "tier_only_flips": tier_only,
            "achieved_baseline_count": achieved_base,
            "achieved_baseline_n": n,
            "achieved_tier_count": achieved_tier,
            "achieved_tier_n": n,
            "achieved_delta_pp": _round(
                (achieved_base / n - achieved_tier / n) * 100.0, 4
            ),
            "achieved_exact_power": _sig(achieved_power, 12),
            "direction_preserved": True,
            "fragility_pct_of_total_n": _round(
                min_total / (2 * n) * 100.0, 4
            ),
        }

    if observed_fast < target_power - POWER_TOL:
        return record(
            already_unresolved=True,
            min_total=0,
            baseline_flips=0,
            tier_flips=0,
            pair_count=1,
            baseline_range=(0, 0),
            tier_range=(0, 0),
            baseline_only=0,
            tier_only=0,
            achieved_base=k0,
            achieved_tier=k1,
            achieved_power=observed_exact,
        )

    max_b = n - k1

    def power_at(baseline_flips: int, tier_flips: int) -> float:
        return _fast_power(k0 - baseline_flips, k1 + tier_flips, n, alpha)

    best: int | None = None
    minimal_pairs: list[tuple[int, int]] = []
    for a in range(k0 + 1):
        if best is not None and a > best:
            break
        if power_at(a, max_b) >= target_power - POWER_TOL:
            continue
        lo, hi = 0, max_b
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
        raise RuntimeError("no adverse flip path reached below target power")

    baseline_only = next(
        a for a in range(k0 + 1) if power_at(a, 0) < target_power - POWER_TOL
    )
    tier_only = next(
        b for b in range(max_b + 1) if power_at(0, b) < target_power - POWER_TOL
    )
    baseline_flips, tier_flips = min(
        minimal_pairs,
        key=lambda pair: (power_at(pair[0], pair[1]), pair[0], pair[1]),
    )
    achieved_base = k0 - baseline_flips
    achieved_tier = k1 + tier_flips
    achieved_fast = power_at(baseline_flips, tier_flips)
    achieved_exact = power.exact_power(
        n, achieved_base / n, achieved_tier / n, alpha, "less"
    )
    if abs(achieved_fast - achieved_exact) > POWER_TOL:
        raise RuntimeError("fast exact-power grid disagrees at achieved boundary")
    if achieved_exact >= target_power + POWER_TOL:
        raise RuntimeError("achieved boundary did not fall below target power")
    return record(
        already_unresolved=False,
        min_total=best,
        baseline_flips=baseline_flips,
        tier_flips=tier_flips,
        pair_count=len(minimal_pairs),
        baseline_range=(
            min(pair[0] for pair in minimal_pairs),
            max(pair[0] for pair in minimal_pairs),
        ),
        tier_range=(
            min(pair[1] for pair in minimal_pairs),
            max(pair[1] for pair in minimal_pairs),
        ),
        baseline_only=baseline_only,
        tier_only=tier_only,
        achieved_base=achieved_base,
        achieved_tier=achieved_tier,
        achieved_power=achieved_exact,
    )


def _significance_fragility(
    baseline_successes: int,
    baseline_n: int,
    tier_successes: int,
    tier_n: int,
    alpha: float,
) -> dict:
    """Minimum adverse flips to reach Fisher p >= alpha while keeping direction."""
    k0 = int(baseline_successes)
    k1 = int(tier_successes)
    n0 = int(baseline_n)
    n1 = int(tier_n)
    if n0 <= 0 or n1 <= 0:
        raise ValueError("arm sizes must be positive")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if k0 * n1 <= k1 * n0:
        raise ValueError("observed direction is not baseline > tier")
    observed_p = fa.fisher_p(k0, n0, k1, n1)
    if observed_p >= alpha:
        return {
            "alpha": _sig(alpha, 10),
            "observed_fisher_p": _sig(observed_p),
            "already_nonsignificant": True,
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
            "achieved_delta_pp": _round(
                (k0 / n0 - k1 / n1) * 100.0, 4
            ),
            "achieved_fisher_p": _sig(observed_p),
            "direction_preserved": True,
            "fragility_pct_of_total_n": 0.0,
        }
    path = fa.minimal_flip_path(k0, n0, k1, n1, alpha)
    best = int(path["min_total_flips"])
    return {
        "alpha": _sig(alpha, 10),
        "observed_fisher_p": _sig(observed_p),
        "already_nonsignificant": False,
        "min_total_flips": best,
        "baseline_flips": int(path["baseline_flips"]),
        "tier_flips": int(path["tier_flips"]),
        "minimal_pair_count": int(path["minimal_pair_count"]),
        "baseline_flips_range": list(path["baseline_flips_range"]),
        "tier_flips_range": list(path["tier_flips_range"]),
        "baseline_only_flips": int(path["baseline_only_flips"]),
        "tier_only_flips": int(path["tier_only_flips"]),
        "achieved_baseline_count": int(path["achieved_baseline_count"]),
        "achieved_baseline_n": n0,
        "achieved_tier_count": int(path["achieved_tier_count"]),
        "achieved_tier_n": n1,
        "achieved_delta_pp": path["achieved_delta_pp"],
        "achieved_fisher_p": path["achieved_fisher_p"],
        "direction_preserved": True,
        "fragility_pct_of_total_n": _round(
            best / (n0 + n1) * 100.0, 4
        ),
    }


def _compare_fragilities(resolution_frag: dict, significance_frag: dict) -> dict:
    res_flips = int(resolution_frag["min_total_flips"])
    sig_flips = int(significance_frag["min_total_flips"])
    gap = sig_flips - res_flips
    return {
        "resolution_min_total_flips": res_flips,
        "significance_min_total_flips": sig_flips,
        "significance_minus_resolution_flips": gap,
        "resolution_loses_before_significance": gap > 0,
        "resolution_loses_with_significance": gap == 0,
        "resolution_loses_after_significance": gap < 0,
    }


def _min_with_sid(
    values: list[tuple[str, float | int]],
) -> tuple[float | int | None, str | None]:
    if not values:
        return None, None
    sid, value = min(values, key=lambda item: (item[1], item[0]))
    return value, sid


def _max_with_sid(
    values: list[tuple[str, float | int]],
) -> tuple[float | int | None, str | None]:
    if not values:
        return None, None
    sid, value = max(values, key=lambda item: (item[1], item[0]))
    return value, sid


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    resolution_audit_path: Path = DEFAULT_RESOLUTION_AUDIT,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-template-resolution-fragility/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")
    if not isinstance(n_per_arm, int) or isinstance(n_per_arm, bool) or n_per_arm < 1:
        raise ValueError("n_per_arm must be an integer >= 1")

    resolution_bytes = Path(resolution_audit_path).read_bytes()
    resolution_file = json.loads(resolution_bytes.decode("utf-8"))
    if resolution_file.get("schema") != tra.SCHEMA:
        raise ValueError("resolution audit schema mismatch")
    if resolution_file.get("method") != tra.METHOD:
        raise ValueError("resolution audit method mismatch")

    alpha_frac = Fraction(str(alpha))
    bonf_f = float(alpha_frac / family_size)
    alpha_f = float(alpha)
    resolution_audit = tra.build_audit(
        results_path,
        evals_dir,
        alpha=alpha,
        family_size=family_size,
        target_power=target_power,
        secondary_target_power=secondary_target_power,
        n_per_arm=n_per_arm,
    )

    specs = {
        "raw_05_target_80": (alpha_f, target_power),
        "raw_05_target_90": (alpha_f, secondary_target_power),
        "bonferroni_05_target_80": (bonf_f, target_power),
    }
    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    for comparison in resolution_audit["comparisons"]:
        cid = comparison["comparison"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            k0 = int(row["baseline_count"])
            n0 = int(row["baseline_n"])
            k1 = int(row["tier_count"])
            n1 = int(row["tier_n"])
            if n0 != n_per_arm or n1 != n_per_arm:
                raise ValueError("slice arm size differs from n_per_arm")
            if k0 * n1 <= k1 * n0:
                raise ValueError(f"slice {row['slice']} does not preserve direction")
            observed_raw = power.exact_power(
                n_per_arm, k0 / n0, k1 / n1, alpha_f, "less"
            )
            observed_bonf = power.exact_power(
                n_per_arm, k0 / n0, k1 / n1, bonf_f, "less"
            )
            fisher_p = fa.fisher_p(k0, n0, k1, n1)
            if (
                bool(row["significant_05"]) is not (fisher_p < alpha_f)
                or bool(row["significant_bonferroni"]) is not (fisher_p < bonf_f)
            ):
                raise RuntimeError(
                    f"significance flag mismatch for slice {row['slice']}"
                )
            resolved_raw80 = observed_raw >= target_power - POWER_TOL
            resolved_raw90 = observed_raw >= secondary_target_power - POWER_TOL
            resolved_bonf80 = observed_bonf >= target_power - POWER_TOL
            source_res = row["resolution"]
            if (
                abs(observed_raw - float(source_res["exact_power_raw_05"])) > 1e-9
                or abs(observed_bonf - float(source_res["exact_power_bonferroni"]))
                > 1e-9
                or resolved_raw80 is not bool(source_res["resolved_at_raw_80"])
                or resolved_raw90 is not bool(source_res["resolved_at_raw_90"])
                or resolved_bonf80
                is not bool(source_res["resolved_at_bonferroni_80"])
            ):
                raise RuntimeError(
                    f"resolution audit mismatch for slice {row['slice']}"
                )

            res_frag = {
                name: _resolution_fragility(
                    k0, n0, k1, n1, spec_alpha, spec_power
                )
                for name, (spec_alpha, spec_power) in specs.items()
            }
            sig_frag = {
                "raw_05": _significance_fragility(
                    k0, n0, k1, n1, alpha_f
                ),
                "bonferroni_05": _significance_fragility(
                    k0, n0, k1, n1, bonf_f
                ),
            }
            record = {
                "slice": row["slice"],
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": comparison["metric"],
                "kept_template": row["kept_template"],
                "baseline_count": k0,
                "baseline_n": n0,
                "baseline_rate": row["baseline_rate"],
                "tier_count": k1,
                "tier_n": n1,
                "tier_rate": row["tier_rate"],
                "delta_pp": row["delta_pp"],
                "fisher_p": row["fisher_p"],
                "significant_05": bool(row["significant_05"]),
                "significant_bonferroni": bool(row["significant_bonferroni"]),
                "exact_power_raw_05": _sig(observed_raw, 12),
                "exact_power_bonferroni": _sig(observed_bonf, 12),
                "resolved_at_raw_80": resolved_raw80,
                "resolved_at_raw_90": resolved_raw90,
                "resolved_at_bonferroni_80": resolved_bonf80,
                "direction_reversal_flips": fa.direction_reversal_flips(
                    k0, n0, k1, n1
                ),
                "resolution_fragility": res_frag,
                "significance_fragility": sig_frag,
                "resolution_vs_significance": {
                    "raw_05_target_80": _compare_fragilities(
                        res_frag["raw_05_target_80"], sig_frag["raw_05"]
                    ),
                    "bonferroni_05_target_80": _compare_fragilities(
                        res_frag["bonferroni_05_target_80"],
                        sig_frag["bonferroni_05"],
                    ),
                },
            }
            slices.append(record)
            flat.append((record["slice"], record))
        comparisons.append(
            {
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": comparison["metric"],
                "template_slices": slices,
            }
        )

    summary: dict = {
        "template_slices": len(flat),
        "n_per_arm": n_per_arm,
        "n_trials_per_slice": 2 * n_per_arm,
    }

    for prefix in specs:
        resolved_rows = [
            (sid, row)
            for sid, row in flat
            if not row["resolution_fragility"][prefix]["already_unresolved"]
        ]
        unresolved_sids = [
            sid
            for sid, row in flat
            if row["resolution_fragility"][prefix]["already_unresolved"]
        ]
        failures = [
            (sid, row["resolution_fragility"][prefix]["min_total_flips"])
            for sid, row in resolved_rows
        ]
        destructible = [(sid, value) for sid, value in failures if value > 0]
        values = [value for _, value in failures]
        min_val, min_sid = _min_with_sid(failures)
        max_val, max_sid = _max_with_sid(failures)
        baseline_only = [
            (sid, row["resolution_fragility"][prefix]["baseline_only_flips"])
            for sid, row in resolved_rows
        ]
        tier_only = [
            (sid, row["resolution_fragility"][prefix]["tier_only_flips"])
            for sid, row in resolved_rows
        ]
        bo_val, bo_sid = _min_with_sid(baseline_only)
        to_val, to_sid = _min_with_sid(tier_only)
        summary.update(
            {
                f"{prefix}_resolved_count": len(resolved_rows),
                f"{prefix}_already_unresolved_count": len(unresolved_sids),
                f"{prefix}_already_unresolved_slices": unresolved_sids,
                f"{prefix}_destructible_count": len(destructible),
                f"{prefix}_destruction_unreachable_count": (
                    len(resolved_rows) - len(destructible)
                ),
                f"{prefix}_min_failure_flips": min_val,
                f"{prefix}_min_failure_slice": min_sid,
                f"{prefix}_max_failure_flips": max_val,
                f"{prefix}_max_failure_slice": max_sid,
                f"{prefix}_median_failure_flips": _round(
                    statistics.median(values), 4
                )
                if values
                else None,
                f"{prefix}_min_failure_pct_of_total_n": _round(
                    min_val / (2 * n_per_arm) * 100.0, 4
                )
                if min_val is not None
                else None,
                f"{prefix}_max_failure_pct_of_total_n": _round(
                    max_val / (2 * n_per_arm) * 100.0, 4
                )
                if max_val is not None
                else None,
                f"{prefix}_one_flip_failure_count": sum(
                    1 for value in values if value <= 1
                ),
                f"{prefix}_two_flip_failure_count": sum(
                    1 for value in values if value <= 2
                ),
                f"{prefix}_min_baseline_only_flips": bo_val,
                f"{prefix}_min_baseline_only_slice": bo_sid,
                f"{prefix}_min_tier_only_flips": to_val,
                f"{prefix}_min_tier_only_slice": to_sid,
            }
        )

    for sig_prefix, sig_key in (
        ("significance_raw_05", "raw_05"),
        ("significance_bonferroni_05", "bonferroni_05"),
    ):
        lost_rows = [
            (sid, row)
            for sid, row in flat
            if not row["significance_fragility"][sig_key][
                "already_nonsignificant"
            ]
        ]
        already_sids = [
            sid
            for sid, row in flat
            if row["significance_fragility"][sig_key][
                "already_nonsignificant"
            ]
        ]
        loss_values = [
            (sid, row["significance_fragility"][sig_key]["min_total_flips"])
            for sid, row in lost_rows
        ]
        numeric = [value for _, value in loss_values]
        min_val, min_sid = _min_with_sid(loss_values)
        max_val, max_sid = _max_with_sid(loss_values)
        summary.update(
            {
                f"{sig_prefix}_reachable_count": len(lost_rows),
                f"{sig_prefix}_already_nonsignificant_count": len(already_sids),
                f"{sig_prefix}_already_nonsignificant_slices": already_sids,
                f"{sig_prefix}_min_loss_flips": min_val,
                f"{sig_prefix}_min_loss_slice": min_sid,
                f"{sig_prefix}_max_loss_flips": max_val,
                f"{sig_prefix}_max_loss_slice": max_sid,
                f"{sig_prefix}_median_loss_flips": _round(
                    statistics.median(numeric), 4
                )
                if numeric
                else None,
            }
        )

    for label, res_prefix, sig_prefix in (
        ("raw_80", "raw_05_target_80", "significance_raw_05"),
        (
            "bonferroni_80",
            "bonferroni_05_target_80",
            "significance_bonferroni_05",
        ),
    ):
        gaps = [
            (
                sid,
                row["resolution_vs_significance"][res_prefix][
                    "significance_minus_resolution_flips"
                ],
            )
            for sid, row in flat
        ]
        before = [value for _, value in gaps if value > 0]
        min_gap, min_sid = _min_with_sid(
            [(sid, value) for sid, value in gaps if value > 0]
        )
        max_gap, max_sid = _max_with_sid(
            [(sid, value) for sid, value in gaps if value > 0]
        )
        summary.update(
            {
                f"resolution_before_significance_{label}_count": len(before),
                f"resolution_equal_to_significance_{label}_count": sum(
                    1 for _, value in gaps if value == 0
                ),
                f"resolution_after_significance_{label}_count": sum(
                    1 for _, value in gaps if value < 0
                ),
                f"significance_minus_resolution_flips_{label}_min": min_gap,
                f"significance_minus_resolution_flips_{label}_min_slice": min_sid,
                f"significance_minus_resolution_flips_{label}_max": max_gap,
                f"significance_minus_resolution_flips_{label}_max_slice": max_sid,
                f"significance_minus_resolution_flips_{label}_median": _round(
                    statistics.median(before), 4
                )
                if before
                else None,
            }
        )

    reversal = [
        (sid, row["direction_reversal_flips"]) for sid, row in flat
    ]
    rev_min, rev_min_sid = _min_with_sid(reversal)
    rev_max, rev_max_sid = _max_with_sid(reversal)
    summary.update(
        {
            "direction_reversal_min_flips": rev_min,
            "direction_reversal_min_slice": rev_min_sid,
            "direction_reversal_max_flips": rev_max,
            "direction_reversal_max_slice": rev_max_sid,
            "direction_reversal_median_flips": _round(
                statistics.median(value for _, value in reversal), 4
            ),
        }
    )

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": resolution_audit["source_sha256"],
        "source_template_resolution_audit": "docs/template_resolution_audit.json",
        "source_template_resolution_sha256": hashlib.sha256(
            resolution_bytes
        ).hexdigest(),
        "source_template_fragility_audit": resolution_audit[
            "source_template_fragility_audit"
        ],
        "source_template_fragility_sha256": resolution_audit[
            "source_template_fragility_sha256"
        ],
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "prompt_templates": list(TEMPLATES),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "n_per_arm": n_per_arm,
        "n_trials_per_slice": 2 * n_per_arm,
        "target_power": target_power,
        "secondary_target_power": secondary_target_power,
        "direction": "less",
        "resolution_targets": {
            "raw_05_target_80": {
                "alpha": alpha_f,
                "target_power": target_power,
            },
            "raw_05_target_90": {
                "alpha": alpha_f,
                "target_power": secondary_target_power,
            },
            "bonferroni_05_target_80": {
                "alpha": _sig(bonf_f, 10),
                "target_power": target_power,
            },
        },
        "reference": {
            "template_resolution_audit": "docs/template_resolution_audit.json",
            "template_fragility_audit": "docs/template_fragility_audit.json",
            "power_module": "scripts/power.py",
            "fragility_audit_module": "scripts/fragility_audit.py",
            "resolution_fragility_definition": (
                "minimum adverse baseline success->failure and tier "
                "failure->success flips at fixed n=120 per arm that push "
                "exact unconditional one-sided Fisher power below "
                "target_power while keeping baseline rate > tier rate; "
                "already-unresolved slices have min_total_flips=0"
            ),
            "significance_fragility_definition": (
                "minimum adverse flips that raise one-sided Fisher p to alpha "
                "or above while keeping baseline rate > tier rate; "
                "already-non-significant slices have min_total_flips=0"
            ),
            "direction_reversal_definition": (
                "minimum adverse flips that make tier rate >= baseline rate"
            ),
        },
        "caveats": [
            "Templates are two deterministic prompt-template design blocks, not a random sample.",
            "Flip fragility is a deterministic adversarial stress test at fixed denominators n=120 per arm, not a probability model for how likely flips are.",
            "Observed-effect exact power is descriptive and is not used as evidence for or against an effect; pooled Fisher remains primary.",
            "A non-significant, below-MDE or high-fragility slice does not prove absence of an effect.",
            "This audit does not replace template_resolution_audit, template_fragility_audit, meta_audit, cell_fragility_audit, tag_fragility_audit or batch audits.",
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution fragility audit ({SCHEMA})",
        "slice                                      min flips raw80/raw90/bonf80  "
        "significance raw/bonf  direction reversal",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            frag = row["resolution_fragility"]
            sig = row["significance_fragility"]
            lines.append(
                f"{row['slice']:<42} "
                f"{frag['raw_05_target_80']['min_total_flips']:>3}/"
                f"{frag['raw_05_target_90']['min_total_flips']:>3}/"
                f"{frag['bonferroni_05_target_80']['min_total_flips']:>3}  "
                f"{sig['raw_05']['min_total_flips']:>3}/"
                f"{sig['bonferroni_05']['min_total_flips']:>3}  "
                f"{row['direction_reversal_flips']:>3}"
            )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"raw80 min={sm['raw_05_target_80_min_failure_flips']} "
        f"({sm['raw_05_target_80_min_failure_slice']}), "
        f"median={sm['raw_05_target_80_median_failure_flips']}, "
        f"max={sm['raw_05_target_80_max_failure_flips']}; "
        f"bonf80 min={sm['bonferroni_05_target_80_min_failure_flips']} "
        f"({sm['bonferroni_05_target_80_min_failure_slice']}), "
        f"median={sm['bonferroni_05_target_80_median_failure_flips']}, "
        f"max={sm['bonferroni_05_target_80_max_failure_flips']}; "
        f"resolution before significance raw/bonf="
        f"{sm['resolution_before_significance_raw_80_count']}/"
        f"{sm['resolution_before_significance_bonferroni_80_count']}/{sm['template_slices']}; "
        f"direction reversal min={sm['direction_reversal_min_flips']} "
        f"({sm['direction_reversal_min_slice']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Outcome-flip fragility of prompt-template resolution."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--resolution-audit",
        type=Path,
        default=DEFAULT_RESOLUTION_AUDIT,
    )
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
            args.evals_dir,
            args.resolution_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
            n_per_arm=args.n_per_arm,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            f"template_resolution_fragility_audit: cannot build audit: {exc}",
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
            f"template_resolution_fragility_audit: missing {args.out}; run "
            "python scripts/template_resolution_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"template_resolution_fragility_audit: drift detected in {args.out}; "
            "run python scripts/template_resolution_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())