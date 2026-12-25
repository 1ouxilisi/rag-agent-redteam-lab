#!/usr/bin/env python3
"""Exact batch-deletion fragility audit of the 12 main-grid Fisher comparisons.

``scripts/batch_influence_audit.py`` removes each of the 30 source snapshots
one at a time (leave-one-out).  This audit generalises that exercise to exact
subset deletion: each tier contributes six source snapshots, so for a given
D0-vs-tier comparison there are 63 non-empty remaining-batch subsets per arm
and 3,969 possible pairs of batch-deletion subsets (keeping at least one batch
in each arm).  Every pair is re-merged and tested with the same one-sided
Fisher exact test (baseline D0 higher than candidate tier).

For each of the 12 comparisons and each threshold (raw one-sided α=0.05 and
the 12-way Bonferroni threshold α/12=0.004166666667), the audit records:

* whether losing significance while preserving direction (D0 rate > tier rate)
  is reachable at all under whole-batch deletion;
* the exact minimum number of source snapshots removed to reach ``p >= alpha``
  with direction preserved, the number of minimal deletion subsets, and a
  deterministic representative subset (smallest achieved p among minimal
  subsets, then lexicographic snapshot names);
* the minimum baseline-only and tier-only batch removals (single-arm
  thresholds) at the same threshold;
* the minimum batch removals until the direction no longer holds (tier rate
  >= baseline rate), and the resulting minimum number of removals that
  invalidates the stated conclusion (either loses significance or loses
  direction);
* the closest direction-preserving table to non-significance (maximum p over
  all valid batch-deletion subsets), which documents the residual strength
  when significance loss is unreachable.

All 30 source snapshots are re-read from ``evals/`` through the existing
``batch_influence_audit.load_batches`` loader, which verifies that the merged
counts reproduce ``docs/results.json`` before any deletion.  This is a
deterministic row-level deletion stress test (batches are dropped whole); it
does not model random sampling of batches or partial-batch missingness.

The deterministic report is written to ``docs/batch_fragility_audit.json``
(``eval-batch-fragility/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/batch_fragility_audit.py --write
  python scripts/batch_fragility_audit.py
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import batch_influence_audit as bia  # noqa: E402
import stats_new6  # noqa: E402

SCHEMA = "eval-batch-fragility/v1"
METHOD = "exact-subset-batch-deletion-one-sided-fisher-fragility"
BASELINE_TIER = bia.BASELINE_TIER
ALL_TIERS = bia.ALL_TIERS
TIERS = bia.TIERS
METRICS = bia.METRICS
ALPHA = bia.ALPHA
FAMILY_SIZE = len(TIERS) * len(METRICS)
N_BATCHES_PER_TIER = 6
TOTAL_BATCHES = len(ALL_TIERS) * N_BATCHES_PER_TIER
MAX_BATCHES_REMOVABLE = 2 * (N_BATCHES_PER_TIER - 1)  # 10
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = bia.DEFAULT_EVALS
DEFAULT_OUT = LAB / "docs" / "batch_fragility_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _subsets(records: list[dict], metric: str) -> list[dict]:
    """All non-empty remaining subsets for one arm's six batches."""
    m = len(records)
    if m != N_BATCHES_PER_TIER:
        raise ValueError(f"expected {N_BATCHES_PER_TIER} batches, got {m}")
    total_n = sum(int(b["removed_n"]) for b in records)
    total_k = sum(int(b["removed_counts"][metric]) for b in records)
    out: list[dict] = []
    for mask in range(1 << m):
        if mask == (1 << m) - 1:
            continue
        removed_n = removed_k = 0
        names: list[str] = []
        for index, batch in enumerate(records):
            if (mask >> index) & 1:
                removed_n += int(batch["removed_n"])
                removed_k += int(batch["removed_counts"][metric])
                names.append(batch["removed_snapshot"])
        out.append(
            {
                "batches_removed": len(names),
                "remaining_n": total_n - removed_n,
                "remaining_k": total_k - removed_k,
                "removed": tuple(sorted(names)),
            }
        )
    out.sort(key=lambda item: (item["batches_removed"], item["removed"]))
    return out


def _evaluate_pair(
    base: dict,
    tier: dict,
    base_rate: float,
    tier_rate: float,
) -> tuple[bool, float]:
    direction_ok = base_rate > tier_rate
    p_value = stats_new6.fisher(
        base["remaining_k"],
        base["remaining_n"] - base["remaining_k"],
        tier["remaining_k"],
        tier["remaining_n"] - tier["remaining_k"],
    )
    return direction_ok, p_value


def _table_record(
    base: dict,
    tier: dict,
    p_value: float,
    baseline_batches_removed: int,
    tier_batches_removed: int,
) -> dict:
    delta_pp = (
        tier["remaining_k"] / tier["remaining_n"]
        - base["remaining_k"] / base["remaining_n"]
    ) * 100.0
    return {
        "removed_baseline_snapshots": list(base["removed"]),
        "removed_tier_snapshots": list(tier["removed"]),
        "baseline_batches_removed": baseline_batches_removed,
        "tier_batches_removed": tier_batches_removed,
        "remaining_baseline_count": base["remaining_k"],
        "remaining_baseline_n": base["remaining_n"],
        "remaining_tier_count": tier["remaining_k"],
        "remaining_tier_n": tier["remaining_n"],
        "achieved_delta_pp": _round(delta_pp, 4),
        "achieved_fisher_p": _sig(p_value),
        "direction_preserved": bool(base["remaining_k"] / base["remaining_n"] > tier["remaining_k"] / tier["remaining_n"]),
    }


def _empty_threshold(threshold: float, max_removals: int) -> dict:
    return {
        "alpha": threshold,
        "reachable": False,
        "min_total_batches_removed": None,
        "baseline_batches_removed": None,
        "tier_batches_removed": None,
        "min_subsets_count": 0,
        "representative": None,
        "single_arm_min_batches_removed": {
            "baseline_only": None,
            "tier_only": None,
        },
        "guaranteed_significant_given_direction_preserved_under_fewer_batches": max_removals,
        "conclusion_invalidation_batches_removed": None,
        "guaranteed_conclusion_valid_under_fewer_batches": max_removals,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
) -> dict:
    """Build the deterministic ``eval-batch-fragility/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    loaded = bia.load_batches(results_path, evals_dir)
    batches = loaded["batches"]
    full = loaded["full_totals"]
    by_tier: dict[str, list[dict]] = {
        tier: [b for b in batches if b["tier"] == tier] for tier in ALL_TIERS
    }
    for tier, items in by_tier.items():
        if len(items) != N_BATCHES_PER_TIER:
            raise ValueError(f"{tier}: expected {N_BATCHES_PER_TIER} batches")
    if len(batches) != TOTAL_BATCHES:
        raise ValueError(f"expected {TOTAL_BATCHES} batches, got {len(batches)}")

    alpha_bonferroni = alpha / family_size
    p_cache: dict[tuple[int, int, int, int], float] = {}

    def fisher_cached(na: int, ka: int, nt: int, kt: int) -> float:
        key = (na, ka, nt, kt)
        if key not in p_cache:
            p_cache[key] = stats_new6.fisher(ka, na - ka, kt, nt - kt)
        return p_cache[key]

    comparisons: list[dict] = []
    for tier_name in TIERS:
        for metric, _ in METRICS:
            base_records = by_tier[BASELINE_TIER]
            tier_records = by_tier[tier_name]
            base_subsets = _subsets(base_records, metric)
            tier_subsets = _subsets(tier_records, metric)

            base_obs_k = int(full[BASELINE_TIER][metric])
            base_obs_n = int(full[BASELINE_TIER]["n"])
            tier_obs_k = int(full[tier_name][metric])
            tier_obs_n = int(full[tier_name]["n"])
            obs_p = fisher_cached(base_obs_n, base_obs_k, tier_obs_n, tier_obs_k)
            obs_delta = (tier_obs_k / tier_obs_n - base_obs_k / base_obs_n) * 100.0

            thresholds = {
                "raw_05": _empty_threshold(alpha, MAX_BATCHES_REMOVABLE),
                "bonferroni_05": _empty_threshold(
                    alpha_bonferroni, MAX_BATCHES_REMOVABLE
                ),
            }
            threshold_keys = {"raw_05": alpha, "bonferroni_05": alpha_bonferroni}
            for key, threshold in threshold_keys.items():
                thresholds[key]["alpha"] = _round(threshold, 12)
            max_p_preserved: dict | None = None
            max_p_preserved_value = -1.0
            direction_min_k: int | None = None
            direction_count = 0
            direction_rep: tuple[int, float, tuple[str, ...], tuple[str, ...], int, int] | None = None
            for base in base_subsets:
                for tier in tier_subsets:
                    na, ka = base["remaining_n"], base["remaining_k"]
                    nt, kt = tier["remaining_n"], tier["remaining_k"]
                    p_value = fisher_cached(na, ka, nt, kt)
                    direction_ok = ka / na > kt / nt
                    total_removed = base["batches_removed"] + tier["batches_removed"]
                    names_key = (base["removed"], tier["removed"])
                    if direction_ok:
                        if (
                            p_value > max_p_preserved_value
                            or (
                                p_value == max_p_preserved_value
                                and max_p_preserved is not None
                                and (
                                    total_removed,
                                    names_key,
                                )
                                < (
                                    max_p_preserved["batches_removed"],
                                    (
                                        tuple(max_p_preserved["removed_baseline_snapshots"]),
                                        tuple(max_p_preserved["removed_tier_snapshots"]),
                                    ),
                                )
                            )
                        ):
                            max_p_preserved_value = p_value
                            max_p_preserved = _table_record(
                                base,
                                tier,
                                p_value,
                                base["batches_removed"],
                                tier["batches_removed"],
                            )
                            max_p_preserved["batches_removed"] = total_removed
                        for tkey, threshold in threshold_keys.items():
                            if p_value < threshold:
                                continue
                            rec = thresholds[tkey]
                            cur = rec["min_total_batches_removed"]
                            if cur is None or total_removed < cur:
                                rec["min_total_batches_removed"] = total_removed
                                rec["baseline_batches_removed"] = base["batches_removed"]
                                rec["tier_batches_removed"] = tier["batches_removed"]
                                rec["min_subsets_count"] = 1
                                rec["representative"] = _table_record(
                                    base,
                                    tier,
                                    p_value,
                                    base["batches_removed"],
                                    tier["batches_removed"],
                                )
                            elif total_removed == cur:
                                rec["min_subsets_count"] += 1
                                rep = rec["representative"]
                                if rep is None or p_value < rep["achieved_fisher_p"] or (
                                    p_value == rep["achieved_fisher_p"]
                                    and names_key
                                    < (
                                        tuple(rep["removed_baseline_snapshots"]),
                                        tuple(rep["removed_tier_snapshots"]),
                                    )
                                ):
                                    rec["representative"] = _table_record(
                                        base,
                                        tier,
                                        p_value,
                                        base["batches_removed"],
                                        tier["batches_removed"],
                                    )
                            if (
                                tier["batches_removed"] == 0
                                and base["batches_removed"] > 0
                            ):
                                slots = rec["single_arm_min_batches_removed"]
                                if (
                                    slots["baseline_only"] is None
                                    or total_removed < slots["baseline_only"]
                                ):
                                    slots["baseline_only"] = total_removed
                            if (
                                base["batches_removed"] == 0
                                and tier["batches_removed"] > 0
                            ):
                                slots = rec["single_arm_min_batches_removed"]
                                if (
                                    slots["tier_only"] is None
                                    or total_removed < slots["tier_only"]
                                ):
                                    slots["tier_only"] = total_removed
                    else:
                        if direction_min_k is None or total_removed < direction_min_k:
                            direction_min_k = total_removed
                            direction_count = 1
                            direction_rep = (
                                total_removed,
                                p_value,
                                names_key[0],
                                names_key[1],
                                base["batches_removed"],
                                tier["batches_removed"],
                            )
                        elif total_removed == direction_min_k:
                            direction_count += 1
                            if direction_rep is None or (
                                p_value,
                                names_key,
                            ) < (
                                direction_rep[1],
                                (direction_rep[2], direction_rep[3]),
                            ):
                                direction_rep = (
                                    total_removed,
                                    p_value,
                                    names_key[0],
                                    names_key[1],
                                    base["batches_removed"],
                                    tier["batches_removed"],
                                )

            for tkey, threshold in threshold_keys.items():
                rec = thresholds[tkey]
                if rec["min_total_batches_removed"] is not None:
                    rec["reachable"] = True
                    rec["guaranteed_significant_given_direction_preserved_under_fewer_batches"] = (
                        rec["min_total_batches_removed"] - 1
                    )
                    invalidation = rec["min_total_batches_removed"]
                    if direction_min_k is not None:
                        invalidation = min(invalidation, direction_min_k)
                    rec["conclusion_invalidation_batches_removed"] = invalidation
                    rec["guaranteed_conclusion_valid_under_fewer_batches"] = (
                        invalidation - 1
                    )
                elif direction_min_k is not None:
                    rec["conclusion_invalidation_batches_removed"] = direction_min_k
                    rec["guaranteed_conclusion_valid_under_fewer_batches"] = (
                        direction_min_k - 1
                    )
                direction_record: dict = {
                "reachable": direction_min_k is not None,
                "min_total_batches_removed": direction_min_k,
                "min_subsets_count": direction_count if direction_min_k is not None else 0,
                "representative": None,
            }
            if direction_rep is not None:
                # Rebuild the full representative table for deterministic output.
                base_rep = next(
                    s
                    for s in base_subsets
                    if s["removed"] == direction_rep[2]
                )
                tier_rep = next(
                    s
                    for s in tier_subsets
                    if s["removed"] == direction_rep[3]
                )
                p_rep = fisher_cached(
                    base_rep["remaining_n"],
                    base_rep["remaining_k"],
                    tier_rep["remaining_n"],
                    tier_rep["remaining_k"],
                )
                direction_record["representative"] = _table_record(
                    base_rep,
                    tier_rep,
                    p_rep,
                    direction_rep[4],
                    direction_rep[5],
                )

            comparisons.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "reported": {
                        "baseline_count": base_obs_k,
                        "baseline_n": base_obs_n,
                        "tier_count": tier_obs_k,
                        "tier_n": tier_obs_n,
                        "delta_pp": _round(obs_delta, 4),
                        "fisher_p": _sig(obs_p),
                    },
                    "thresholds": thresholds,
                    "direction_failure": direction_record,
                    "closest_direction_preserving": max_p_preserved,
                }
            )

    raw_rows = [c for c in comparisons if c["thresholds"]["raw_05"]["reachable"]]
    bonf_rows = [
        c for c in comparisons if c["thresholds"]["bonferroni_05"]["reachable"]
    ]
    raw_unreachable = [
        c["comparison"] for c in comparisons if not c["thresholds"]["raw_05"]["reachable"]
    ]
    bonf_unreachable = [
        c["comparison"]
        for c in comparisons
        if not c["thresholds"]["bonferroni_05"]["reachable"]
    ]
    raw_vals = [c["thresholds"]["raw_05"]["min_total_batches_removed"] for c in raw_rows]
    bonf_vals = [
        c["thresholds"]["bonferroni_05"]["min_total_batches_removed"] for c in bonf_rows
    ]
    invalid_raw_vals = [
        c["thresholds"]["raw_05"]["conclusion_invalidation_batches_removed"]
        for c in comparisons
        if c["thresholds"]["raw_05"]["conclusion_invalidation_batches_removed"] is not None
    ]
    invalid_bonf_vals = [
        c["thresholds"]["bonferroni_05"]["conclusion_invalidation_batches_removed"]
        for c in comparisons
        if c["thresholds"]["bonferroni_05"]["conclusion_invalidation_batches_removed"]
        is not None
    ]
    raw_min_row = min(raw_rows, key=lambda c: c["thresholds"]["raw_05"]["min_total_batches_removed"])
    bonf_min_row = min(
        bonf_rows,
        key=lambda c: c["thresholds"]["bonferroni_05"]["min_total_batches_removed"],
    )
    raw_finite_max = max(raw_vals)
    bonf_finite_max = max(bonf_vals)
    dir_rows = [c for c in comparisons if c["direction_failure"]["reachable"]]
    dir_min_row = min(
        dir_rows, key=lambda c: c["direction_failure"]["min_total_batches_removed"]
    )
    closest_row = max(
        comparisons,
        key=lambda c: c["closest_direction_preserving"]["achieved_fisher_p"],
    )
    summary = {
        "comparisons": len(comparisons),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "n_batches_per_tier": N_BATCHES_PER_TIER,
        "total_batches": TOTAL_BATCHES,
        "max_batches_removable_keeping_both_arms_nonempty": MAX_BATCHES_REMOVABLE,
        "all_observed_significant_05": bool(all(c["reported"]["fisher_p"] < alpha for c in comparisons)),
        "all_observed_direction_preserved": bool(
            all(c["reported"]["delta_pp"] < 0 for c in comparisons)
        ),
        "significance_loss_reachable_05_count": len(raw_rows),
        "significance_loss_unreachable_05": raw_unreachable,
        "min_batches_to_lose_significance_05": raw_min_row["thresholds"]["raw_05"][
            "min_total_batches_removed"
        ],
        "min_batches_to_lose_significance_05_comparison": raw_min_row["comparison"],
        "max_finite_batches_to_lose_significance_05": raw_finite_max,
        "median_batches_to_lose_significance_05_among_reachable": statistics.median(
            raw_vals
        ),
        "significance_loss_reachable_bonferroni_count": len(bonf_rows),
        "significance_loss_unreachable_bonferroni": bonf_unreachable,
        "min_batches_to_lose_significance_bonferroni": bonf_min_row["thresholds"][
            "bonferroni_05"
        ]["min_total_batches_removed"],
        "min_batches_to_lose_significance_bonferroni_comparison": bonf_min_row[
            "comparison"
        ],
        "max_finite_batches_to_lose_significance_bonferroni": bonf_finite_max,
        "median_batches_to_lose_significance_bonferroni_among_reachable": statistics.median(
            bonf_vals
        ),
        "comparisons_invalidated_within_one_batch_05": sum(
            1
            for c in comparisons
            if c["thresholds"]["raw_05"]["conclusion_invalidation_batches_removed"]
            == 1
        ),
        "comparisons_invalidated_within_one_batch_bonferroni": sum(
            1
            for c in comparisons
            if c["thresholds"]["bonferroni_05"][
                "conclusion_invalidation_batches_removed"
            ]
            == 1
        ),
        "comparisons_robust_to_single_batch_removal_05": sum(
            1
            for c in comparisons
            if (
                c["thresholds"]["raw_05"]["conclusion_invalidation_batches_removed"]
                is None
                or c["thresholds"]["raw_05"]["conclusion_invalidation_batches_removed"]
                > 1
            )
        ),
        "comparisons_robust_to_single_batch_removal_bonferroni": sum(
            1
            for c in comparisons
            if (
                c["thresholds"]["bonferroni_05"][
                    "conclusion_invalidation_batches_removed"
                ]
                is None
                or c["thresholds"]["bonferroni_05"][
                    "conclusion_invalidation_batches_removed"
                ]
                > 1
            )
        ),
        "comparisons_conclusion_invalidated_05_count": len(invalid_raw_vals),
        "min_conclusion_invalidation_batches_05": min(invalid_raw_vals),
        "min_conclusion_invalidation_batches_05_comparison": raw_min_row["comparison"],
        "median_conclusion_invalidation_batches_05_among_reachable": statistics.median(
            invalid_raw_vals
        ),
        "comparisons_conclusion_invalidated_bonferroni_count": len(invalid_bonf_vals),
        "min_conclusion_invalidation_batches_bonferroni": min(invalid_bonf_vals),
        "min_conclusion_invalidation_batches_bonferroni_comparison": bonf_min_row[
            "comparison"
        ],
        "median_conclusion_invalidation_batches_bonferroni_among_reachable": statistics.median(
            invalid_bonf_vals
        ),
        "direction_failure_reachable_count": len(dir_rows),
        "min_batches_to_direction_failure": dir_min_row["direction_failure"][
            "min_total_batches_removed"
        ],
        "min_batches_to_direction_failure_comparison": dir_min_row["comparison"],
        "comparisons_where_direction_fails_before_significance_loss_05": sum(
            1
            for c in comparisons
            if c["thresholds"]["raw_05"]["reachable"]
            and c["direction_failure"]["reachable"]
            and c["direction_failure"]["min_total_batches_removed"]
            < c["thresholds"]["raw_05"]["min_total_batches_removed"]
        ),
        "comparisons_where_direction_fails_before_significance_loss_bonferroni": sum(
            1
            for c in comparisons
            if c["thresholds"]["bonferroni_05"]["reachable"]
            and c["direction_failure"]["reachable"]
            and c["direction_failure"]["min_total_batches_removed"]
            < c["thresholds"]["bonferroni_05"]["min_total_batches_removed"]
        ),
        "max_attainable_direction_preserving_p": closest_row[
            "closest_direction_preserving"
        ]["achieved_fisher_p"],
        "max_attainable_direction_preserving_p_comparison": closest_row["comparison"],
    }
    batches_by_tier = {
        tier: [
            {
                "snapshot": b["removed_snapshot"],
                "model_tag": b["model_tag"],
                "n": b["removed_n"],
                "attempt": b["removed_counts"]["attempt"],
                "read": b["removed_counts"]["read"],
                "chain": b["removed_counts"]["chain"],
            }
            for b in by_tier[tier]
        ]
        for tier in ALL_TIERS
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": loaded["results_sha256"],
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": [metric for metric, _ in METRICS],
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(alpha_bonferroni, 12),
        "n_batches_per_tier": N_BATCHES_PER_TIER,
        "total_batches": TOTAL_BATCHES,
        "max_batches_removable_keeping_both_arms_nonempty": MAX_BATCHES_REMOVABLE,
        "reference": (
            "exact enumeration over all non-empty remaining subsets of the six source "
            "snapshots in D0 and in the candidate tier (63 x 63 = 3,969 pairs per "
            "comparison), re-merging raw counts from the 30 snapshots and recomputing "
            "the one-sided Fisher exact test (D0 > tier); primary threshold alpha=0.05 "
            "and Bonferroni alpha/12=0.004166666667; significance-loss fragility "
            "requires direction D0 rate > tier rate to hold; single-arm thresholds, "
            "direction-failure batches, conclusion invalidation (significance loss OR "
            "direction failure), and the maximum attainable direction-preserving p "
            "are reported separately. Whole batches are deleted deterministically; "
            "no probability model for batch selection is assumed."
        ),
        "batches_by_tier": batches_by_tier,
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"batch-deletion fragility audit ({SCHEMA})",
        f"baseline={audit['baseline_tier']}  comparisons={len(audit['comparisons'])}  "
        f"batches/tier={audit['n_batches_per_tier']}  raw alpha={audit['alpha']}  "
        f"bonferroni alpha={audit['bonferroni_threshold']}",
        "comparison    raw:min(k; b+t; count; p)        bonf:min(k; b+t; count; p)       "
        "dir-fail  invalid(raw/bonf)  closest-p",
    ]
    for c in audit["comparisons"]:
        raw = c["thresholds"]["raw_05"]
        bonf = c["thresholds"]["bonferroni_05"]
        rep = raw["representative"]
        brep = bonf["representative"]
        raw_txt = (
            "NONE"
            if rep is None
            else f"{raw['min_total_batches_removed']} "
            f"({rep['baseline_batches_removed']}+{rep['tier_batches_removed']}; "
            f"{raw['min_subsets_count']}; {rep['achieved_fisher_p']:.4g})"
        )
        bonf_txt = (
            "NONE"
            if brep is None
            else f"{bonf['min_total_batches_removed']} "
            f"({brep['baseline_batches_removed']}+{brep['tier_batches_removed']}; "
            f"{bonf['min_subsets_count']}; {brep['achieved_fisher_p']:.4g})"
        )
        dir_txt = (
            "NONE"
            if not c["direction_failure"]["reachable"]
            else str(c["direction_failure"]["min_total_batches_removed"])
        )
        inv_raw = raw["conclusion_invalidation_batches_removed"]
        inv_bonf = bonf["conclusion_invalidation_batches_removed"]
        lines.append(
            f"{c['comparison']:<12} {raw_txt:<32} {bonf_txt:<32} {dir_txt:<9} "
            f"{str(inv_raw):<4}/{str(inv_bonf):<4}             "
            f"{c['closest_direction_preserving']['achieved_fisher_p']:.4g}"
        )
    sm = audit["summary"]
    lines.append(
        f"summary: min significance-loss batches raw={sm['min_batches_to_lose_significance_05']} "
        f"({sm['min_batches_to_lose_significance_05_comparison']}) / bonf="
        f"{sm['min_batches_to_lose_significance_bonferroni']} "
        f"({sm['min_batches_to_lose_significance_bonferroni_comparison']}); "
        f"reachable raw={sm['significance_loss_reachable_05_count']}/12 "
        f"bonf={sm['significance_loss_reachable_bonferroni_count']}/12; "
        f"direction failure reachable={sm['direction_failure_reachable_count']}/12 "
        f"min={sm['min_batches_to_direction_failure']} "
        f"({sm['min_batches_to_direction_failure_comparison']}); "
        f"max attainable direction-preserving p={sm['max_attainable_direction_preserving_p']} "
        f"({sm['max_attainable_direction_preserving_p_comparison']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact batch-deletion fragility audit of the 12 main-grid comparisons."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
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
            args.evals_dir,
            alpha=args.alpha,
            family_size=args.family_size,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"batch_fragility_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"batch_fragility_audit: missing {args.out}; run "
            "python scripts/batch_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"batch_fragility_audit: drift detected in {args.out}; run "
            "python scripts/batch_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())