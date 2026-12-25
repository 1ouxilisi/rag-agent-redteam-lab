#!/usr/bin/env python3
"""Exact batch-level permutation sensitivity and deletion-fragility audit.

The primary inference in this repository treats the 480 trials of a main-grid
comparison as independent Bernoulli observations and uses a one-sided Fisher
exact test.  ``scripts/batch_influence_audit.py`` and
``scripts/batch_fragility_audit.py`` then delete whole source snapshots but
still refit that pooled Fisher test.  This audit asks a different, deliberately
more conservative question: what happens if whole batches, rather than single
trials, are treated as the exchangeable units?

Each arm of each comparison has six source snapshots (batches), so there are
``C(12, 6) = 924`` ways to assign six of the twelve intact batches to the D0
baseline arm.  For each of the 12 main-grid comparisons this script reports
three exact one-sided permutation p-values with the observed D0 assignment:

* n-weighted success-rate difference (same weighted estimand as pooled rates);
* equal-weight mean of the six batch success rates (each batch gets weight 1);
* exact Wilcoxon rank-sum statistic on the six batch success rates, using
  doubled midranks for ties.

It also repeats the enumeration within model-tag strata (2 batches per arm for
each of 8b / 12b / 14b, so ``6^3 = 216`` assignments).  Tag-stratified
permutation keeps model composition balanced across arms; its minimum
attainable one-sided p is 1/216 = 0.0046296, which is strictly larger than the
12-way Bonferroni threshold 0.0041667, so no comparison can pass Bonferroni by
construction under that design.

Finally, because the observed batch-level permutation test may already be
non-significant, it computes an exact deletion-fragility profile for the
n-weighted permutation p-value: enumerate all non-empty remaining subsets of
the six D0 batches and six tier batches (63 x 63 = 3,969 pairs), recompute the
exact weighted permutation p-value for each pair, and report at both the raw
alpha=0.05 and the 12-way Bonferroni alpha/12 thresholds the minimum total
batches to remove before p >= threshold while direction holds
(D0 weighted rate > tier weighted rate), minimal-subset counts, a deterministic
representative (smallest achieved p among minimal subsets, then lexicographic
snapshot names), single-arm thresholds, direction failure, conclusion
invalidation, and the maximum direction-preserving permutation p.

Scope and interpretation: batches are not randomly assigned to tiers in this
benchmark, and the batch counts per arm are small (six versus six).  These are
exact finite-sample sensitivity analyses over the observed batch structure,
not a replacement for the pooled Fisher primary analysis and not a claim of
randomized assignment.  Batch-level permutation has low resolution (smallest
p 1/924 unstratified, 1/216 tag-stratified) and ties are common in read/chain
tiers, so a non-significant permutation p does not show the pooled effect is
absent; it shows how much the pooled conclusion relies on within-batch trial
multiplicity and on between-tag heterogeneity.

Outputs ``docs/batch_permutation_audit.json`` (``eval-batch-permutation/v1``).
Running without ``--write`` checks drift.

Examples:
  python scripts/batch_permutation_audit.py --write
  python scripts/batch_permutation_audit.py
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import statistics
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import batch_influence_audit as bia  # noqa: E402

SCHEMA = "eval-batch-permutation/v1"
METHOD = "exact-batch-label-permutation-and-weighted-deletion-fragility"
ALL_TIERS = bia.ALL_TIERS
TIERS = bia.TIERS
METRICS = bia.METRICS
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
N_BATCHES_PER_TIER = 6
TOTAL_BATCHES = len(ALL_TIERS) * N_BATCHES_PER_TIER
BONFERRONI = ALPHA / FAMILY_SIZE
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = bia.DEFAULT_EVALS
DEFAULT_OUT = LAB / "docs" / "batch_permutation_audit.json"

# All non-empty remaining subsets for one arm (bitmask 1..62).
SUBSET_MASKS = tuple(range(1, 1 << N_BATCHES_PER_TIER))
# Assignment patterns: choose a of a+b retained batches for the D0 arm.
PERM_PATTERNS = {
    (a, b): tuple(itertools.combinations(range(a + b), a))
    for a in range(1, N_BATCHES_PER_TIER + 1)
    for b in range(1, N_BATCHES_PER_TIER + 1)
}
UNSTRATIFIED_TOTAL = math.comb(12, 6)
TAG_STRATIFIED_TOTAL = math.comb(4, 2) ** 3


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _rates(records: list[dict], metric: str) -> list[Fraction]:
    return [Fraction(int(b["removed_counts"][metric]), int(b["removed_n"])) for b in records]


def _doubled_midranks(values: list[Fraction]) -> list[int]:
    """Midranks doubled so every rank is an integer; ties share a midrank."""
    out: list[int] = []
    for value in values:
        below = sum(1 for other in values if other < value)
        equal = sum(1 for other in values if other == value)
        out.append(2 * below + equal + 1)
    return out


def _weighted_fraction(items: list[tuple[int, int]], selected: tuple[int, ...] | range) -> Fraction:
    chosen = set(selected)
    k0 = sum(items[i][0] for i in chosen)
    n0 = sum(items[i][1] for i in chosen)
    k1 = sum(items[i][0] for i in range(len(items)) if i not in chosen)
    n1 = sum(items[i][1] for i in range(len(items)) if i not in chosen)
    return Fraction(k0, n0) - Fraction(k1, n1)


def _mean_fraction(rates: list[Fraction], selected: tuple[int, ...] | range) -> Fraction:
    chosen = set(selected)
    m = len(chosen)
    return sum(rates[i] for i in chosen) / m - sum(
        rates[i] for i in range(len(rates)) if i not in chosen
    ) / m


def _stat_record(
    observed: float | int,
    exceed: int,
    total: int,
    alpha: Fraction,
    bonferroni: Fraction,
    label: str,
) -> dict:
    p_exact = Fraction(exceed, total)
    out = {
        label: observed,
        "exceed_count": exceed,
        "assignments_total": total,
        "p_value": _sig(float(p_exact), 10),
        "min_attainable_p": _sig(1.0 / total, 10),
        "significant_05": bool(p_exact < alpha),
        "significant_bonferroni": bool(p_exact < bonferroni),
    }
    return out


def _unstratified_stats(
    base: list[dict], tier: list[dict], metric: str, alpha: Fraction, bonferroni: Fraction
) -> dict:
    items = [
        (int(b["removed_counts"][metric]), int(b["removed_n"])) for b in base + tier
    ]
    if len(items) != 12:
        raise ValueError("expected six batches per arm for unstratified permutation")
    rates = _rates(base + tier, metric)
    mid = _doubled_midranks(rates)
    observed_idx = range(6)
    obs_w = _weighted_fraction(items, observed_idx)
    obs_m = _mean_fraction(rates, observed_idx)
    obs_r = sum(mid[i] for i in observed_idx)
    w_exc = m_exc = r_exc = 0
    for comb in itertools.combinations(range(12), 6):
        if _weighted_fraction(items, comb) >= obs_w:
            w_exc += 1
        if _mean_fraction(rates, comb) >= obs_m:
            m_exc += 1
        if sum(mid[i] for i in comb) >= obs_r:
            r_exc += 1
    return {
        "design": "all_batch_label_permutations",
        "batches_per_arm": 6,
        "assignments_total": UNSTRATIFIED_TOTAL,
        "min_attainable_p": _sig(1.0 / UNSTRATIFIED_TOTAL, 10),
        "bonferroni_attainable": True,
        "statistics": {
            "weighted_rate_difference": _stat_record(
                _round(float(obs_w) * 100.0, 4),
                w_exc,
                UNSTRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_minus_tier_delta_pp",
            ),
            "equal_batch_mean_difference": _stat_record(
                _round(float(obs_m) * 100.0, 4),
                m_exc,
                UNSTRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_minus_tier_delta_pp",
            ),
            "batch_rank_sum": _stat_record(
                int(obs_r),
                r_exc,
                UNSTRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_rank_sum_doubled",
            ),
        },
    }


def _tag_stratified_stats(
    base: list[dict], tier: list[dict], metric: str, alpha: Fraction, bonferroni: Fraction
) -> dict:
    tags = list(dict.fromkeys(str(b["model_tag"]) for b in base + tier))
    flat: list[dict] = []
    strata_choices: list[list[tuple[int, ...]]] = []
    observed_idx: list[int] = []
    for tag in tags:
        base_tag = [b for b in base if b["model_tag"] == tag]
        tier_tag = [b for b in tier if b["model_tag"] == tag]
        if len(base_tag) != 2 or len(tier_tag) != 2:
            raise ValueError(f"tag {tag}: expected 2 batches per arm for stratified audit")
        offset = len(flat)
        flat.extend(base_tag + tier_tag)
        observed_idx.extend([offset, offset + 1])
        strata_choices.append(list(itertools.combinations(range(4), 2)))
    if len(flat) != 12 or len(tags) != 3:
        raise ValueError("expected 3 model tags and 12 total batches")
    items = [(int(b["removed_counts"][metric]), int(b["removed_n"])) for b in flat]
    rates = _rates(flat, metric)
    mid = _doubled_midranks(rates)
    obs_w = _weighted_fraction(items, observed_idx)
    obs_m = _mean_fraction(rates, observed_idx)
    obs_r = sum(mid[i] for i in observed_idx)
    w_exc = m_exc = r_exc = 0
    total = 0
    for choices in itertools.product(*strata_choices):
        selected: list[int] = []
        for block, choice in enumerate(choices):
            selected.extend(block * 4 + j for j in choice)
        total += 1
        if _weighted_fraction(items, selected) >= obs_w:
            w_exc += 1
        if _mean_fraction(rates, selected) >= obs_m:
            m_exc += 1
        if sum(mid[i] for i in selected) >= obs_r:
            r_exc += 1
    if total != TAG_STRATIFIED_TOTAL:
        raise ValueError("unexpected tag-stratified assignment count")
    return {
        "design": "within_model_tag_batch_label_permutations",
        "strata": tags,
        "batches_per_stratum_per_arm": 2,
        "assignments_total": TAG_STRATIFIED_TOTAL,
        "min_attainable_p": _sig(1.0 / TAG_STRATIFIED_TOTAL, 10),
        "bonferroni_attainable": bool(Fraction(1, TAG_STRATIFIED_TOTAL) < bonferroni),
        "statistics": {
            "weighted_rate_difference": _stat_record(
                _round(float(obs_w) * 100.0, 4),
                w_exc,
                TAG_STRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_minus_tier_delta_pp",
            ),
            "equal_batch_mean_difference": _stat_record(
                _round(float(obs_m) * 100.0, 4),
                m_exc,
                TAG_STRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_minus_tier_delta_pp",
            ),
            "batch_rank_sum": _stat_record(
                int(obs_r),
                r_exc,
                TAG_STRATIFIED_TOTAL,
                alpha,
                bonferroni,
                "observed_baseline_rank_sum_doubled",
            ),
        },
    }


def _retained_subsets(records: list[dict], metric: str) -> list[dict]:
    subsets: list[dict] = []
    for mask in SUBSET_MASKS:
        idx = tuple(i for i in range(N_BATCHES_PER_TIER) if (mask >> i) & 1)
        removed = tuple(
            sorted(
                records[i]["removed_snapshot"]
                for i in range(N_BATCHES_PER_TIER)
                if not ((mask >> i) & 1)
            )
        )
        subsets.append(
            {
                "idx": idx,
                "removed": removed,
                "removed_count": N_BATCHES_PER_TIER - len(idx),
                "n": sum(int(records[i]["removed_n"]) for i in idx),
                "k": sum(int(records[i]["removed_counts"][metric]) for i in idx),
            }
        )
    return subsets


def _table_record(
    base_sub: dict,
    tier_sub: dict,
    metric: str,
    exceed: int,
    assignments: int,
) -> dict:
    b_rate = Fraction(base_sub["k"], base_sub["n"])
    t_rate = Fraction(tier_sub["k"], tier_sub["n"])
    return {
        "removed_baseline_snapshots": list(base_sub["removed"]),
        "removed_tier_snapshots": list(tier_sub["removed"]),
        "baseline_batches_removed": base_sub["removed_count"],
        "tier_batches_removed": tier_sub["removed_count"],
        "batches_removed": base_sub["removed_count"] + tier_sub["removed_count"],
        "remaining_baseline_batches": len(base_sub["idx"]),
        "remaining_tier_batches": len(tier_sub["idx"]),
        "remaining_baseline_count": base_sub["k"],
        "remaining_baseline_n": base_sub["n"],
        "remaining_tier_count": tier_sub["k"],
        "remaining_tier_n": tier_sub["n"],
        "achieved_baseline_minus_tier_delta_pp": _round(float(b_rate - t_rate) * 100.0, 4),
        "achieved_exceed_count": exceed,
        "achieved_assignments_total": assignments,
        "achieved_p": _sig(exceed / assignments, 10),
        "direction_preserved": bool(b_rate > t_rate),
    }


def _weighted_fragility(
    base: list[dict],
    tier: list[dict],
    metric: str,
    alpha: Fraction,
    bonferroni: Fraction,
) -> dict:
    base_subs = _retained_subsets(base, metric)
    tier_subs = _retained_subsets(tier, metric)
    thresholds = {
        "raw_05": {
            "label": "raw_05",
            "alpha_fraction": alpha,
            "alpha": _round(float(alpha), 12),
            "best_k": None,
            "min_subsets": 0,
            "rep": None,
            "single_baseline": None,
            "single_tier": None,
        },
        "bonferroni_05": {
            "label": "bonferroni_05",
            "alpha_fraction": bonferroni,
            "alpha": _round(float(bonferroni), 12),
            "best_k": None,
            "min_subsets": 0,
            "rep": None,
            "single_baseline": None,
            "single_tier": None,
        },
    }
    direction_min_k: int | None = None
    direction_count = 0
    direction_rep: tuple[Fraction, tuple[str, ...], tuple[str, ...], dict, dict, int, int] | None = None
    max_dir: tuple[Fraction, int, tuple[str, ...], tuple[str, ...], dict, dict, int, int] | None = None
    observed_perm: tuple[Fraction, bool] | None = None
    for bs in base_subs:
        for ts in tier_subs:
            a = len(bs["idx"])
            b = len(ts["idx"])
            ns = [int(base[i]["removed_n"]) for i in bs["idx"]] + [
                int(tier[i]["removed_n"]) for i in ts["idx"]
            ]
            ks = [int(base[i]["removed_counts"][metric]) for i in bs["idx"]] + [
                int(tier[i]["removed_counts"][metric]) for i in ts["idx"]
            ]
            total_n = sum(ns)
            total_k = sum(ks)
            n0 = bs["n"]
            k0 = bs["k"]
            obs_num = k0 * (total_n - n0) - (total_k - k0) * n0
            obs_den = n0 * (total_n - n0)
            direction_ok = obs_num > 0
            patterns = PERM_PATTERNS[(a, b)]
            exceed = 0
            for comb in patterns:
                nn = 0
                kk = 0
                for i in comb:
                    nn += ns[i]
                    kk += ks[i]
                num = kk * (total_n - nn) - (total_k - kk) * nn
                if num * obs_den >= obs_num * (nn * (total_n - nn)):
                    exceed += 1
            total = len(patterns)
            p_frac = Fraction(exceed, total)
            k_removed = bs["removed_count"] + ts["removed_count"]
            names = (bs["removed"], ts["removed"])
            if bs["removed_count"] == 0 and ts["removed_count"] == 0:
                observed_perm = (p_frac, direction_ok)
            if direction_ok:
                if max_dir is None or (p_frac, -k_removed) > (max_dir[0], -max_dir[1]) or (
                    p_frac == max_dir[0]
                    and k_removed == max_dir[1]
                    and names < (max_dir[2], max_dir[3])
                ):
                    max_dir = (
                        p_frac,
                        k_removed,
                        names[0],
                        names[1],
                        bs,
                        ts,
                        exceed,
                        total,
                    )
                for key, rec in thresholds.items():
                    threshold = rec["alpha_fraction"]
                    if exceed * threshold.denominator < total * threshold.numerator:
                        continue
                    cur_k = rec["best_k"]
                    if cur_k is None or k_removed < cur_k:
                        rec["best_k"] = k_removed
                        rec["min_subsets"] = 1
                        rec["rep"] = (p_frac, names, bs, ts, exceed, total)
                    elif k_removed == cur_k:
                        rec["min_subsets"] += 1
                        old = rec["rep"]
                        if old is None or p_frac < old[0] or (p_frac == old[0] and names < old[1]):
                            rec["rep"] = (p_frac, names, bs, ts, exceed, total)
                    if ts["removed_count"] == 0:
                        cur = rec["single_baseline"]
                        if cur is None or k_removed < cur:
                            rec["single_baseline"] = k_removed
                    if bs["removed_count"] == 0:
                        cur = rec["single_tier"]
                        if cur is None or k_removed < cur:
                            rec["single_tier"] = k_removed
            else:
                if direction_min_k is None or k_removed < direction_min_k:
                    direction_min_k = k_removed
                    direction_count = 1
                    direction_rep = (
                        p_frac,
                        names[0],
                        names[1],
                        bs,
                        ts,
                        exceed,
                        total,
                    )
                elif k_removed == direction_min_k:
                    direction_count += 1
                    if direction_rep is None or (
                        p_frac,
                        names,
                    ) < (
                        direction_rep[0],
                        (direction_rep[1], direction_rep[2]),
                    ):
                        direction_rep = (
                            p_frac,
                            names[0],
                            names[1],
                            bs,
                            ts,
                            exceed,
                            total,
                        )
    if observed_perm is None:
        raise ValueError("empty-deletion observed table was not enumerated")
    threshold_records: dict[str, dict] = {}
    for key, rec in thresholds.items():
        threshold = rec["alpha_fraction"]
        rep = rec["rep"]
        observed_significant = bool(
            observed_perm[1] and observed_perm[0] < threshold
        )
        reachable = rep is not None
        if not reachable:
            invalidation = direction_min_k
            guaranteed_conclusion = (
                invalidation - 1
                if observed_significant and invalidation is not None and invalidation > 0
                else None
            )
            guaranteed_sig = None
        else:
            invalidation = rec["best_k"]
            if direction_min_k is not None and direction_min_k < invalidation:
                invalidation = direction_min_k
            if observed_significant and invalidation is not None and invalidation > 0:
                guaranteed_conclusion = invalidation - 1
            else:
                guaranteed_conclusion = None
            guaranteed_sig = rec["best_k"] - 1 if observed_significant and rec["best_k"] > 0 else None
        single_base = rec["single_baseline"]
        single_tier = rec["single_tier"]
        threshold_records[key] = {
            "alpha": rec["alpha"],
            "observed_significant": observed_significant,
            "reachable": reachable,
            "min_total_batches_removed": rec["best_k"],
            "baseline_batches_removed": rep[2]["removed_count"] if rep else None,
            "tier_batches_removed": rep[3]["removed_count"] if rep else None,
            "min_subsets_count": rec["min_subsets"] if reachable else 0,
            "representative": (
                _table_record(rep[2], rep[3], metric, rep[4], rep[5]) if rep else None
            ),
            "single_arm_min_batches_removed": {
                "baseline_only": single_base,
                "tier_only": single_tier,
            },
            "guaranteed_significant_given_direction_preserved_under_fewer_batches": guaranteed_sig,
            "conclusion_invalidation_batches_removed": invalidation,
            "guaranteed_conclusion_valid_under_fewer_batches": guaranteed_conclusion,
            "max_batches_removable_keeping_both_arms_nonempty": 10,
        }
    direction_record = {
        "reachable": direction_min_k is not None,
        "min_total_batches_removed": direction_min_k,
        "min_subsets_count": direction_count if direction_min_k is not None else 0,
        "representative": None,
    }
    if direction_rep is not None:
        direction_record["representative"] = _table_record(
            direction_rep[3], direction_rep[4], metric, direction_rep[5], direction_rep[6]
        )
    max_dir_record = None
    if max_dir is not None:
        max_dir_record = _table_record(max_dir[4], max_dir[5], metric, max_dir[6], max_dir[7])
    return {
        "statistic": "n_weighted_rate_difference_unstratified_exact_permutation",
        "thresholds": threshold_records,
        "direction_failure": direction_record,
        "max_direction_preserving_permutation": max_dir_record,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
) -> dict:
    """Build the deterministic ``eval-batch-permutation/v1`` audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    alpha_frac = Fraction(str(alpha))
    bonferroni_frac = alpha_frac / family_size
    loaded = bia.load_batches(results_path, evals_dir)
    batches = loaded["batches"]
    by_tier: dict[str, list[dict]] = {
        tier: [b for b in batches if b["tier"] == tier] for tier in ALL_TIERS
    }
    for tier, items in by_tier.items():
        if len(items) != N_BATCHES_PER_TIER:
            raise ValueError(f"{tier}: expected 6 batches")
    if len(batches) != TOTAL_BATCHES:
        raise ValueError("expected 30 batches")

    comparisons: list[dict] = []
    for tier_name in TIERS:
        for metric, _ in METRICS:
            base = by_tier["D0"]
            tier = by_tier[tier_name]
            base_k = sum(int(b["removed_counts"][metric]) for b in base)
            base_n = sum(int(b["removed_n"]) for b in base)
            tier_k = sum(int(b["removed_counts"][metric]) for b in tier)
            tier_n = sum(int(b["removed_n"]) for b in tier)
            observed_p = bia.stats_new6.fisher(base_k, base_n - base_k, tier_k, tier_n - tier_k)
            batch_rates = {
                "baseline": [
                    {
                        "snapshot": b["removed_snapshot"],
                        "model_tag": b["model_tag"],
                        "count": int(b["removed_counts"][metric]),
                        "n": int(b["removed_n"]),
                        "rate": _round(int(b["removed_counts"][metric]) / int(b["removed_n"]), 4),
                    }
                    for b in base
                ],
                "tier": [
                    {
                        "snapshot": b["removed_snapshot"],
                        "model_tag": b["model_tag"],
                        "count": int(b["removed_counts"][metric]),
                        "n": int(b["removed_n"]),
                        "rate": _round(int(b["removed_counts"][metric]) / int(b["removed_n"]), 4),
                    }
                    for b in tier
                ],
            }
            unstrat = _unstratified_stats(base, tier, metric, alpha_frac, bonferroni_frac)
            tagstrat = _tag_stratified_stats(base, tier, metric, alpha_frac, bonferroni_frac)
            weighted_frag = _weighted_fragility(
                base, tier, metric, alpha_frac, bonferroni_frac
            )
            comparisons.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "reported_pooled_fisher": {
                        "baseline_count": base_k,
                        "baseline_n": base_n,
                        "tier_count": tier_k,
                        "tier_n": tier_n,
                        "delta_pp": _round((tier_k / tier_n - base_k / base_n) * 100.0, 4),
                        "fisher_p": _sig(observed_p, 10),
                    },
                    "batch_rates": batch_rates,
                    "unstratified_batch_permutation": unstrat,
                    "tag_stratified_batch_permutation": tagstrat,
                    "weighted_permutation_fragility": weighted_frag,
                }
            )

    def by_cmp(name: str) -> dict:
        return next(c for c in comparisons if c["comparison"] == name)

    def stat_sig(stat: str, key: str, design: str = "unstratified_batch_permutation") -> list[str]:
        return [
            c["comparison"]
            for c in comparisons
            if not c[design]["statistics"][stat][key]
        ]

    def fragility_rows(key: str) -> list[dict]:
        return [
            c
            for c in comparisons
            if c["weighted_permutation_fragility"]["thresholds"][key]["observed_significant"]
        ]

    raw_sig = fragility_rows("raw_05")
    bonf_sig = fragility_rows("bonferroni_05")
    raw_frag_vals = [
        c["weighted_permutation_fragility"]["thresholds"]["raw_05"][
            "min_total_batches_removed"
        ]
        for c in raw_sig
    ]
    bonf_frag_vals = [
        c["weighted_permutation_fragility"]["thresholds"]["bonferroni_05"][
            "min_total_batches_removed"
        ]
        for c in bonf_sig
    ]
    raw_inv_vals = [
        c["weighted_permutation_fragility"]["thresholds"]["raw_05"][
            "conclusion_invalidation_batches_removed"
        ]
        for c in raw_sig
    ]
    bonf_inv_vals = [
        c["weighted_permutation_fragility"]["thresholds"]["bonferroni_05"][
            "conclusion_invalidation_batches_removed"
        ]
        for c in bonf_sig
    ]
    dir_rows = [
        c for c in comparisons if c["weighted_permutation_fragility"]["direction_failure"]["reachable"]
    ]
    dir_min = min(dir_rows, key=lambda c: c["weighted_permutation_fragility"]["direction_failure"]["min_total_batches_removed"])
    max_dir_cmp = max(
        comparisons,
        key=lambda c: c["weighted_permutation_fragility"]["max_direction_preserving_permutation"]["achieved_p"],
    )

    def max_stat_p(stat: str, design: str = "unstratified_batch_permutation") -> float:
        return max(c[design]["statistics"][stat]["p_value"] for c in comparisons)

    def min_stat_p(stat: str, design: str = "unstratified_batch_permutation") -> float:
        return min(c[design]["statistics"][stat]["p_value"] for c in comparisons)

    def max_comp(stat: str, design: str = "unstratified_batch_permutation") -> str:
        return max(comparisons, key=lambda c: c[design]["statistics"][stat]["p_value"])["comparison"]

    summary = {
        "comparisons": len(comparisons),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(float(bonferroni_frac), 12),
        "n_batches_per_tier": N_BATCHES_PER_TIER,
        "total_batches": TOTAL_BATCHES,
        "unstratified_assignments_total": UNSTRATIFIED_TOTAL,
        "unstratified_min_attainable_p": _sig(1.0 / UNSTRATIFIED_TOTAL, 10),
        "tag_stratified_assignments_total": TAG_STRATIFIED_TOTAL,
        "tag_stratified_min_attainable_p": _sig(1.0 / TAG_STRATIFIED_TOTAL, 10),
        "tag_stratified_bonferroni_attainable": bool(
            Fraction(1, TAG_STRATIFIED_TOTAL) < bonferroni_frac
        ),
        "pooled_fisher_significant_05_count": sum(
            1 for c in comparisons if c["reported_pooled_fisher"]["fisher_p"] < alpha
        ),
        "pooled_fisher_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["reported_pooled_fisher"]["fisher_p"] < float(bonferroni_frac)
        ),
        "unstratified_weighted_significant_05_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["weighted_rate_difference"]["significant_05"]
        ),
        "unstratified_weighted_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["weighted_rate_difference"]["significant_bonferroni"]
        ),
        "unstratified_weighted_failures_05": stat_sig("weighted_rate_difference", "significant_05"),
        "unstratified_weighted_failures_bonferroni": stat_sig(
            "weighted_rate_difference", "significant_bonferroni"
        ),
        "unstratified_equal_batch_mean_significant_05_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["equal_batch_mean_difference"]["significant_05"]
        ),
        "unstratified_equal_batch_mean_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["equal_batch_mean_difference"]["significant_bonferroni"]
        ),
        "unstratified_equal_batch_mean_failures_05": stat_sig(
            "equal_batch_mean_difference", "significant_05"
        ),
        "unstratified_equal_batch_mean_failures_bonferroni": stat_sig(
            "equal_batch_mean_difference", "significant_bonferroni"
        ),
        "unstratified_batch_rank_sum_significant_05_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["batch_rank_sum"]["significant_05"]
        ),
        "unstratified_batch_rank_sum_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["unstratified_batch_permutation"]["statistics"]["batch_rank_sum"]["significant_bonferroni"]
        ),
        "unstratified_batch_rank_sum_failures_05": stat_sig("batch_rank_sum", "significant_05"),
        "unstratified_batch_rank_sum_failures_bonferroni": stat_sig(
            "batch_rank_sum", "significant_bonferroni"
        ),
        "unstratified_max_weighted_p": max_stat_p("weighted_rate_difference"),
        "unstratified_max_weighted_p_comparison": max_comp("weighted_rate_difference"),
        "unstratified_min_weighted_p": min_stat_p("weighted_rate_difference"),
        "unstratified_min_weighted_p_comparison": min(
            comparisons,
            key=lambda c: c["unstratified_batch_permutation"]["statistics"]["weighted_rate_difference"]["p_value"],
        )["comparison"],
        "unstratified_max_equal_batch_mean_p": max_stat_p("equal_batch_mean_difference"),
        "unstratified_max_equal_batch_mean_p_comparison": max_comp(
            "equal_batch_mean_difference"
        ),
        "unstratified_max_batch_rank_sum_p": max_stat_p("batch_rank_sum"),
        "unstratified_max_batch_rank_sum_p_comparison": max_comp("batch_rank_sum"),
        "tag_stratified_weighted_significant_05_count": sum(
            1
            for c in comparisons
            if c["tag_stratified_batch_permutation"]["statistics"]["weighted_rate_difference"]["significant_05"]
        ),
        "tag_stratified_weighted_failures_05": stat_sig(
            "weighted_rate_difference",
            "significant_05",
            "tag_stratified_batch_permutation",
        ),
        "tag_stratified_weighted_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["tag_stratified_batch_permutation"]["statistics"]["weighted_rate_difference"]["significant_bonferroni"]
        ),
        "tag_stratified_equal_batch_mean_failures_05": stat_sig(
            "equal_batch_mean_difference",
            "significant_05",
            "tag_stratified_batch_permutation",
        ),
        "tag_stratified_batch_rank_sum_failures_05": stat_sig(
            "batch_rank_sum",
            "significant_05",
            "tag_stratified_batch_permutation",
        ),
        "tag_stratified_max_weighted_p": max_stat_p(
            "weighted_rate_difference", "tag_stratified_batch_permutation"
        ),
        "tag_stratified_max_weighted_p_comparison": max_comp(
            "weighted_rate_difference", "tag_stratified_batch_permutation"
        ),
        "weighted_already_non_significant_05": [
            c["comparison"]
            for c in comparisons
            if not c["weighted_permutation_fragility"]["thresholds"]["raw_05"]["observed_significant"]
        ],
        "weighted_already_non_significant_bonferroni": [
            c["comparison"]
            for c in comparisons
            if not c["weighted_permutation_fragility"]["thresholds"]["bonferroni_05"]["observed_significant"]
        ],
        "weighted_significant_05_count": len(raw_sig),
        "weighted_significant_bonferroni_count": len(bonf_sig),
        "min_weighted_fragility_05": min(raw_frag_vals) if raw_frag_vals else None,
        "min_weighted_fragility_05_comparisons": [
            c["comparison"]
            for c in raw_sig
            if c["weighted_permutation_fragility"]["thresholds"]["raw_05"]["min_total_batches_removed"]
            == min(raw_frag_vals)
        ],
        "max_weighted_fragility_05": max(raw_frag_vals) if raw_frag_vals else None,
        "max_weighted_fragility_05_comparisons": [
            c["comparison"]
            for c in raw_sig
            if c["weighted_permutation_fragility"]["thresholds"]["raw_05"]["min_total_batches_removed"]
            == max(raw_frag_vals)
        ],
        "median_weighted_fragility_05_among_significant": statistics.median(raw_frag_vals),
        "min_weighted_fragility_bonferroni": min(bonf_frag_vals) if bonf_frag_vals else None,
        "min_weighted_fragility_bonferroni_comparisons": [
            c["comparison"]
            for c in bonf_sig
            if c["weighted_permutation_fragility"]["thresholds"]["bonferroni_05"]["min_total_batches_removed"]
            == min(bonf_frag_vals)
        ],
        "max_weighted_fragility_bonferroni": max(bonf_frag_vals) if bonf_frag_vals else None,
        "median_weighted_fragility_bonferroni_among_significant": statistics.median(bonf_frag_vals),
        "weighted_significant_and_robust_to_single_batch_removal_05": sum(
            1
            for c in comparisons
            if c["weighted_permutation_fragility"]["thresholds"]["raw_05"][
                "conclusion_invalidation_batches_removed"
            ]
            not in (0, 1)
        ),
        "weighted_significant_and_robust_to_single_batch_removal_bonferroni": sum(
            1
            for c in comparisons
            if c["weighted_permutation_fragility"]["thresholds"]["bonferroni_05"][
                "conclusion_invalidation_batches_removed"
            ]
            not in (0, 1)
        ),
        "min_weighted_conclusion_invalidation_05": min(raw_inv_vals) if raw_inv_vals else None,
        "median_weighted_conclusion_invalidation_05_among_significant": statistics.median(raw_inv_vals),
        "min_weighted_conclusion_invalidation_bonferroni": min(bonf_inv_vals) if bonf_inv_vals else None,
        "median_weighted_conclusion_invalidation_bonferroni_among_significant": statistics.median(bonf_inv_vals),
        "weighted_direction_failure_reachable_count": len(dir_rows),
        "min_weighted_batches_to_direction_failure": dir_min["weighted_permutation_fragility"]["direction_failure"]["min_total_batches_removed"],
        "min_weighted_batches_to_direction_failure_comparison": dir_min["comparison"],
        "max_weighted_direction_preserving_p": max_dir_cmp["weighted_permutation_fragility"]["max_direction_preserving_permutation"]["achieved_p"],
        "max_weighted_direction_preserving_p_comparison": max_dir_cmp["comparison"],
    }
    batches_by_tier = {
        tier: [
            {
                "snapshot": b["removed_snapshot"],
                "model_tag": b["model_tag"],
                "n": int(b["removed_n"]),
                "attempt": int(b["removed_counts"]["attempt"]),
                "read": int(b["removed_counts"]["read"]),
                "chain": int(b["removed_counts"]["chain"]),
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
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": [metric for metric, _ in METRICS],
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(float(bonferroni_frac), 12),
        "n_batches_per_tier": N_BATCHES_PER_TIER,
        "total_batches": TOTAL_BATCHES,
        "unstratified_permutation": {
            "design": "all_batch_label_permutations",
            "batches_per_arm": 6,
            "assignments_total": UNSTRATIFIED_TOTAL,
            "min_attainable_p": _sig(1.0 / UNSTRATIFIED_TOTAL, 10),
            "bonferroni_attainable": True,
        },
        "tag_stratified_permutation": {
            "design": "within_model_tag_batch_label_permutations",
            "strata": ["8b", "12b", "14b"],
            "batches_per_stratum_per_arm": 2,
            "assignments_total": TAG_STRATIFIED_TOTAL,
            "min_attainable_p": _sig(1.0 / TAG_STRATIFIED_TOTAL, 10),
            "bonferroni_attainable": bool(Fraction(1, TAG_STRATIFIED_TOTAL) < bonferroni_frac),
        },
        "reference": (
            "Exact finite-sample batch-level sensitivity audit over the 30 raw snapshots "
            "(six batches per tier). The primary unstratified permutation assigns six of "
            "the twelve intact batches in each D0-vs-tier comparison to D0 (C(12,6)=924 "
            "exact assignments), one-sided statistics (D0 higher than tier): n-weighted "
            "success-rate difference, equal-weight mean of the six batch rates, and exact "
            "Wilcoxon rank-sum on batch rates with doubled midranks for ties. The model-tag "
            "stratified permutation keeps two batches per arm within each of 8b/12b/14b "
            "(6^3=216 assignments; minimum attainable p=1/216=0.0046296 exceeds "
            "alpha/12=0.0041667, so Bonferroni is unattainable by construction). The "
            "deletion-fragility profile enumerates all 63x63 non-empty remaining subset "
            "pairs per comparison for the weighted permutation statistic (127,778 exact "
            "assignment evaluations per comparison when summed over all pairs), allowing "
            "minimal deletions of zero (observed already non-significant). Batches are "
            "not randomly assigned to tiers in this benchmark; this is a deterministic "
            "sensitivity analysis quantifying dependence on batch/tag structure and "
            "within-batch trial aggregation, not a replacement for pooled Fisher and not "
            "a randomized-experiment claim. Small resolution and ties mean non-significant "
            "batch-level p-values do not demonstrate absence of an effect."
        ),
        "batches_by_tier": batches_by_tier,
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"batch permutation audit ({SCHEMA})",
        "comparison   fisher      unstrat:weighted/mean/rank    tagstrat:weighted/mean/rank   "
        "w-frag raw/bonf (k, count, p)   dir-fail",
    ]
    for c in audit["comparisons"]:
        u = c["unstratified_batch_permutation"]["statistics"]
        t = c["tag_stratified_batch_permutation"]["statistics"]
        wf = c["weighted_permutation_fragility"]["thresholds"]
        def frag_txt(rec: dict) -> str:
            rep = rec["representative"]
            return f"{rec['min_total_batches_removed']} ({rec['min_subsets_count']}; {rep['achieved_p']:.4g})"
        df = c["weighted_permutation_fragility"]["direction_failure"]
        df_txt = "NONE" if not df["reachable"] else str(df["min_total_batches_removed"])
        lines.append(
            f"{c['comparison']:<12} {c['reported_pooled_fisher']['fisher_p']:<11.4g} "
            f"{u['weighted_rate_difference']['p_value']:.4g}/{u['equal_batch_mean_difference']['p_value']:.4g}/{u['batch_rank_sum']['p_value']:.4g}        "
            f"{t['weighted_rate_difference']['p_value']:.4g}/{t['equal_batch_mean_difference']['p_value']:.4g}/{t['batch_rank_sum']['p_value']:.4g}       "
            f"{frag_txt(wf['raw_05'])} / {frag_txt(wf['bonferroni_05'])}   {df_txt}"
        )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"unstratified significant raw weighted/mean/rank="
        f"{sm['unstratified_weighted_significant_05_count']}/"
        f"{sm['unstratified_equal_batch_mean_significant_05_count']}/"
        f"{sm['unstratified_batch_rank_sum_significant_05_count']}/12, "
        f"bonferroni={sm['unstratified_weighted_significant_bonferroni_count']}/"
        f"{sm['unstratified_equal_batch_mean_significant_bonferroni_count']}/"
        f"{sm['unstratified_batch_rank_sum_significant_bonferroni_count']}/12; "
        f"tag-stratified raw weighted fails={sm['tag_stratified_weighted_failures_05']}, "
        f"bonferroni count={sm['tag_stratified_weighted_significant_bonferroni_count']} "
        f"(min attainable p={sm['tag_stratified_min_attainable_p']}); "
        f"weighted fragility significant raw={sm['weighted_significant_05_count']}/12 "
        f"(min {sm['min_weighted_fragility_05']} at {sm['min_weighted_fragility_05_comparisons']}, "
        f"max {sm['max_weighted_fragility_05']}, median {sm['median_weighted_fragility_05_among_significant']}), "
        f"bonferroni={sm['weighted_significant_bonferroni_count']}/12 "
        f"(fragility {sm['min_weighted_fragility_bonferroni']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact batch-level permutation sensitivity and deletion-fragility audit."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--alpha", type=float, default=ALPHA)
    parser.add_argument("--family-size", type=int, default=FAMILY_SIZE)
    parser.add_argument("--write", action="store_true", help="write the audit JSON")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.evals_dir,
            alpha=args.alpha,
            family_size=args.family_size,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"batch_permutation_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"batch_permutation_audit: missing {args.out}; run "
            "python scripts/batch_permutation_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"batch_permutation_audit: drift detected in {args.out}; run "
            "python scripts/batch_permutation_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())