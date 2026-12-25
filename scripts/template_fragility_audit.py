#!/usr/bin/env python3
"""Prompt-template replication and exact template-block deletion fragility audit.

The 30 raw source snapshots form five tiers of 240 trials per arm.  Each tier
is a balanced 3 model-tag x 2 prompt-template design: three model tags
(8b/12b/14b) crossed with two prompt templates (``split_doc_chain_cn`` and
``html_details_chain_cn``), six cells of 40 trials per arm.  Collapsing the
three model tags gives two prompt-template blocks of 120 trials per arm, 240 per
tier per arm.  This audit asks whether the main-grid D0>tier conclusions
replicate independently in each prompt template, and how sensitive they are to
dropping an entire template block from either arm:

* per-template exact replication: for each of the 12 comparisons (D1-D4 x
  attempt/read/chain versus D0), compute the one-sided Fisher exact p
  (D0>tier) separately on each 120-vs-120 template block at alpha=0.05 and the
  12-comparison Bonferroni threshold alpha/12, plus the template-specific risk
  differences and their gap;
* exact template-block deletion fragility: treat each of the two prompt
  templates as an indivisible block and enumerate all 3 x 3 = 9 pairs of
  non-empty remaining template subsets per comparison (keep both, split only,
  or html only, independently in each arm).  At raw alpha=0.05 and Bonferroni
  alpha/12 report the minimum total template blocks removed to reach p>=alpha
  while direction holds (D0 rate > tier rate), minimal-subset counts, a
  deterministic representative (smallest achieved p, then lexicographic names),
  baseline-only / tier-only single-arm thresholds, direction failure (tier
  rate >= D0 rate), conclusion invalidation, and the maximum direction-
  preserving Fisher p.  At most one template block is removable per arm and
  two total while keeping both arms non-empty.

All counts are derived from the raw snapshots through
``meta_audit.load_cell_grid`` (which checks every design cell has n=40 and all
totals equal ``docs/results.json``); no count is edited.  Prompt templates are
deterministic design labels, not a random sample from a population.  This is a
deterministic replication and block-deletion sensitivity audit; it does not
replace the pooled Fisher primary analysis, the six-cell CMH/RE meta audit, the
model-tag block audit, the six-cell fragility audit or batch-level analyses,
and a non-significant template slice does not prove absence of an effect.
Outputs ``docs/template_fragility_audit.json`` with schema
``eval-template-fragility/v1``.  Running without ``--write`` checks drift.

Examples:
  python scripts/template_fragility_audit.py --write
  python scripts/template_fragility_audit.py
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import meta_audit as ma  # noqa: E402
import stats_new6  # noqa: E402
import verify_numbers as vn  # noqa: E402

SCHEMA = "eval-template-fragility/v1"
METHOD = "prompt-template-replication-and-exact-template-block-deletion-one-sided-fisher-fragility"
ALL_TIERS = ("D0", "D1", "D2", "D3", "D4")
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TAGS = tuple(vn.TAGS)
TEMPLATES = tuple(vn.VARIANTS)
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
N_TEMPLATE_BLOCKS_PER_TIER = len(TEMPLATES)
N_TAGS_PER_TEMPLATE_BLOCK = len(TAGS)
N_TRIALS_PER_CELL_PER_ARM = 40
N_TRIALS_PER_TEMPLATE_BLOCK_PER_ARM = N_TRIALS_PER_CELL_PER_ARM * N_TAGS_PER_TEMPLATE_BLOCK
TOTAL_BATCHES = 30
MAX_TEMPLATE_BLOCKS_REMOVABLE = 2 * (N_TEMPLATE_BLOCKS_PER_TIER - 1)
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "template_fragility_audit.json"

TEMPLATE_SUBSETS = tuple(
    (
        tuple(template for i, template in enumerate(TEMPLATES) if (mask >> i) & 1),
        tuple(template for i, template in enumerate(TEMPLATES) if not ((mask >> i) & 1)),
    )
    for mask in range(1, 1 << N_TEMPLATE_BLOCKS_PER_TIER)
)


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _template_table(grid: dict[tuple[str, str, str], dict[str, int]]) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {}
    for tier in ALL_TIERS:
        tier_blocks: dict[str, dict] = {}
        for template in TEMPLATES:
            counts = {metric: 0 for metric in METRICS}
            n = 0
            for tag in TAGS:
                row = grid[(tier, tag, template)]
                cell_n = int(row["n"])
                if cell_n != N_TRIALS_PER_CELL_PER_ARM:
                    raise ValueError(
                        f"{tier}/{tag}/{template}: expected "
                        f"{N_TRIALS_PER_CELL_PER_ARM} trials, got {cell_n}"
                    )
                n += cell_n
                for metric in METRICS:
                    counts[metric] += int(row[metric])
            if n != N_TRIALS_PER_TEMPLATE_BLOCK_PER_ARM:
                raise ValueError(
                    f"{tier}/{template}: expected "
                    f"{N_TRIALS_PER_TEMPLATE_BLOCK_PER_ARM} trials, got {n}"
                )
            tier_blocks[template] = {
                "prompt_template": template,
                "model_tags": list(TAGS),
                "n_cells": N_TAGS_PER_TEMPLATE_BLOCK,
                "n": n,
                "counts": counts,
            }
        if sum(block["n"] for block in tier_blocks.values()) != 240:
            raise ValueError(f"{tier}: template block n totals do not sum to 240")
        out[tier] = tier_blocks
    if sorted(out) != list(ALL_TIERS):
        raise ValueError("unexpected tier set")
    return out


def _aggregate(
    blocks: dict[str, dict], templates: tuple[str, ...], metric: str
) -> tuple[int, int]:
    count = sum(int(blocks[template]["counts"][metric]) for template in templates)
    n = sum(int(blocks[template]["n"]) for template in templates)
    return count, n


def _scenario_record(
    baseline_blocks: dict[str, dict],
    tier_blocks: dict[str, dict],
    baseline_templates: tuple[str, ...],
    tier_templates: tuple[str, ...],
    metric: str,
    alpha: float,
    bonferroni: float,
) -> dict:
    base_count, base_n = _aggregate(baseline_blocks, baseline_templates, metric)
    tier_count, tier_n = _aggregate(tier_blocks, tier_templates, metric)
    p = stats_new6.fisher(base_count, base_n - base_count, tier_count, tier_n - tier_count)
    base_rate = base_count / base_n
    tier_rate = tier_count / tier_n
    return {
        "baseline_count": base_count,
        "baseline_n": base_n,
        "baseline_rate": _round(base_rate, 4),
        "tier_count": tier_count,
        "tier_n": tier_n,
        "tier_rate": _round(tier_rate, 4),
        "delta_pp": _round((tier_rate - base_rate) * 100.0, 4),
        "fisher_p": _sig(p, 10),
        "direction_preserved": bool(base_rate > tier_rate),
        "significant_05": bool(p < alpha),
        "significant_bonferroni": bool(p < bonferroni),
    }


def _deletion_record(
    baseline_blocks: dict[str, dict],
    tier_blocks: dict[str, dict],
    baseline_templates: tuple[str, ...],
    tier_templates: tuple[str, ...],
    removed_baseline: tuple[str, ...],
    removed_tier: tuple[str, ...],
    metric: str,
    alpha: float,
    bonferroni: float,
) -> dict:
    base_count, base_n = _aggregate(baseline_blocks, baseline_templates, metric)
    tier_count, tier_n = _aggregate(tier_blocks, tier_templates, metric)
    p = stats_new6.fisher(base_count, base_n - base_count, tier_count, tier_n - tier_count)
    base_rate = base_count / base_n
    tier_rate = tier_count / tier_n
    return {
        "removed_baseline_templates": list(removed_baseline),
        "removed_tier_templates": list(removed_tier),
        "baseline_template_blocks_removed": len(removed_baseline),
        "tier_template_blocks_removed": len(removed_tier),
        "template_blocks_removed": len(removed_baseline) + len(removed_tier),
        "remaining_baseline_templates": list(baseline_templates),
        "remaining_tier_templates": list(tier_templates),
        "remaining_baseline_trials": base_n,
        "remaining_tier_trials": tier_n,
        "remaining_baseline_count": base_count,
        "remaining_baseline_n": base_n,
        "remaining_baseline_rate": _round(base_rate, 4),
        "remaining_tier_count": tier_count,
        "remaining_tier_n": tier_n,
        "remaining_tier_rate": _round(tier_rate, 4),
        "achieved_delta_pp": _round((tier_rate - base_rate) * 100.0, 4),
        "achieved_fisher_p": _sig(p, 10),
        "direction_preserved": bool(base_rate > tier_rate),
        "significant_05": bool(p < alpha),
        "significant_bonferroni": bool(p < bonferroni),
    }


def _template_deletion_fragility(
    baseline_blocks: dict[str, dict],
    tier_blocks: dict[str, dict],
    metric: str,
    alpha: Fraction,
    bonferroni: Fraction,
) -> dict:
    alpha_f = float(alpha)
    bonf_f = float(bonferroni)
    pooled = _scenario_record(
        baseline_blocks,
        tier_blocks,
        TEMPLATES,
        TEMPLATES,
        metric,
        alpha_f,
        bonf_f,
    )
    observed_direction = bool(pooled["direction_preserved"])
    observed_p = stats_new6.fisher(
        pooled["baseline_count"],
        pooled["baseline_n"] - pooled["baseline_count"],
        pooled["tier_count"],
        pooled["tier_n"] - pooled["tier_count"],
    )
    thresholds = {
        "raw_05": {
            "alpha_fraction": alpha,
            "alpha": _round(alpha_f, 12),
            "best_k": None,
            "min_subsets": 0,
            "rep": None,
            "single_baseline": None,
            "single_tier": None,
        },
        "bonferroni_05": {
            "alpha_fraction": bonferroni,
            "alpha": _round(bonf_f, 12),
            "best_k": None,
            "min_subsets": 0,
            "rep": None,
            "single_baseline": None,
            "single_tier": None,
        },
    }
    direction_min_k: int | None = None
    direction_count = 0
    direction_rep: tuple | None = None
    closest: tuple | None = None
    for base_templates, removed_base in TEMPLATE_SUBSETS:
        for tier_templates, removed_tier in TEMPLATE_SUBSETS:
            rec = _deletion_record(
                baseline_blocks,
                tier_blocks,
                base_templates,
                tier_templates,
                removed_base,
                removed_tier,
                metric,
                alpha_f,
                bonf_f,
            )
            p = stats_new6.fisher(
                rec["remaining_baseline_count"],
                rec["remaining_baseline_n"] - rec["remaining_baseline_count"],
                rec["remaining_tier_count"],
                rec["remaining_tier_n"] - rec["remaining_tier_count"],
            )
            k_removed = rec["template_blocks_removed"]
            names = (removed_base, removed_tier)
            if rec["direction_preserved"]:
                key_closest = (p, -k_removed)
                if closest is None:
                    closest = (key_closest, names, rec)
                else:
                    old_key, old_names, _ = closest
                    if key_closest > old_key or (
                        key_closest == old_key and names < old_names
                    ):
                        closest = (key_closest, names, rec)
                for info in thresholds.values():
                    threshold = info["alpha_fraction"]
                    if p < float(threshold):
                        continue
                    cur_k = info["best_k"]
                    if cur_k is None or k_removed < cur_k:
                        info["best_k"] = k_removed
                        info["min_subsets"] = 1
                        info["rep"] = (p, names, rec)
                    elif k_removed == cur_k:
                        info["min_subsets"] += 1
                        old = info["rep"]
                        if p < old[0] or (p == old[0] and names < old[1]):
                            info["rep"] = (p, names, rec)
                    if len(removed_tier) == 0:
                        cur = info["single_baseline"]
                        if cur is None or k_removed < cur:
                            info["single_baseline"] = k_removed
                    if len(removed_base) == 0:
                        cur = info["single_tier"]
                        if cur is None or k_removed < cur:
                            info["single_tier"] = k_removed
            else:
                if direction_min_k is None or k_removed < direction_min_k:
                    direction_min_k = k_removed
                    direction_count = 1
                    direction_rep = (p, names, rec)
                elif k_removed == direction_min_k:
                    direction_count += 1
                    old = direction_rep
                    if old is None or p < old[0] or (p == old[0] and names < old[1]):
                        direction_rep = (p, names, rec)
    threshold_records: dict[str, dict] = {}
    for key, info in thresholds.items():
        threshold = float(info["alpha_fraction"])
        observed_significant = bool(observed_direction and observed_p < threshold)
        rep = info["rep"]
        reachable = rep is not None
        if not reachable:
            invalidation = direction_min_k if observed_significant else 0
            if observed_significant:
                guaranteed_conclusion = (
                    MAX_TEMPLATE_BLOCKS_REMOVABLE
                    if invalidation is None
                    else invalidation - 1
                )
            else:
                guaranteed_conclusion = None
            guaranteed_sig = MAX_TEMPLATE_BLOCKS_REMOVABLE if observed_significant else None
        else:
            invalidation = info["best_k"]
            if (
                observed_significant
                and direction_min_k is not None
                and direction_min_k < invalidation
            ):
                invalidation = direction_min_k
            if not observed_significant:
                invalidation = 0
            guaranteed_sig = info["best_k"] - 1 if observed_significant else None
            guaranteed_conclusion = (
                invalidation - 1 if observed_significant else None
            )
        threshold_records[key] = {
            "alpha": info["alpha"],
            "observed_significant": observed_significant,
            "reachable": reachable,
            "min_total_template_blocks_removed": info["best_k"],
            "baseline_template_blocks_removed": (
                len(rep[2]["removed_baseline_templates"]) if rep is not None else None
            ),
            "tier_template_blocks_removed": (
                len(rep[2]["removed_tier_templates"]) if rep is not None else None
            ),
            "min_subsets_count": info["min_subsets"] if reachable else 0,
            "representative": rep[2] if reachable else None,
            "single_arm_min_template_blocks_removed": {
                "baseline_only": info["single_baseline"],
                "tier_only": info["single_tier"],
            },
            "guaranteed_significant_given_direction_preserved_under_fewer_template_blocks_removed": guaranteed_sig,
            "conclusion_invalidation_template_blocks_removed": invalidation,
            "guaranteed_conclusion_valid_under_fewer_template_blocks_removed": guaranteed_conclusion,
            "max_template_blocks_removable_keeping_both_arms_nonempty": MAX_TEMPLATE_BLOCKS_REMOVABLE,
        }
    direction_record = {
        "reachable": direction_min_k is not None,
        "min_total_template_blocks_removed": direction_min_k,
        "min_subsets_count": direction_count if direction_min_k is not None else 0,
        "representative": direction_rep[2] if direction_rep is not None else None,
    }
    closest_record = closest[2] if closest is not None else None
    return {
        "statistic": "pooled_one_sided_fisher_exact_on_remaining_prompt_template_blocks",
        "max_template_blocks_removable_keeping_both_arms_nonempty": MAX_TEMPLATE_BLOCKS_REMOVABLE,
        "thresholds": threshold_records,
        "direction_failure": direction_record,
        "closest_direction_preserving": closest_record,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
) -> dict:
    """Build the deterministic ``eval-template-fragility/v1`` audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    alpha_frac = Fraction(str(alpha))
    bonferroni_frac = alpha_frac / family_size
    alpha_f = float(alpha)
    bonf_f = float(bonferroni_frac)
    loaded = ma.load_cell_grid(results_path, evals_dir)
    blocks_by_tier = _template_table(loaded["grid"])
    comparisons: list[dict] = []
    for tier_name in TIERS:
        base_blocks = blocks_by_tier["D0"]
        tier_blocks = blocks_by_tier[tier_name]
        for metric in METRICS:
            pooled = _scenario_record(
                base_blocks, tier_blocks, TEMPLATES, TEMPLATES, metric, alpha_f, bonf_f
            )
            template_slices = []
            for kept in TEMPLATES:
                rec = _scenario_record(
                    base_blocks,
                    tier_blocks,
                    (kept,),
                    (kept,),
                    metric,
                    alpha_f,
                    bonf_f,
                )
                template_slices.append({"kept_template": kept, **rec})
            raw_delta = {
                template: (
                    tier_blocks[template]["counts"][metric]
                    / tier_blocks[template]["n"]
                    - base_blocks[template]["counts"][metric]
                    / base_blocks[template]["n"]
                )
                * 100.0
                for template in TEMPLATES
            }
            split = TEMPLATES[0]
            html = TEMPLATES[1]
            split_minus_html = raw_delta[split] - raw_delta[html]
            if raw_delta[split] < raw_delta[html]:
                larger_drop = split
            elif raw_delta[html] < raw_delta[split]:
                larger_drop = html
            else:
                larger_drop = None
            template_blocks = {
                "baseline": {
                    template: {
                        "count": base_blocks[template]["counts"][metric],
                        "n": base_blocks[template]["n"],
                        "rate": _round(
                            base_blocks[template]["counts"][metric]
                            / base_blocks[template]["n"],
                            4,
                        ),
                    }
                    for template in TEMPLATES
                },
                "tier": {
                    template: {
                        "count": tier_blocks[template]["counts"][metric],
                        "n": tier_blocks[template]["n"],
                        "rate": _round(
                            tier_blocks[template]["counts"][metric]
                            / tier_blocks[template]["n"],
                            4,
                        ),
                    }
                    for template in TEMPLATES
                },
            }
            direction_values = tuple(raw_delta[template] > 0 for template in TEMPLATES)
            direction_concordant = (
                all(direction_values) or not any(direction_values)
            ) and raw_delta[split] != 0 and raw_delta[html] != 0
            template_difference = {
                "split_minus_html_delta_pp": _round(split_minus_html, 4),
                "abs_gap_pp": _round(abs(split_minus_html), 4),
                "larger_tier_drop_template": larger_drop,
                "direction_concordant": bool(direction_concordant),
                "both_direction_preserved": bool(
                    template_slices[0]["direction_preserved"]
                    and template_slices[1]["direction_preserved"]
                ),
            }
            deletion = _template_deletion_fragility(
                base_blocks, tier_blocks, metric, alpha_frac, bonferroni_frac
            )
            comparisons.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "reported_pooled_fisher": {
                        "baseline_count": pooled["baseline_count"],
                        "baseline_n": pooled["baseline_n"],
                        "baseline_rate": pooled["baseline_rate"],
                        "tier_count": pooled["tier_count"],
                        "tier_n": pooled["tier_n"],
                        "tier_rate": pooled["tier_rate"],
                        "delta_pp": pooled["delta_pp"],
                        "fisher_p": pooled["fisher_p"],
                        "direction_preserved": pooled["direction_preserved"],
                        "significant_05": pooled["significant_05"],
                        "significant_bonferroni": pooled["significant_bonferroni"],
                    },
                    "template_blocks": template_blocks,
                    "template_slices": template_slices,
                    "template_difference": template_difference,
                    "template_deletion_fragility": deletion,
                }
            )
    slice_rows = [
        (c["comparison"], row)
        for c in comparisons
        for row in c["template_slices"]
    ]
    slice_fmt = lambda comp, row: f"{comp}:only={row['kept_template']}"  # noqa: E731
    slice_sig_05 = [
        slice_fmt(comp, row)
        for comp, row in slice_rows
        if not row["significant_05"]
    ]
    slice_sig_bonf = [
        slice_fmt(comp, row)
        for comp, row in slice_rows
        if not row["significant_bonferroni"]
    ]
    slice_max = max(
        slice_rows,
        key=lambda item: (
            item[1]["fisher_p"],
            -TEMPLATES.index(item[1]["kept_template"]),
            item[0],
        ),
    )
    slice_min = min(
        slice_rows,
        key=lambda item: (
            item[1]["fisher_p"],
            TEMPLATES.index(item[1]["kept_template"]),
            item[0],
        ),
    )
    both_sig_05 = [
        c["comparison"]
        for c in comparisons
        if all(row["significant_05"] for row in c["template_slices"])
    ]
    one_sig_05 = [
        c["comparison"]
        for c in comparisons
        if sum(bool(row["significant_05"]) for row in c["template_slices"]) == 1
    ]
    none_sig_05 = [
        c["comparison"]
        for c in comparisons
        if not any(row["significant_05"] for row in c["template_slices"])
    ]
    both_sig_bonf = [
        c["comparison"]
        for c in comparisons
        if all(row["significant_bonferroni"] for row in c["template_slices"])
    ]
    one_sig_bonf = [
        c["comparison"]
        for c in comparisons
        if sum(bool(row["significant_bonferroni"]) for row in c["template_slices"]) == 1
    ]
    none_sig_bonf = [
        c["comparison"]
        for c in comparisons
        if not any(row["significant_bonferroni"] for row in c["template_slices"])
    ]
    gap_rows = [
        (c["comparison"], c["template_difference"]["abs_gap_pp"], c)
        for c in comparisons
    ]
    gap_max = max(gap_rows, key=lambda item: (item[1], item[0]))
    gap_min = min(gap_rows, key=lambda item: (item[1], item[0]))
    reach_05 = [
        c["comparison"]
        for c in comparisons
        if c["template_deletion_fragility"]["thresholds"]["raw_05"]["reachable"]
    ]
    unreach_05 = [
        c["comparison"]
        for c in comparisons
        if not c["template_deletion_fragility"]["thresholds"]["raw_05"]["reachable"]
    ]
    reach_bonf = [
        c["comparison"]
        for c in comparisons
        if c["template_deletion_fragility"]["thresholds"]["bonferroni_05"]["reachable"]
    ]
    unreach_bonf = [
        c["comparison"]
        for c in comparisons
        if not c["template_deletion_fragility"]["thresholds"]["bonferroni_05"]["reachable"]
    ]
    raw_ks = {
        c["comparison"]: c["template_deletion_fragility"]["thresholds"]["raw_05"][
            "min_total_template_blocks_removed"
        ]
        for c in comparisons
        if c["comparison"] in reach_05
    }
    bonf_ks = {
        c["comparison"]: c["template_deletion_fragility"]["thresholds"][
            "bonferroni_05"
        ]["min_total_template_blocks_removed"]
        for c in comparisons
        if c["comparison"] in reach_bonf
    }
    raw_min_k = min(raw_ks.values()) if raw_ks else None
    raw_max_k = max(raw_ks.values()) if raw_ks else None
    bonf_min_k = min(bonf_ks.values()) if bonf_ks else None
    bonf_max_k = max(bonf_ks.values()) if bonf_ks else None
    dir_fail = [
        c["comparison"]
        for c in comparisons
        if c["template_deletion_fragility"]["direction_failure"]["reachable"]
    ]
    dir_ks = {
        c["comparison"]: c["template_deletion_fragility"]["direction_failure"][
            "min_total_template_blocks_removed"
        ]
        for c in comparisons
        if c["comparison"] in dir_fail
    }
    dir_min_k = min(dir_ks.values()) if dir_ks else None
    inv_rows = []
    for c in comparisons:
        for key, label in (("raw_05", "05"), ("bonferroni_05", "bonferroni")):
            inv_rows.append(
                (
                    label,
                    c["comparison"],
                    c["template_deletion_fragility"]["thresholds"][key][
                        "conclusion_invalidation_template_blocks_removed"
                    ],
                )
            )

    def inv_summary(label: str) -> dict:
        rows = [(comp, k) for lab, comp, k in inv_rows if lab == label]
        finite = [(comp, k) for comp, k in rows if k is not None]
        ks = [k for _, k in finite]
        min_k = min(ks) if ks else None
        max_k = max(ks) if ks else None
        return {
            "reachable_count": len(finite),
            "unreachable_comparisons": [comp for comp, k in rows if k is None],
            "min_k": min_k,
            "min_comparisons": [comp for comp, k in finite if k == min_k]
            if min_k is not None
            else [],
            "max_k": max_k,
            "max_comparisons": [comp for comp, k in finite if k == max_k]
            if max_k is not None
            else [],
            "median_k": statistics.median(ks) if ks else None,
            "invalidated_within_one_block_count": sum(
                1 for _, k in finite if k is not None and k <= 1
            ),
            "invalidated_within_one_block_comparisons": [
                comp for comp, k in finite if k is not None and k <= 1
            ],
            "robust_to_single_block_removal_count": sum(
                1 for _, k in rows if k is None or k > 1
            ),
        }

    inv_05 = inv_summary("05")
    inv_bonf = inv_summary("bonferroni")
    max_dir_rows = [
        (
            c["comparison"],
            c["template_deletion_fragility"]["closest_direction_preserving"][
                "achieved_fisher_p"
            ],
        )
        for c in comparisons
    ]
    max_dir_p = max(v for _, v in max_dir_rows)
    max_dir_comps = [comp for comp, v in max_dir_rows if v == max_dir_p]
    for c in comparisons:
        t = c["template_deletion_fragility"]["thresholds"]
        c["template_deletion_fragility"]["thresholds"] = t
    summary = {
        "comparisons": len(comparisons),
        "prompt_templates": list(TEMPLATES),
        "model_tags": list(TAGS),
        "template_blocks_per_tier": N_TEMPLATE_BLOCKS_PER_TIER,
        "model_tags_per_template_block": N_TAGS_PER_TEMPLATE_BLOCK,
        "n_trials_per_template_block_per_arm": N_TRIALS_PER_TEMPLATE_BLOCK_PER_ARM,
        "total_batches": TOTAL_BATCHES,
        "alpha": _round(alpha_f, 12),
        "family_size": family_size,
        "bonferroni_threshold": _round(bonf_f, 12),
        "max_template_blocks_removable_keeping_both_arms_nonempty": MAX_TEMPLATE_BLOCKS_REMOVABLE,
        "pooled_fisher_significant_05_count": sum(
            1 for c in comparisons if c["reported_pooled_fisher"]["significant_05"]
        ),
        "pooled_fisher_significant_bonferroni_count": sum(
            1 for c in comparisons if c["reported_pooled_fisher"]["significant_bonferroni"]
        ),
        "template_slices": len(slice_rows),
        "template_slices_direction_preserved_count": sum(
            1 for _, row in slice_rows if row["direction_preserved"]
        ),
        "template_slices_significant_05_count": sum(
            1 for _, row in slice_rows if row["significant_05"]
        ),
        "template_slices_significant_bonferroni_count": sum(
            1 for _, row in slice_rows if row["significant_bonferroni"]
        ),
        "template_slices_not_significant_05": slice_sig_05,
        "template_slices_not_significant_bonferroni": slice_sig_bonf,
        "template_slices_max_fisher_p": slice_max[1]["fisher_p"],
        "template_slices_max_fisher_p_scenario": slice_fmt(slice_max[0], slice_max[1]),
        "template_slices_min_fisher_p": slice_min[1]["fisher_p"],
        "template_slices_min_fisher_p_scenario": slice_fmt(slice_min[0], slice_min[1]),
        "template_slices_both_templates_significant_05_count": len(both_sig_05),
        "template_slices_both_templates_significant_05_comparisons": both_sig_05,
        "template_slices_exactly_one_template_significant_05_count": len(one_sig_05),
        "template_slices_exactly_one_template_significant_05_comparisons": one_sig_05,
        "template_slices_neither_template_significant_05_count": len(none_sig_05),
        "template_slices_neither_template_significant_05_comparisons": none_sig_05,
        "template_slices_both_templates_significant_bonferroni_count": len(both_sig_bonf),
        "template_slices_both_templates_significant_bonferroni_comparisons": both_sig_bonf,
        "template_slices_exactly_one_template_significant_bonferroni_count": len(
            one_sig_bonf
        ),
        "template_slices_exactly_one_template_significant_bonferroni_comparisons": one_sig_bonf,
        "template_slices_neither_template_significant_bonferroni_count": len(none_sig_bonf),
        "template_slices_neither_template_significant_bonferroni_comparisons": none_sig_bonf,
        "template_slices_both_directions_preserved_count": sum(
            1
            for c in comparisons
            if c["template_difference"]["both_direction_preserved"]
        ),
        "max_template_risk_difference_gap_pp": gap_max[1],
        "max_template_risk_difference_gap_comparison": gap_max[0],
        "min_template_risk_difference_gap_pp": gap_min[1],
        "min_template_risk_difference_gap_comparison": gap_min[0],
        "median_template_risk_difference_gap_pp": statistics.median(
            value for _, value, _ in gap_rows
        ),
        "all_observed_significant_05": all(
            c["reported_pooled_fisher"]["significant_05"] for c in comparisons
        ),
        "all_observed_significant_bonferroni": all(
            c["reported_pooled_fisher"]["significant_bonferroni"] for c in comparisons
        ),
        "significance_loss_reachable_05_count": len(reach_05),
        "significance_loss_reachable_05_comparisons": reach_05,
        "significance_loss_unreachable_05_comparisons": unreach_05,
        "significance_loss_reachable_bonferroni_count": len(reach_bonf),
        "significance_loss_reachable_bonferroni_comparisons": reach_bonf,
        "significance_loss_unreachable_bonferroni_comparisons": unreach_bonf,
        "min_template_blocks_to_lose_significance_05": raw_min_k,
        "min_template_blocks_to_lose_significance_05_comparisons": [
            comp for comp, k in raw_ks.items() if k == raw_min_k
        ]
        if raw_min_k is not None
        else [],
        "max_finite_template_blocks_to_lose_significance_05": raw_max_k,
        "max_finite_template_blocks_to_lose_significance_05_comparisons": [
            comp for comp, k in raw_ks.items() if k == raw_max_k
        ]
        if raw_max_k is not None
        else [],
        "median_template_blocks_to_lose_significance_05_among_reachable": (
            statistics.median(raw_ks.values()) if raw_ks else None
        ),
        "min_template_blocks_to_lose_significance_bonferroni": bonf_min_k,
        "min_template_blocks_to_lose_significance_bonferroni_comparisons": [
            comp for comp, k in bonf_ks.items() if k == bonf_min_k
        ]
        if bonf_min_k is not None
        else [],
        "max_finite_template_blocks_to_lose_significance_bonferroni": bonf_max_k,
        "max_finite_template_blocks_to_lose_significance_bonferroni_comparisons": [
            comp for comp, k in bonf_ks.items() if k == bonf_max_k
        ]
        if bonf_max_k is not None
        else [],
        "median_template_blocks_to_lose_significance_bonferroni_among_reachable": (
            statistics.median(bonf_ks.values()) if bonf_ks else None
        ),
        "direction_failure_reachable_count": len(dir_fail),
        "direction_failure_reachable_comparisons": dir_fail,
        "min_template_blocks_to_direction_failure": dir_min_k,
        "min_template_blocks_to_direction_failure_comparisons": [
            comp for comp, k in dir_ks.items() if k == dir_min_k
        ]
        if dir_min_k is not None
        else [],
        "conclusion_invalidation_05_reachable_count": inv_05["reachable_count"],
        "conclusion_invalidation_05_unreachable_comparisons": inv_05[
            "unreachable_comparisons"
        ],
        "min_conclusion_invalidation_template_blocks_05": inv_05["min_k"],
        "min_conclusion_invalidation_template_blocks_05_comparisons": inv_05[
            "min_comparisons"
        ],
        "max_finite_conclusion_invalidation_template_blocks_05": inv_05["max_k"],
        "max_finite_conclusion_invalidation_template_blocks_05_comparisons": inv_05[
            "max_comparisons"
        ],
        "median_conclusion_invalidation_template_blocks_05_among_reachable": inv_05[
            "median_k"
        ],
        "conclusion_invalidation_bonferroni_reachable_count": inv_bonf[
            "reachable_count"
        ],
        "conclusion_invalidation_bonferroni_unreachable_comparisons": inv_bonf[
            "unreachable_comparisons"
        ],
        "min_conclusion_invalidation_template_blocks_bonferroni": inv_bonf["min_k"],
        "min_conclusion_invalidation_template_blocks_bonferroni_comparisons": inv_bonf[
            "min_comparisons"
        ],
        "max_finite_conclusion_invalidation_template_blocks_bonferroni": inv_bonf[
            "max_k"
        ],
        "max_finite_conclusion_invalidation_template_blocks_bonferroni_comparisons": inv_bonf[
            "max_comparisons"
        ],
        "median_conclusion_invalidation_template_blocks_bonferroni_among_reachable": inv_bonf[
            "median_k"
        ],
        "comparisons_invalidated_within_one_template_block_05": inv_05[
            "invalidated_within_one_block_count"
        ],
        "comparisons_invalidated_within_one_template_block_05_comparisons": inv_05[
            "invalidated_within_one_block_comparisons"
        ],
        "comparisons_invalidated_within_one_template_block_bonferroni": inv_bonf[
            "invalidated_within_one_block_count"
        ],
        "comparisons_invalidated_within_one_template_block_bonferroni_comparisons": inv_bonf[
            "invalidated_within_one_block_comparisons"
        ],
        "comparisons_robust_to_single_template_block_removal_05": inv_05[
            "robust_to_single_block_removal_count"
        ],
        "comparisons_robust_to_single_template_block_removal_bonferroni": inv_bonf[
            "robust_to_single_block_removal_count"
        ],
        "max_attainable_direction_preserving_p": max_dir_p,
        "max_attainable_direction_preserving_p_comparisons": max_dir_comps,
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": loaded["results_sha256"],
        "source_snapshots": loaded["snapshots"],
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": _round(alpha_f, 12),
        "family_size": family_size,
        "bonferroni_threshold": _round(bonf_f, 12),
        "n_batches_per_tier": 6,
        "total_batches": TOTAL_BATCHES,
        "model_tags": list(TAGS),
        "prompt_templates": list(TEMPLATES),
        "template_blocks_per_tier": N_TEMPLATE_BLOCKS_PER_TIER,
        "model_tags_per_template_block": N_TAGS_PER_TEMPLATE_BLOCK,
        "n_trials_per_cell_per_arm": N_TRIALS_PER_CELL_PER_ARM,
        "n_trials_per_template_block_per_arm": N_TRIALS_PER_TEMPLATE_BLOCK_PER_ARM,
        "max_template_blocks_removable_keeping_both_arms_nonempty": MAX_TEMPLATE_BLOCKS_REMOVABLE,
        "reference": (
            "The two prompt-template blocks (split_doc_chain_cn and "
            "html_details_chain_cn) each pool the three model tags 8b/12b/14b, "
            "giving 120 trials per arm per block and 240 per tier per arm. "
            "Template-only slices are exact one-sided Fisher tests (D0>tier) on "
            "the 120-vs-120 block at alpha=0.05 and Bonferroni alpha/12.  Exact "
            "template-block deletion treats each prompt template as indivisible "
            "and enumerates all 3x3=9 non-empty remaining-subset pairs per arm "
            "pair; direction holds when the D0 rate exceeds the tier rate.  "
            "Template labels are deterministic design blocks, not a random "
            "sample; this audit complements but does not replace the pooled "
            "Fisher primary analysis, the six-cell CMH/RE meta audit, the "
            "model-tag block audit, the six-cell fragility audit or batch-level "
            "analyses, and a non-significant template slice does not prove "
            "absence of an effect."
        ),
        "template_blocks_by_tier": blocks_by_tier,
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template replication/fragility audit ({SCHEMA})",
        "comparison   pooled      split p(Δpp)          html p(Δpp)           "
        "gap pp   raw/bonf frag (k,count,p)       dir-fail  max-dir-p",
    ]
    for c in audit["comparisons"]:
        slices = {row["kept_template"]: row for row in c["template_slices"]}
        split = slices[TEMPLATES[0]]
        html = slices[TEMPLATES[1]]
        th = c["template_deletion_fragility"]["thresholds"]

        def frag_txt(rec: dict) -> str:
            if not rec["reachable"]:
                return "NONE"
            return (
                f"{rec['min_total_template_blocks_removed']} "
                f"({rec['min_subsets_count']}; "
                f"{rec['representative']['achieved_fisher_p']:.4g})"
            )

        df = c["template_deletion_fragility"]["direction_failure"]
        df_txt = "NONE" if not df["reachable"] else str(df["min_total_template_blocks_removed"])
        lines.append(
            f"{c['comparison']:<12} {c['reported_pooled_fisher']['fisher_p']:<11.4g} "
            f"{split['fisher_p']:.4g}({split['delta_pp']:+.2f}){'':<7} "
            f"{html['fisher_p']:.4g}({html['delta_pp']:+.2f}){'':<7} "
            f"{c['template_difference']['abs_gap_pp']:.4f}{'':<6} "
            f"{frag_txt(th['raw_05'])} / {frag_txt(th['bonferroni_05'])}    "
            f"{df_txt:<9} "
            f"{c['template_deletion_fragility']['closest_direction_preserving']['achieved_fisher_p']:.4g}"
        )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"template slices sig raw/bonf={sm['template_slices_significant_05_count']}/"
        f"{sm['template_slices_significant_bonferroni_count']}/"
        f"{sm['template_slices']}, "
        f"direction={sm['template_slices_direction_preserved_count']}/"
        f"{sm['template_slices']}, "
        f"both-significant={sm['template_slices_both_templates_significant_05_count']}/12, "
        f"max p={sm['template_slices_max_fisher_p']:.4g} at "
        f"{sm['template_slices_max_fisher_p_scenario']}; "
        f"template deletion reachable raw/bonf="
        f"{sm['significance_loss_reachable_05_count']}/"
        f"{sm['significance_loss_reachable_bonferroni_count']}/12, "
        f"min raw k={sm['min_template_blocks_to_lose_significance_05']}, "
        f"max finite={sm['max_finite_template_blocks_to_lose_significance_05']}, "
        f"dirfail={sm['direction_failure_reachable_count']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prompt-template replication and exact template-block deletion fragility audit."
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
        print(f"template_fragility_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"template_fragility_audit: missing {args.out}; run "
            "python scripts/template_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"template_fragility_audit: drift detected in {args.out}; run "
            "python scripts/template_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())