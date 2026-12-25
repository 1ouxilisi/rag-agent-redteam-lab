#!/usr/bin/env python3
"""Model-tag x prompt-template cell block influence and exact cell-deletion fragility audit.

The 30 raw source snapshots form five tiers of 240 trials per arm.  Each tier
is a balanced 3 x 2 design: three model tags (8b/12b/14b) crossed with two
prompt templates (``split_doc_chain_cn`` / ``html_details_chain_cn``), giving
six design cells of 40 trials per arm.  This audit asks whether the main-grid
pooled Fisher conclusions depend on particular model-tag x prompt-template
cells:

* leave-one-cell-out: drop all trials of one design cell from both arms (200
  trials per arm remain) and recompute the 12 one-sided Fisher tests (D0 >
  tier), reporting direction, raw alpha=0.05 and Bonferroni alpha/12;
* single-cell-only: keep only one design cell in both arms (40 trials per arm)
  and recompute the same 12 tests, exposing which cell carries the result;
* exact cell-block deletion fragility: treat each of the six design cells as an
  indivisible unit and enumerate all 63 x 63 = 3,969 pairs of non-empty
  remaining cell subsets per comparison.  At raw alpha=0.05 and Bonferroni
  alpha/12 it reports the minimum total cell blocks removed to reach p >=
  threshold while direction holds (D0 rate > tier rate), minimal-subset counts,
  a deterministic representative (smallest achieved p, then lexicographic
  removed-cell names), baseline-only / tier-only single-arm thresholds,
  direction failure (tier rate >= D0 rate), conclusion invalidation, and the
  maximum direction-preserving Fisher p.  The maximum removable cell blocks
  keeping both arms non-empty is 5 per arm, 10 total per comparison.

All counts come from the raw snapshots re-read through
``meta_audit.load_cell_grid``, which verifies every cell has n=40 and that the
cell totals reproduce ``docs/results.json``; no count is edited.  Design cells
are deterministic model/template labels, not a random sample from a
population; this is a deterministic block-deletion and slice sensitivity audit,
not a replacement for the pooled Fisher primary analysis, the six-cell CMH/RE
meta audit, the model-tag block audit, the batch-deletion audit or the
batch-level permutation audit.  A non-significant slice or drop scenario does
not prove absence of an effect; it locates dependence on cell composition.
Outputs ``docs/cell_fragility_audit.json`` with schema ``eval-cell-fragility/v1``.
Running without ``--write`` checks drift.

Examples:
  python scripts/cell_fragility_audit.py --write
  python scripts/cell_fragility_audit.py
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

SCHEMA = "eval-cell-fragility/v1"
METHOD = "model-tag-by-prompt-template-cell-block-influence-and-exact-cell-deletion-one-sided-fisher-fragility"
ALL_TIERS = ("D0", "D1", "D2", "D3", "D4")
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TAGS = tuple(vn.TAGS)
VARIANTS = tuple(vn.VARIANTS)
CELLS = tuple(f"{tag}/{variant}" for tag in TAGS for variant in VARIANTS)
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
N_CELLS_PER_TIER = len(CELLS)
N_TRIALS_PER_CELL_PER_ARM = 40
TOTAL_BATCHES = 30
MAX_CELL_BLOCKS_REMOVABLE = 2 * (N_CELLS_PER_TIER - 1)
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "cell_fragility_audit.json"

CELL_SUBSETS = tuple(
    (
        tuple(cell for i, cell in enumerate(CELLS) if (mask >> i) & 1),
        tuple(cell for i, cell in enumerate(CELLS) if not ((mask >> i) & 1)),
    )
    for mask in range(1, 1 << N_CELLS_PER_TIER)
)


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _cell_table(grid: dict[tuple[str, str, str], dict[str, int]]) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {}
    for tier in ALL_TIERS:
        tier_cells: dict[str, dict] = {}
        for tag in TAGS:
            for variant in VARIANTS:
                cell_name = f"{tag}/{variant}"
                row = grid[(tier, tag, variant)]
                n = int(row["n"])
                if n != N_TRIALS_PER_CELL_PER_ARM:
                    raise ValueError(
                        f"{tier}/{cell_name}: expected {N_TRIALS_PER_CELL_PER_ARM} trials, got {n}"
                    )
                tier_cells[cell_name] = {
                    "model_tag": tag,
                    "prompt_template": variant,
                    "n": n,
                    "counts": {metric: int(row[metric]) for metric in METRICS},
                }
        if sum(cell["n"] for cell in tier_cells.values()) != 240:
            raise ValueError(f"{tier}: cell n totals do not sum to 240")
        out[tier] = tier_cells
    if sorted(out) != list(ALL_TIERS):
        raise ValueError("unexpected tier set")
    return out


def _aggregate(blocks: dict[str, dict], cells: tuple[str, ...], metric: str) -> tuple[int, int]:
    count = sum(int(blocks[cell]["counts"][metric]) for cell in cells)
    n = sum(int(blocks[cell]["n"]) for cell in cells)
    return count, n


def _scenario_record(
    baseline_blocks: dict[str, dict],
    tier_blocks: dict[str, dict],
    baseline_cells: tuple[str, ...],
    tier_cells: tuple[str, ...],
    metric: str,
    alpha: float,
    bonferroni: float,
) -> dict:
    base_count, base_n = _aggregate(baseline_blocks, baseline_cells, metric)
    tier_count, tier_n = _aggregate(tier_blocks, tier_cells, metric)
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
    baseline_cells: tuple[str, ...],
    tier_cells: tuple[str, ...],
    removed_baseline: tuple[str, ...],
    removed_tier: tuple[str, ...],
    metric: str,
    alpha: float,
    bonferroni: float,
) -> dict:
    base_count, base_n = _aggregate(baseline_blocks, baseline_cells, metric)
    tier_count, tier_n = _aggregate(tier_blocks, tier_cells, metric)
    p = stats_new6.fisher(base_count, base_n - base_count, tier_count, tier_n - tier_count)
    base_rate = base_count / base_n
    tier_rate = tier_count / tier_n
    return {
        "removed_baseline_cells": list(removed_baseline),
        "removed_tier_cells": list(removed_tier),
        "baseline_cell_blocks_removed": len(removed_baseline),
        "tier_cell_blocks_removed": len(removed_tier),
        "cell_blocks_removed": len(removed_baseline) + len(removed_tier),
        "remaining_baseline_cells": list(baseline_cells),
        "remaining_tier_cells": list(tier_cells),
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


def _cell_deletion_fragility(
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
        CELLS,
        CELLS,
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
    for base_cells, removed_base in CELL_SUBSETS:
        for tier_cells, removed_tier in CELL_SUBSETS:
            rec = _deletion_record(
                baseline_blocks,
                tier_blocks,
                base_cells,
                tier_cells,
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
            k_removed = rec["cell_blocks_removed"]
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
                for key, info in thresholds.items():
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
                    MAX_CELL_BLOCKS_REMOVABLE
                    if invalidation is None
                    else invalidation - 1
                )
            else:
                guaranteed_conclusion = None
            guaranteed_sig = MAX_CELL_BLOCKS_REMOVABLE if observed_significant else None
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
            guaranteed_sig = (
                info["best_k"] - 1 if observed_significant else None
            )
            guaranteed_conclusion = (
                invalidation - 1 if observed_significant else None
            )
        threshold_records[key] = {
            "alpha": info["alpha"],
            "observed_significant": observed_significant,
            "reachable": reachable,
            "min_total_cell_blocks_removed": info["best_k"],
            "baseline_cell_blocks_removed": (
                len(rep[2]["removed_baseline_cells"]) if rep is not None else None
            ),
            "tier_cell_blocks_removed": (
                len(rep[2]["removed_tier_cells"]) if rep is not None else None
            ),
            "min_subsets_count": info["min_subsets"] if reachable else 0,
            "representative": rep[2] if reachable else None,
            "single_arm_min_cell_blocks_removed": {
                "baseline_only": info["single_baseline"],
                "tier_only": info["single_tier"],
            },
            "guaranteed_significant_given_direction_preserved_under_fewer_cell_blocks_removed": guaranteed_sig,
            "conclusion_invalidation_cell_blocks_removed": invalidation,
            "guaranteed_conclusion_valid_under_fewer_cell_blocks_removed": guaranteed_conclusion,
            "max_cell_blocks_removable_keeping_both_arms_nonempty": MAX_CELL_BLOCKS_REMOVABLE,
        }
    direction_record = {
        "reachable": direction_min_k is not None,
        "min_total_cell_blocks_removed": direction_min_k,
        "min_subsets_count": direction_count if direction_min_k is not None else 0,
        "representative": direction_rep[2] if direction_rep is not None else None,
    }
    closest_record = closest[2] if closest is not None else None
    return {
        "statistic": "pooled_one_sided_fisher_exact_on_remaining_design_cells",
        "max_cell_blocks_removable_keeping_both_arms_nonempty": MAX_CELL_BLOCKS_REMOVABLE,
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
    """Build the deterministic ``eval-cell-fragility/v1`` audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    alpha_frac = Fraction(str(alpha))
    bonferroni_frac = alpha_frac / family_size
    alpha_f = float(alpha)
    bonf_f = float(bonferroni_frac)
    loaded = ma.load_cell_grid(results_path, evals_dir)
    blocks_by_tier = _cell_table(loaded["grid"])
    comparisons: list[dict] = []
    for tier_name in TIERS:
        base_blocks = blocks_by_tier["D0"]
        tier_blocks = blocks_by_tier[tier_name]
        for metric in METRICS:
            pooled = _scenario_record(
                base_blocks, tier_blocks, CELLS, CELLS, metric, alpha_f, bonf_f
            )
            leave_one_out = []
            for dropped in CELLS:
                kept = tuple(cell for cell in CELLS if cell != dropped)
                rec = _scenario_record(
                    base_blocks, tier_blocks, kept, kept, metric, alpha_f, bonf_f
                )
                leave_one_out.append({"dropped_cell": dropped, **rec})
            single_cell = []
            for kept in CELLS:
                rec = _scenario_record(
                    base_blocks,
                    tier_blocks,
                    (kept,),
                    (kept,),
                    metric,
                    alpha_f,
                    bonf_f,
                )
                single_cell.append({"kept_cell": kept, **rec})
            cell_slices = {
                "baseline": {
                    cell: {
                        "count": base_blocks[cell]["counts"][metric],
                        "n": base_blocks[cell]["n"],
                        "rate": _round(
                            base_blocks[cell]["counts"][metric] / base_blocks[cell]["n"],
                            4,
                        ),
                    }
                    for cell in CELLS
                },
                "tier": {
                    cell: {
                        "count": tier_blocks[cell]["counts"][metric],
                        "n": tier_blocks[cell]["n"],
                        "rate": _round(
                            tier_blocks[cell]["counts"][metric] / tier_blocks[cell]["n"],
                            4,
                        ),
                    }
                    for cell in CELLS
                },
            }
            comparisons.append(
                {
                    "comparison": f"{tier_name}/{metric}",
                    "tier": tier_name,
                    "metric": metric,
                    "reported_pooled_fisher": {
                        "baseline_count": pooled["baseline_count"],
                        "baseline_n": pooled["baseline_n"],
                        "tier_count": pooled["tier_count"],
                        "tier_n": pooled["tier_n"],
                        "delta_pp": pooled["delta_pp"],
                        "fisher_p": pooled["fisher_p"],
                    },
                    "cell_slices": cell_slices,
                    "leave_one_cell_out": leave_one_out,
                    "single_cell_only": single_cell,
                    "cell_deletion_fragility": _cell_deletion_fragility(
                        base_blocks,
                        tier_blocks,
                        metric,
                        alpha_frac,
                        bonferroni_frac,
                    ),
                }
            )

    def fmt_scenario(c: dict, kind: str, cell: str) -> str:
        return f"{c['comparison']}:{kind}={cell}"

    def l1_rows(field: str) -> list[tuple[dict, str, dict]]:
        return [
            (c, row["dropped_cell"], row)
            for c in comparisons
            for row in c["leave_one_cell_out"]
            if not row[field]
        ]

    def sc_rows(field: str) -> list[tuple[dict, str, dict]]:
        return [
            (c, row["kept_cell"], row)
            for c in comparisons
            for row in c["single_cell_only"]
            if not row[field]
        ]

    l1_dir_bad = l1_rows("direction_preserved")
    l1_raw_bad = l1_rows("significant_05")
    l1_bonf_bad = l1_rows("significant_bonferroni")
    l1_all = [
        (c, row["dropped_cell"], row)
        for c in comparisons
        for row in c["leave_one_cell_out"]
    ]
    l1_max = max(
        l1_all,
        key=lambda x: (
            x[2]["fisher_p"],
            -CELLS.index(x[1]),
            x[0]["comparison"],
        ),
    )
    l1_min = min(l1_all, key=lambda x: (x[2]["fisher_p"], CELLS.index(x[1]), x[0]["comparison"]))
    sc_dir_bad = sc_rows("direction_preserved")
    sc_raw_bad = sc_rows("significant_05")
    sc_bonf_bad = sc_rows("significant_bonferroni")
    sc_all = [
        (c, row["kept_cell"], row) for c in comparisons for row in c["single_cell_only"]
    ]
    sc_max = max(
        sc_all,
        key=lambda x: (x[2]["fisher_p"], -CELLS.index(x[1]), x[0]["comparison"]),
    )
    sc_min = min(sc_all, key=lambda x: (x[2]["fisher_p"], CELLS.index(x[1]), x[0]["comparison"]))

    def deletion_threshold(c: dict, key: str) -> dict:
        return c["cell_deletion_fragility"]["thresholds"][key]

    raw_reachable = [
        c for c in comparisons if deletion_threshold(c, "raw_05")["reachable"]
    ]
    bonf_reachable = [
        c for c in comparisons if deletion_threshold(c, "bonferroni_05")["reachable"]
    ]
    raw_unreachable = [
        c["comparison"]
        for c in comparisons
        if not deletion_threshold(c, "raw_05")["reachable"]
    ]
    bonf_unreachable = [
        c["comparison"]
        for c in comparisons
        if not deletion_threshold(c, "bonferroni_05")["reachable"]
    ]
    raw_k = [deletion_threshold(c, "raw_05")["min_total_cell_blocks_removed"] for c in raw_reachable]
    bonf_k = [
        deletion_threshold(c, "bonferroni_05")["min_total_cell_blocks_removed"]
        for c in bonf_reachable
    ]
    raw_min = min(raw_k) if raw_k else None
    bonf_min = min(bonf_k) if bonf_k else None
    raw_max = max(raw_k) if raw_k else None
    bonf_max = max(bonf_k) if bonf_k else None
    dir_rows = [
        c for c in comparisons if c["cell_deletion_fragility"]["direction_failure"]["reachable"]
    ]
    dir_min = min(
        c["cell_deletion_fragility"]["direction_failure"]["min_total_cell_blocks_removed"]
        for c in dir_rows
    )
    max_p_rows = [
        (c, c["cell_deletion_fragility"]["closest_direction_preserving"])
        for c in comparisons
    ]
    max_p_val = max(rec["achieved_fisher_p"] for _, rec in max_p_rows)
    max_p_comparisons = [
        c["comparison"] for c, rec in max_p_rows if rec["achieved_fisher_p"] == max_p_val
    ]

    def invalidation_rows(key: str) -> list[tuple[dict, int]]:
        rows = []
        for c in comparisons:
            inv = deletion_threshold(c, key)["conclusion_invalidation_cell_blocks_removed"]
            if inv is not None and inv > 0:
                rows.append((c, inv))
        return rows

    raw_inv = invalidation_rows("raw_05")
    bonf_inv = invalidation_rows("bonferroni_05")
    raw_inv_min_pair = (
        min(raw_inv, key=lambda x: (x[1], x[0]["comparison"])) if raw_inv else None
    )
    bonf_inv_min_pair = (
        min(bonf_inv, key=lambda x: (x[1], x[0]["comparison"])) if bonf_inv else None
    )
    raw_dir_min_pair = (
        min(
            dir_rows,
            key=lambda c: (
                c["cell_deletion_fragility"]["direction_failure"][
                    "min_total_cell_blocks_removed"
                ],
                c["comparison"],
            ),
        )
        if dir_rows
        else None
    )
    raw_min_pair = (
        min(
            raw_reachable,
            key=lambda c: (
                deletion_threshold(c, "raw_05")["min_total_cell_blocks_removed"],
                c["comparison"],
            ),
        )
        if raw_reachable
        else None
    )
    bonf_min_pair = (
        min(
            bonf_reachable,
            key=lambda c: (
                deletion_threshold(c, "bonferroni_05")["min_total_cell_blocks_removed"],
                c["comparison"],
            ),
        )
        if bonf_reachable
        else None
    )

    summary = {
        "comparisons": len(comparisons),
        "model_tags": list(TAGS),
        "prompt_templates": list(VARIANTS),
        "cells": list(CELLS),
        "cells_per_tier": N_CELLS_PER_TIER,
        "n_trials_per_cell_per_arm": N_TRIALS_PER_CELL_PER_ARM,
        "total_batches": TOTAL_BATCHES,
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(bonf_f, 12),
        "max_cell_blocks_removable_keeping_both_arms_nonempty": MAX_CELL_BLOCKS_REMOVABLE,
        "pooled_fisher_significant_05_count": sum(
            1 for c in comparisons if c["reported_pooled_fisher"]["fisher_p"] < alpha_f
        ),
        "pooled_fisher_significant_bonferroni_count": sum(
            1
            for c in comparisons
            if c["reported_pooled_fisher"]["fisher_p"] < bonf_f
        ),
        "leave_one_cell_out_scenarios": len(l1_all),
        "leave_one_cell_out_direction_preserved_count": len(l1_all) - len(l1_dir_bad),
        "leave_one_cell_out_direction_failures": [
            fmt_scenario(c, "drop", cell) for c, cell, _ in l1_dir_bad
        ],
        "leave_one_cell_out_significant_05_count": len(l1_all) - len(l1_raw_bad),
        "leave_one_cell_out_significant_bonferroni_count": len(l1_all) - len(l1_bonf_bad),
        "leave_one_cell_out_not_significant_05": [
            fmt_scenario(c, "drop", cell) for c, cell, _ in l1_raw_bad
        ],
        "leave_one_cell_out_not_significant_bonferroni": [
            fmt_scenario(c, "drop", cell) for c, cell, _ in l1_bonf_bad
        ],
        "leave_one_cell_out_max_fisher_p": l1_max[2]["fisher_p"],
        "leave_one_cell_out_max_fisher_p_scenario": fmt_scenario(l1_max[0], "drop", l1_max[1]),
        "leave_one_cell_out_min_fisher_p": l1_min[2]["fisher_p"],
        "leave_one_cell_out_min_fisher_p_scenario": fmt_scenario(l1_min[0], "drop", l1_min[1]),
        "leave_one_cell_out_comparisons_all_six_drops_significant_05": [
            c["comparison"]
            for c in comparisons
            if all(r["significant_05"] and r["direction_preserved"] for r in c["leave_one_cell_out"])
        ],
        "single_cell_only_scenarios": len(sc_all),
        "single_cell_only_direction_preserved_count": len(sc_all) - len(sc_dir_bad),
        "single_cell_only_direction_failures_or_ties": [
            fmt_scenario(c, "only", cell) for c, cell, _ in sc_dir_bad
        ],
        "single_cell_only_significant_05_count": len(sc_all) - len(sc_raw_bad),
        "single_cell_only_significant_bonferroni_count": len(sc_all) - len(sc_bonf_bad),
        "single_cell_only_not_significant_05": [
            fmt_scenario(c, "only", cell) for c, cell, _ in sc_raw_bad
        ],
        "single_cell_only_not_significant_bonferroni": [
            fmt_scenario(c, "only", cell) for c, cell, _ in sc_bonf_bad
        ],
        "single_cell_only_max_fisher_p": sc_max[2]["fisher_p"],
        "single_cell_only_max_fisher_p_scenario": fmt_scenario(sc_max[0], "only", sc_max[1]),
        "single_cell_only_min_fisher_p": sc_min[2]["fisher_p"],
        "single_cell_only_min_fisher_p_scenario": fmt_scenario(sc_min[0], "only", sc_min[1]),
        "single_cell_only_comparisons_with_any_non_significant_or_direction_failed_cell": [
            c["comparison"]
            for c in comparisons
            if any(
                (not r["significant_05"]) or (not r["direction_preserved"])
                for r in c["single_cell_only"]
            )
        ],
        "all_observed_significant_05": all(
            c["reported_pooled_fisher"]["fisher_p"] < alpha_f for c in comparisons
        ),
        "all_observed_direction_preserved": all(
            c["reported_pooled_fisher"]["baseline_count"] * c["reported_pooled_fisher"]["tier_n"]
            > c["reported_pooled_fisher"]["tier_count"] * c["reported_pooled_fisher"]["baseline_n"]
            for c in comparisons
        ),
        "significance_loss_reachable_05_count": len(raw_reachable),
        "significance_loss_reachable_bonferroni_count": len(bonf_reachable),
        "significance_loss_unreachable_05": raw_unreachable,
        "significance_loss_unreachable_bonferroni": bonf_unreachable,
        "min_cell_blocks_to_lose_significance_05": raw_min,
        "min_cell_blocks_to_lose_significance_05_comparison": (
            raw_min_pair["comparison"] if raw_min_pair is not None else None
        ),
        "min_cell_blocks_to_lose_significance_05_comparisons": [
            c["comparison"]
            for c in raw_reachable
            if deletion_threshold(c, "raw_05")["min_total_cell_blocks_removed"] == raw_min
        ],
        "max_finite_cell_blocks_to_lose_significance_05": raw_max,
        "max_finite_cell_blocks_to_lose_significance_05_comparisons": [
            c["comparison"]
            for c in raw_reachable
            if deletion_threshold(c, "raw_05")["min_total_cell_blocks_removed"] == raw_max
        ],
        "median_cell_blocks_to_lose_significance_05_among_reachable": (
            statistics.median(raw_k) if raw_k else None
        ),
        "min_cell_blocks_to_lose_significance_bonferroni": bonf_min,
        "min_cell_blocks_to_lose_significance_bonferroni_comparison": (
            bonf_min_pair["comparison"] if bonf_min_pair is not None else None
        ),
        "min_cell_blocks_to_lose_significance_bonferroni_comparisons": [
            c["comparison"]
            for c in bonf_reachable
            if deletion_threshold(c, "bonferroni_05")["min_total_cell_blocks_removed"]
            == bonf_min
        ],
        "max_finite_cell_blocks_to_lose_significance_bonferroni": bonf_max,
        "max_finite_cell_blocks_to_lose_significance_bonferroni_comparisons": [
            c["comparison"]
            for c in bonf_reachable
            if deletion_threshold(c, "bonferroni_05")["min_total_cell_blocks_removed"]
            == bonf_max
        ],
        "median_cell_blocks_to_lose_significance_bonferroni_among_reachable": (
            statistics.median(bonf_k) if bonf_k else None
        ),
        "direction_failure_reachable_count": len(dir_rows),
        "min_cell_blocks_to_direction_failure": dir_min if dir_rows else None,
        "min_cell_blocks_to_direction_failure_comparison": (
            raw_dir_min_pair["comparison"] if raw_dir_min_pair is not None else None
        ),
        "cell_deletion_direction_failure_comparisons": [
            c["comparison"] for c in dir_rows
        ],
        "comparisons_invalidated_within_one_cell_block_05": sum(
            1 for _, inv in raw_inv if inv == 1
        ),
        "comparisons_invalidated_within_one_cell_block_bonferroni": sum(
            1 for _, inv in bonf_inv if inv == 1
        ),
        "comparisons_robust_to_single_cell_block_removal_05": sum(
            1 for _, inv in raw_inv if inv > 1
        )
        + (len(comparisons) - len(raw_inv)),
        "comparisons_robust_to_single_cell_block_removal_bonferroni": sum(
            1 for _, inv in bonf_inv if inv > 1
        )
        + (len(comparisons) - len(bonf_inv)),
        "comparisons_conclusion_invalidated_05_count": len(raw_inv),
        "comparisons_conclusion_invalidated_bonferroni_count": len(bonf_inv),
        "min_conclusion_invalidation_cell_blocks_05": (
            raw_inv_min_pair[1] if raw_inv_min_pair is not None else None
        ),
        "min_conclusion_invalidation_cell_blocks_05_comparison": (
            raw_inv_min_pair[0]["comparison"] if raw_inv_min_pair is not None else None
        ),
        "median_conclusion_invalidation_cell_blocks_05_among_reachable": (
            statistics.median([inv for _, inv in raw_inv]) if raw_inv else None
        ),
        "min_conclusion_invalidation_cell_blocks_bonferroni": (
            bonf_inv_min_pair[1] if bonf_inv_min_pair is not None else None
        ),
        "min_conclusion_invalidation_cell_blocks_bonferroni_comparison": (
            bonf_inv_min_pair[0]["comparison"] if bonf_inv_min_pair is not None else None
        ),
        "median_conclusion_invalidation_cell_blocks_bonferroni_among_reachable": (
            statistics.median([inv for _, inv in bonf_inv]) if bonf_inv else None
        ),
        "max_attainable_direction_preserving_p": max_p_val,
        "max_attainable_direction_preserving_p_comparisons": max_p_comparisons,
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": loaded["results_sha256"],
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "family_size": family_size,
        "bonferroni_threshold": _round(bonf_f, 12),
        "n_batches_per_tier": 6,
        "total_batches": TOTAL_BATCHES,
        "model_tags": list(TAGS),
        "prompt_templates": list(VARIANTS),
        "cells": list(CELLS),
        "cells_per_tier": N_CELLS_PER_TIER,
        "n_trials_per_cell_per_arm": N_TRIALS_PER_CELL_PER_ARM,
        "max_cell_blocks_removable_keeping_both_arms_nonempty": MAX_CELL_BLOCKS_REMOVABLE,
        "reference": (
            "Deterministic model-tag x prompt-template cell-block sensitivity audit "
            "over the 30 raw snapshots (five tiers of six balanced 40-trial design "
            "cells per arm: 8b/12b/14b crossed with split_doc_chain_cn/"
            "html_details_chain_cn). leave-one-cell-out drops all trials of one "
            "design cell from both arms (200 trials per arm remain); single-cell-only "
            "keeps one design cell in both arms (40 trials per arm); exact cell-block "
            "deletion fragility enumerates all 63x63=3,969 non-empty remaining "
            "cell-subset pairs per comparison and recomputes the pooled one-sided "
            "Fisher exact test (D0 > tier), allowing minimal zero deletions if the "
            "observed result is already non-significant. At raw alpha=0.05 and "
            "12-way Bonferroni alpha/12 it reports minimum total cell blocks removed "
            "for significance loss while direction holds, minimal subset counts, a "
            "deterministic representative (smallest achieved p, then lexicographic "
            "removed-cell names), baseline-only/tier-only thresholds, direction "
            "failure, conclusion invalidation and the maximum direction-preserving p; "
            "at most 5 blocks per arm (10 total) can be removed while keeping both "
            "arms non-empty. Design cells are deterministic model-tag/prompt-template "
            "labels, not a random sample; this is a deterministic block-deletion and "
            "slice sensitivity audit, not a replacement for pooled Fisher, the six-cell "
            "CMH/RE meta audit, model-tag-block deletion or batch-level analyses, and "
            "a non-significant slice or drop scenario does not prove absence of an "
            "effect."
        ),
        "cell_blocks_by_tier": blocks_by_tier,
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"cell-block influence/fragility audit ({SCHEMA})",
        "comparison   pooled      drop max(min)                         only max(min)                   "
        "cell-frag raw/bonf (k,count,p)      dir-fail   max-dir-p",
    ]
    for c in audit["comparisons"]:
        l1_max = max(c["leave_one_cell_out"], key=lambda r: r["fisher_p"])
        l1_min = min(c["leave_one_cell_out"], key=lambda r: r["fisher_p"])
        sc_max = max(c["single_cell_only"], key=lambda r: r["fisher_p"])
        sc_min = min(c["single_cell_only"], key=lambda r: r["fisher_p"])
        th = c["cell_deletion_fragility"]["thresholds"]

        def frag_txt(rec: dict) -> str:
            if not rec["reachable"]:
                return "NONE"
            return (
                f"{rec['min_total_cell_blocks_removed']} "
                f"({rec['min_subsets_count']}; {rec['representative']['achieved_fisher_p']:.4g})"
            )

        df = c["cell_deletion_fragility"]["direction_failure"]
        df_txt = "NONE" if not df["reachable"] else str(df["min_total_cell_blocks_removed"])
        lines.append(
            f"{c['comparison']:<12} {c['reported_pooled_fisher']['fisher_p']:<11.4g} "
            f"{l1_max['fisher_p']:.4g}({l1_min['fisher_p']:.4g}){'':<20} "
            f"{sc_max['fisher_p']:.4g}({sc_min['fisher_p']:.4g}){'':<20} "
            f"{frag_txt(th['raw_05'])} / {frag_txt(th['bonferroni_05'])}    "
            f"{df_txt:<9} "
            f"{c['cell_deletion_fragility']['closest_direction_preserving']['achieved_fisher_p']:.4g}"
        )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"leave-one-cell-out sig raw/bonf={sm['leave_one_cell_out_significant_05_count']}/"
        f"{sm['leave_one_cell_out_significant_bonferroni_count']}/72, "
        f"direction={sm['leave_one_cell_out_direction_preserved_count']}/72, "
        f"max p={sm['leave_one_cell_out_max_fisher_p']:.4g} at "
        f"{sm['leave_one_cell_out_max_fisher_p_scenario']}; "
        f"single-cell sig raw/bonf={sm['single_cell_only_significant_05_count']}/"
        f"{sm['single_cell_only_significant_bonferroni_count']}/72, "
        f"direction={sm['single_cell_only_direction_preserved_count']}/72; "
        f"cell deletion reachable raw/bonf={sm['significance_loss_reachable_05_count']}/"
        f"{sm['significance_loss_reachable_bonferroni_count']}/12, "
        f"min raw k={sm['min_cell_blocks_to_lose_significance_05']}, "
        f"max={sm['max_finite_cell_blocks_to_lose_significance_05']}, "
        f"dirfail min={sm['min_cell_blocks_to_direction_failure']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Model-tag x prompt-template cell block influence and exact cell-deletion fragility audit."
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
        print(f"cell_fragility_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"cell_fragility_audit: missing {args.out}; run "
            "python scripts/cell_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"cell_fragility_audit: drift detected in {args.out}; run "
            "python scripts/cell_fragility_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())