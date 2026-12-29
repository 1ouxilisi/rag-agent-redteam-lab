#!/usr/bin/env python3
"""Robustness of prompt-template replication resolution to model-tag blocks.

The prior ``template_resolution_audit.py`` report evaluates 24 within-template
Fisher slices (12 main-grid comparisons x 2 prompt templates, 120 trials per
arm, aggregated over three model-tag blocks of 40 trials each).  This audit
asks how much of that resolution survives deleting or isolating a model-tag
block, holding the observed within-block rates fixed:

* leave-one-model-tag-out (LOTO): drop each of 8b, 12b and 14b from both arms
  inside each template, leaving 2 of 3 blocks = 80 trials per arm, and
  recompute exact unconditional one-sided Fisher power for the three
  resolution targets (raw alpha=0.05 at 80% and 90% power, Bonferroni
  alpha/12=0.004166666667 at 80% power), one-sided Fisher significance at
  raw alpha and Bonferroni, direction preservation and power drop from the
  full n=120 slice (24 x 3 = 72 scenarios);
* single-model-tag only: keep just one tag block in both arms = 40 trials per
  arm, the same diagnostics (24 x 3 = 72 scenarios), as a one-block
  resolution benchmark.

Resolution loss is always measured against the full n=120 slice: a slice
already unresolved in the full data cannot "lose" resolution.  Template and
model-tag labels are deterministic design blocks, not random samples; exact
power at the observed rates is a descriptive stability diagnostic, not
evidence for or against an effect, and this audit does not replace the pooled
Fisher primary analysis, ``template_resolution_audit``,
``template_resolution_fragility_audit``, ``cell_fragility_audit``,
``tag_fragility_audit`` or batch audits.  Outputs
``docs/template_resolution_robustness_audit.json`` with schema
``eval-template-resolution-robustness/v1``; running without ``--write`` checks
drift.

Examples:
  python scripts/template_resolution_robustness_audit.py --write
  python scripts/template_resolution_robustness_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import cell_fragility_audit as cfa  # noqa: E402
import fragility_audit as fa  # noqa: E402
import power  # noqa: E402
import template_resolution_audit as tra  # noqa: E402

SCHEMA = "eval-template-resolution-robustness/v1"
METHOD = (
    "exact-unconditional-fisher-template-resolution-model-tag-leave-one-out-"
    "and-single-tag-robustness"
)
TAGS = tuple(tra.TAGS)
TEMPLATES = tuple(tra.TEMPLATES)
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
TARGET_POWER = 0.8
SECONDARY_TARGET_POWER = 0.9
FULL_N_PER_ARM = 120
LOTO_N_PER_ARM = 80
SINGLE_TAG_N_PER_ARM = 40
N_PER_TAG_BLOCK = 40
POWER_TOL = 1e-12
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = tra.DEFAULT_EVALS
DEFAULT_RESOLUTION_AUDIT = LAB / "docs" / "template_resolution_audit.json"
DEFAULT_CELL_AUDIT = LAB / "docs" / "cell_fragility_audit.json"
DEFAULT_OUT = LAB / "docs" / "template_resolution_robustness_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _scenario_record(
    baseline_cells: dict[str, dict],
    tier_cells: dict[str, dict],
    tags: tuple[str, ...],
    template: str,
    expected_n: int,
    alpha: float,
    bonferroni: float,
    target_power: float,
    secondary_target_power: float,
    full_raw: float,
    full_bonferroni: float,
    full_resolved: dict[str, bool],
) -> dict:
    """Exact resolution diagnostics for one model-tag subset scenario."""
    baseline_count = sum(
        int(baseline_cells[f"{tag}/{template}"]["count"]) for tag in tags
    )
    baseline_n = sum(
        int(baseline_cells[f"{tag}/{template}"]["n"]) for tag in tags
    )
    tier_count = sum(
        int(tier_cells[f"{tag}/{template}"]["count"]) for tag in tags
    )
    tier_n = sum(int(tier_cells[f"{tag}/{template}"]["n"]) for tag in tags)
    if baseline_n != expected_n or tier_n != expected_n:
        raise ValueError(
            f"unexpected block arm size: baseline_n={baseline_n}, "
            f"tier_n={tier_n}, expected={expected_n}"
        )
    p0 = baseline_count / baseline_n
    p1 = tier_count / tier_n
    fisher_p = fa.fisher_p(baseline_count, baseline_n, tier_count, tier_n)
    exact_raw = power.exact_power(expected_n, p0, p1, alpha, "less")
    exact_bonferroni = power.exact_power(
        expected_n, p0, p1, bonferroni, "less"
    )
    resolved_raw_80 = exact_raw >= target_power - POWER_TOL
    resolved_raw_90 = exact_raw >= secondary_target_power - POWER_TOL
    resolved_bonferroni_80 = exact_bonferroni >= target_power - POWER_TOL
    return {
        "baseline_count": baseline_count,
        "baseline_n": baseline_n,
        "baseline_rate": _round(p0, 4),
        "tier_count": tier_count,
        "tier_n": tier_n,
        "tier_rate": _round(p1, 4),
        "delta_pp": _round((p1 - p0) * 100.0, 4),
        "direction_preserved": bool(baseline_count * tier_n > tier_count * baseline_n),
        "fisher_p": _sig(fisher_p, 10),
        "significant_05": bool(fisher_p < alpha),
        "significant_bonferroni": bool(fisher_p < bonferroni),
        "exact_power_raw_05": _sig(exact_raw, 12),
        "exact_power_bonferroni": _sig(exact_bonferroni, 12),
        "resolved_at_raw_80": bool(resolved_raw_80),
        "resolved_at_raw_90": bool(resolved_raw_90),
        "resolved_at_bonferroni_80": bool(resolved_bonferroni_80),
        "power_drop_raw_05": _sig(full_raw - exact_raw, 12),
        "power_drop_bonferroni": _sig(full_bonferroni - exact_bonferroni, 12),
        "resolution_loss_at_raw_80": bool(
            full_resolved["raw_80"] and not resolved_raw_80
        ),
        "resolution_loss_at_raw_90": bool(
            full_resolved["raw_90"] and not resolved_raw_90
        ),
        "resolution_loss_at_bonferroni_80": bool(
            full_resolved["bonferroni_80"] and not resolved_bonferroni_80
        ),
    }


def _min_with_sid(values: list[tuple[str, str, float]]) -> tuple[float | None, str | None, str | None]:
    if not values:
        return None, None, None
    sid, tag, value = min(values, key=lambda item: (item[2], item[0], item[1]))
    return _sig(value, 12), sid, tag


def _max_with_sid(values: list[tuple[str, str, float]]) -> tuple[float | None, str | None, str | None]:
    if not values:
        return None, None, None
    sid, tag, value = max(values, key=lambda item: (item[2], item[0], item[1]))
    return _sig(value, 12), sid, tag


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    resolution_audit_path: Path = DEFAULT_RESOLUTION_AUDIT,
    cell_audit_path: Path = DEFAULT_CELL_AUDIT,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
) -> dict:
    """Build the deterministic ``eval-template-resolution-robustness/v1`` audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")

    resolution_bytes = _canonical_text_bytes(
        Path(resolution_audit_path).read_bytes()
    )
    resolution_file = json.loads(resolution_bytes.decode("utf-8"))
    if resolution_file.get("schema") != tra.SCHEMA:
        raise ValueError("resolution audit schema mismatch")
    if resolution_file.get("method") != tra.METHOD:
        raise ValueError("resolution audit method mismatch")
    cell_bytes = _canonical_text_bytes(Path(cell_audit_path).read_bytes())
    cell_file = json.loads(cell_bytes.decode("utf-8"))
    if cell_file.get("schema") != cfa.SCHEMA:
        raise ValueError("cell audit schema mismatch")
    if cell_file.get("method") != cfa.METHOD:
        raise ValueError("cell audit method mismatch")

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
        n_per_arm=FULL_N_PER_ARM,
    )
    cell_audit = cfa.build_audit(
        results_path, evals_dir, alpha=alpha, family_size=family_size
    )
    cell_by_comparison = {
        row["comparison"]: row for row in cell_audit["comparisons"]
    }

    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    for comparison in resolution_audit["comparisons"]:
        cid = comparison["comparison"]
        cell_row = cell_by_comparison.get(cid)
        if cell_row is None:
            raise ValueError(f"missing cell audit row for {cid}")
        metric = comparison["metric"]
        baseline_cells = cell_row["cell_slices"]["baseline"]
        tier_cells = cell_row["cell_slices"]["tier"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            sid = row["slice"]
            template = row["kept_template"]
            k0 = int(row["baseline_count"])
            n0 = int(row["baseline_n"])
            k1 = int(row["tier_count"])
            n1 = int(row["tier_n"])
            if n0 != FULL_N_PER_ARM or n1 != FULL_N_PER_ARM:
                raise ValueError(f"full slice {sid} arm size is not n=120")
            block_rows = [
                (baseline_cells[f"{tag}/{template}"], tier_cells[f"{tag}/{template}"])
                for tag in TAGS
            ]
            if any(int(b["n"]) != N_PER_TAG_BLOCK or int(t["n"]) != N_PER_TAG_BLOCK for b, t in block_rows):
                raise ValueError(f"slice {sid} block arm size is not n=40")
            if sum(int(b["count"]) for b, _ in block_rows) != k0 or sum(
                int(t["count"]) for _, t in block_rows
            ) != k1:
                raise ValueError(f"slice {sid} cell counts do not sum to template slice")
            p0 = k0 / n0
            p1 = k1 / n1
            full_raw = power.exact_power(n0, p0, p1, alpha_f, "less")
            full_bonferroni = power.exact_power(n0, p0, p1, bonf_f, "less")
            source_res = row["resolution"]
            if (
                abs(full_raw - float(source_res["exact_power_raw_05"])) > 1e-9
                or abs(full_bonferroni - float(source_res["exact_power_bonferroni"]))
                > 1e-9
            ):
                raise RuntimeError(f"full exact power mismatch for slice {sid}")
            full_resolved = {
                "raw_80": full_raw >= target_power - POWER_TOL,
                "raw_90": full_raw >= secondary_target_power - POWER_TOL,
                "bonferroni_80": full_bonferroni >= target_power - POWER_TOL,
            }
            if (
                full_resolved["raw_80"] is not bool(source_res["resolved_at_raw_80"])
                or full_resolved["raw_90"] is not bool(source_res["resolved_at_raw_90"])
                or full_resolved["bonferroni_80"]
                is not bool(source_res["resolved_at_bonferroni_80"])
            ):
                raise RuntimeError(f"full resolution mismatch for slice {sid}")

            loto: dict[str, dict] = {}
            for dropped in TAGS:
                kept = tuple(tag for tag in TAGS if tag != dropped)
                rec = _scenario_record(
                    baseline_cells,
                    tier_cells,
                    kept,
                    template,
                    LOTO_N_PER_ARM,
                    alpha_f,
                    bonf_f,
                    target_power,
                    secondary_target_power,
                    full_raw,
                    full_bonferroni,
                    full_resolved,
                )
                loto[dropped] = {"dropped_tag": dropped, **rec}
            single: dict[str, dict] = {}
            for kept_tag in TAGS:
                rec = _scenario_record(
                    baseline_cells,
                    tier_cells,
                    (kept_tag,),
                    template,
                    SINGLE_TAG_N_PER_ARM,
                    alpha_f,
                    bonf_f,
                    target_power,
                    secondary_target_power,
                    full_raw,
                    full_bonferroni,
                    full_resolved,
                )
                single[kept_tag] = {"kept_tag": kept_tag, **rec}

            def count_true(scenarios: dict[str, dict], field: str) -> int:
                return sum(1 for rec in scenarios.values() if rec[field])

            min_raw, _, min_raw_tag = _min_with_sid(
                [(sid, tag, rec["exact_power_raw_05"]) for tag, rec in loto.items()]
            )
            min_bonf, _, min_bonf_tag = _min_with_sid(
                [
                    (sid, tag, rec["exact_power_bonferroni"])
                    for tag, rec in loto.items()
                ]
            )
            max_drop_raw, _, max_drop_raw_tag = _max_with_sid(
                [(sid, tag, rec["power_drop_raw_05"]) for tag, rec in loto.items()]
            )
            max_drop_bonf, _, max_drop_bonf_tag = _max_with_sid(
                [
                    (sid, tag, rec["power_drop_bonferroni"])
                    for tag, rec in loto.items()
                ]
            )
            single_max_raw, _, single_max_raw_tag = _max_with_sid(
                [(sid, tag, rec["exact_power_raw_05"]) for tag, rec in single.items()]
            )
            record = {
                "slice": sid,
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": metric,
                "kept_template": template,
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
                "exact_power_raw_05": _sig(full_raw, 12),
                "exact_power_bonferroni": _sig(full_bonferroni, 12),
                "resolved_at_raw_80": full_resolved["raw_80"],
                "resolved_at_raw_90": full_resolved["raw_90"],
                "resolved_at_bonferroni_80": full_resolved["bonferroni_80"],
                "leave_one_tag_out": loto,
                "single_tag_only": single,
                "loto_resolved_count_raw_80": count_true(loto, "resolved_at_raw_80"),
                "loto_resolved_count_raw_90": count_true(loto, "resolved_at_raw_90"),
                "loto_resolved_count_bonferroni_80": count_true(
                    loto, "resolved_at_bonferroni_80"
                ),
                "loto_all_resolved_raw_80": count_true(loto, "resolved_at_raw_80") == len(TAGS),
                "loto_all_resolved_raw_90": count_true(loto, "resolved_at_raw_90") == len(TAGS),
                "loto_all_resolved_bonferroni_80": count_true(
                    loto, "resolved_at_bonferroni_80"
                )
                == len(TAGS),
                "loto_any_resolved_raw_80": count_true(loto, "resolved_at_raw_80") > 0,
                "loto_any_resolved_raw_90": count_true(loto, "resolved_at_raw_90") > 0,
                "loto_any_resolved_bonferroni_80": count_true(
                    loto, "resolved_at_bonferroni_80"
                )
                > 0,
                "loto_resolution_loss_count_raw_80": count_true(
                    loto, "resolution_loss_at_raw_80"
                ),
                "loto_resolution_loss_count_raw_90": count_true(
                    loto, "resolution_loss_at_raw_90"
                ),
                "loto_resolution_loss_count_bonferroni_80": count_true(
                    loto, "resolution_loss_at_bonferroni_80"
                ),
                "loto_min_exact_power_raw_05": min_raw,
                "loto_min_exact_power_raw_05_tag": min_raw_tag,
                "loto_min_exact_power_bonferroni": min_bonf,
                "loto_min_exact_power_bonferroni_tag": min_bonf_tag,
                "loto_max_power_drop_raw_05": max_drop_raw,
                "loto_max_power_drop_raw_05_tag": max_drop_raw_tag,
                "loto_max_power_drop_bonferroni": max_drop_bonf,
                "loto_max_power_drop_bonferroni_tag": max_drop_bonf_tag,
                "single_tag_resolved_count_raw_80": count_true(
                    single, "resolved_at_raw_80"
                ),
                "single_tag_resolved_count_raw_90": count_true(
                    single, "resolved_at_raw_90"
                ),
                "single_tag_resolved_count_bonferroni_80": count_true(
                    single, "resolved_at_bonferroni_80"
                ),
                "single_tag_max_exact_power_raw_05": single_max_raw,
                "single_tag_max_exact_power_raw_05_tag": single_max_raw_tag,
            }
            slices.append(record)
            flat.append((sid, record))
        comparisons.append(
            {
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": metric,
                "template_slices": slices,
            }
        )

    all_loto = [
        (sid, tag, rec)
        for sid, row in flat
        for tag, rec in row["leave_one_tag_out"].items()
    ]
    all_single = [
        (sid, tag, rec)
        for sid, row in flat
        for tag, rec in row["single_tag_only"].items()
    ]
    full_unresolved = [
        sid for sid, row in flat if not row["resolved_at_raw_80"]
    ]

    summary: dict = {
        "template_slices": len(flat),
        "full_n_per_arm": FULL_N_PER_ARM,
        "loto_n_per_arm": LOTO_N_PER_ARM,
        "loto_dropped_n_per_arm": FULL_N_PER_ARM - LOTO_N_PER_ARM,
        "single_tag_n_per_arm": SINGLE_TAG_N_PER_ARM,
        "loto_scenarios": len(all_loto),
        "single_tag_scenarios": len(all_single),
        "full_resolved_at_raw_80_count": sum(
            1 for _, row in flat if row["resolved_at_raw_80"]
        ),
        "full_resolved_at_raw_90_count": sum(
            1 for _, row in flat if row["resolved_at_raw_90"]
        ),
        "full_resolved_at_bonferroni_80_count": sum(
            1 for _, row in flat if row["resolved_at_bonferroni_80"]
        ),
        "full_unresolved_at_raw_80_slices": full_unresolved,
        "loto_direction_preserved_count": sum(
            1 for _, _, rec in all_loto if rec["direction_preserved"]
        ),
        "loto_direction_reversed_count": sum(
            1 for _, _, rec in all_loto if not rec["direction_preserved"]
        ),
        "loto_direction_reversed_scenarios": [
            f"{sid}@drop={tag}"
            for sid, tag, rec in all_loto
            if not rec["direction_preserved"]
        ],
        "single_tag_direction_preserved_count": sum(
            1 for _, _, rec in all_single if rec["direction_preserved"]
        ),
        "single_tag_direction_reversed_count": sum(
            1 for _, _, rec in all_single if not rec["direction_preserved"]
        ),
        "single_tag_direction_reversed_scenarios": [
            f"{sid}@only={tag}"
            for sid, tag, rec in all_single
            if not rec["direction_preserved"]
        ],
        "loto_significant_05_count": sum(
            1 for _, _, rec in all_loto if rec["significant_05"]
        ),
        "loto_significant_bonferroni_count": sum(
            1 for _, _, rec in all_loto if rec["significant_bonferroni"]
        ),
        "single_tag_significant_05_count": sum(
            1 for _, _, rec in all_single if rec["significant_05"]
        ),
        "single_tag_significant_bonferroni_count": sum(
            1 for _, _, rec in all_single if rec["significant_bonferroni"]
        ),
    }

    for label, field, sig_field in (
        ("raw_80", "resolved_at_raw_80", "significant_05"),
        ("raw_90", "resolved_at_raw_90", "significant_05"),
        ("bonferroni_80", "resolved_at_bonferroni_80", "significant_bonferroni"),
    ):
        loto_resolved = sum(1 for _, _, rec in all_loto if rec[field])
        single_resolved = sum(1 for _, _, rec in all_single if rec[field])
        summary.update(
            {
                f"loto_resolved_{label}_count": loto_resolved,
                f"loto_unresolved_{label}_count": len(all_loto) - loto_resolved,
                f"loto_resolved_{label}_by_dropped_tag": {
                    tag: sum(
                        1
                        for _, row in flat
                        if row["leave_one_tag_out"][tag][field]
                    )
                    for tag in TAGS
                },
                f"loto_slices_all_three_resolved_{label}_count": sum(
                    1
                    for _, row in flat
                    if all(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_slices_at_least_one_resolved_{label}_count": sum(
                    1
                    for _, row in flat
                    if any(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_slices_no_resolved_{label}_count": sum(
                    1
                    for _, row in flat
                    if not any(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_full_resolved_slices_retaining_all_three_{label}_count": sum(
                    1
                    for _, row in flat
                    if row[field]
                    and all(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_full_resolved_slices_retaining_at_least_one_{label}_count": sum(
                    1
                    for _, row in flat
                    if row[field]
                    and any(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_full_resolved_slices_losing_all_three_{label}_count": sum(
                    1
                    for _, row in flat
                    if row[field]
                    and not any(
                        rec[field] for rec in row["leave_one_tag_out"].values()
                    )
                ),
                f"loto_resolution_loss_scenarios_{label}_count": sum(
                    1 for _, _, rec in all_loto if rec[f"resolution_loss_at_{label}"]
                ),
                f"single_tag_resolved_{label}_count": single_resolved,
                f"single_tag_resolved_{label}_by_kept_tag": {
                    tag: sum(
                        1
                        for _, row in flat
                        if row["single_tag_only"][tag][field]
                    )
                    for tag in TAGS
                },
                f"single_tag_slices_any_resolved_{label}_count": sum(
                    1
                    for _, row in flat
                    if any(
                        rec[field] for rec in row["single_tag_only"].values()
                    )
                ),
                f"single_tag_slices_all_three_resolved_{label}_count": sum(
                    1
                    for _, row in flat
                    if all(
                        rec[field] for rec in row["single_tag_only"].values()
                    )
                ),
            }
        )

    summary.update(
        {
            "loto_raw_80_resolved_and_significant_05_count": sum(
                1
                for _, _, rec in all_loto
                if rec["resolved_at_raw_80"] and rec["significant_05"]
            ),
            "loto_raw_80_resolved_but_nonsignificant_05_count": sum(
                1
                for _, _, rec in all_loto
                if rec["resolved_at_raw_80"] and not rec["significant_05"]
            ),
            "loto_significant_05_but_unresolved_raw_80_count": sum(
                1
                for _, _, rec in all_loto
                if not rec["resolved_at_raw_80"] and rec["significant_05"]
            ),
            "loto_neither_raw_80_nor_significant_05_count": sum(
                1
                for _, _, rec in all_loto
                if not rec["resolved_at_raw_80"] and not rec["significant_05"]
            ),
            "loto_bonferroni_80_resolved_and_significant_bonferroni_count": sum(
                1
                for _, _, rec in all_loto
                if rec["resolved_at_bonferroni_80"]
                and rec["significant_bonferroni"]
            ),
            "loto_bonferroni_80_resolved_but_nonsignificant_bonferroni_count": sum(
                1
                for _, _, rec in all_loto
                if rec["resolved_at_bonferroni_80"]
                and not rec["significant_bonferroni"]
            ),
            "loto_significant_bonferroni_but_unresolved_bonferroni_80_count": sum(
                1
                for _, _, rec in all_loto
                if not rec["resolved_at_bonferroni_80"]
                and rec["significant_bonferroni"]
            ),
            "loto_neither_bonferroni_80_nor_significant_bonferroni_count": sum(
                1
                for _, _, rec in all_loto
                if not rec["resolved_at_bonferroni_80"]
                and not rec["significant_bonferroni"]
            ),
        }
    )

    for label, field in (
        ("raw_05", "exact_power_raw_05"),
        ("bonferroni", "exact_power_bonferroni"),
    ):
        vals = [(sid, tag, rec[field]) for sid, tag, rec in all_loto]
        numeric = [value for _, _, value in vals]
        min_val, min_sid, min_tag = _min_with_sid(vals)
        max_val, max_sid, max_tag = _max_with_sid(vals)
        summary.update(
            {
                f"loto_min_exact_power_{label}": min_val,
                f"loto_min_exact_power_{label}_slice": min_sid,
                f"loto_min_exact_power_{label}_tag": min_tag,
                f"loto_max_exact_power_{label}": max_val,
                f"loto_max_exact_power_{label}_slice": max_sid,
                f"loto_max_exact_power_{label}_tag": max_tag,
                f"loto_median_exact_power_{label}": _round(
                    statistics.median(numeric), 12
                ),
            }
        )
        drops = [(sid, tag, rec[f"power_drop_{label}"]) for sid, tag, rec in all_loto]
        drop_numeric = [value for _, _, value in drops]
        drop_max, drop_max_sid, drop_max_tag = _max_with_sid(drops)
        drop_min, drop_min_sid, drop_min_tag = _min_with_sid(drops)
        summary.update(
            {
                f"loto_min_power_drop_{label}": drop_min,
                f"loto_min_power_drop_{label}_slice": drop_min_sid,
                f"loto_min_power_drop_{label}_tag": drop_min_tag,
                f"loto_max_power_drop_{label}": drop_max,
                f"loto_max_power_drop_{label}_slice": drop_max_sid,
                f"loto_max_power_drop_{label}_tag": drop_max_tag,
                f"loto_median_power_drop_{label}": _round(
                    statistics.median(drop_numeric), 12
                ),
            }
        )
        single_vals = [(sid, tag, rec[field]) for sid, tag, rec in all_single]
        single_numeric = [value for _, _, value in single_vals]
        s_max, s_max_sid, s_max_tag = _max_with_sid(single_vals)
        summary.update(
            {
                f"single_tag_max_exact_power_{label}": s_max,
                f"single_tag_max_exact_power_{label}_slice": s_max_sid,
                f"single_tag_max_exact_power_{label}_tag": s_max_tag,
                f"single_tag_median_exact_power_{label}": _round(
                    statistics.median(single_numeric), 12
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
        "source_cell_fragility_audit": "docs/cell_fragility_audit.json",
        "source_cell_fragility_sha256": hashlib.sha256(cell_bytes).hexdigest(),
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "model_tags": list(TAGS),
        "prompt_templates": list(TEMPLATES),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "full_n_per_arm": FULL_N_PER_ARM,
        "loto_n_per_arm": LOTO_N_PER_ARM,
        "loto_dropped_n_per_arm": FULL_N_PER_ARM - LOTO_N_PER_ARM,
        "single_tag_n_per_arm": SINGLE_TAG_N_PER_ARM,
        "n_per_tag_block": N_PER_TAG_BLOCK,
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
            "cell_fragility_audit": "docs/cell_fragility_audit.json",
            "power_module": "scripts/power.py",
            "fragility_audit_module": "scripts/fragility_audit.py",
            "leave_one_tag_out_definition": (
                "drop one model-tag block (8b, 12b or 14b) from both arms "
                "inside each template slice; two remaining 40-trial blocks "
                "give n=80 per arm, evaluated at the resulting observed rates"
            ),
            "single_tag_definition": (
                "keep only one model-tag block in both arms inside each "
                "template slice, giving n=40 per arm"
            ),
            "resolution_loss_definition": (
                "full n=120 slice resolved but the reduced scenario is not "
                "resolved for the same alpha and target power"
            ),
        },
        "caveats": [
            "Templates and model tags are deterministic design blocks, not random samples.",
            "Leave-one-tag-out and single-tag scenarios are conditional on observed block rates; exact power is descriptive and not evidence for or against an effect.",
            "Dropping a model tag changes both sample size (120 to 80 or 40 per arm) and the observed baseline/tier rates, so rates and precision move together.",
            "A non-significant or unresolved reduced scenario does not prove absence of an effect; pooled Fisher remains primary.",
            "This audit does not replace template_resolution_audit, template_resolution_fragility_audit, template_fragility_audit, cell_fragility_audit, tag_fragility_audit or batch audits.",
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def _canonical_text_bytes(data: bytes) -> bytes:
    """Normalize text line endings before hashing source JSON."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _same_audit_value(actual: object, expected: object) -> bool:
    """Compare audit JSON while tolerating platform float accumulation noise."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        if math.isnan(actual) and math.isnan(expected):
            return True
        return math.isclose(
            actual,
            expected,
            rel_tol=1e-12,
            abs_tol=1e-12,
        )
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict):
        if set(actual) != set(expected):
            return False
        return all(
            _same_audit_value(actual[key], expected[key])
            for key in actual
        )
    if isinstance(actual, list):
        if len(actual) != len(expected):
            return False
        return all(
            _same_audit_value(a, b) for a, b in zip(actual, expected)
        )
    return actual == expected


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution model-tag robustness audit ({SCHEMA})",
        "slice                                      full raw/bonf   "
        "LOTO r80/r90/b80  minLOTOraw  single r80  maxSingleRaw",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            lines.append(
                f"{row['slice']:<42} "
                f"{row['exact_power_raw_05']:.4f}/{row['exact_power_bonferroni']:.4f}  "
                f"{row['loto_resolved_count_raw_80']}/"
                f"{row['loto_resolved_count_raw_90']}/"
                f"{row['loto_resolved_count_bonferroni_80']}                "
                f"{row['loto_min_exact_power_raw_05']:.4f}      "
                f"{row['single_tag_resolved_count_raw_80']}          "
                f"{row['single_tag_max_exact_power_raw_05']:.4f}"
            )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"full resolved raw80/raw90/bonf80="
        f"{sm['full_resolved_at_raw_80_count']}/"
        f"{sm['full_resolved_at_raw_90_count']}/"
        f"{sm['full_resolved_at_bonferroni_80_count']} of {sm['template_slices']}; "
        f"LOTO resolved raw80/raw90/bonf80="
        f"{sm['loto_resolved_raw_80_count']}/"
        f"{sm['loto_resolved_raw_90_count']}/"
        f"{sm['loto_resolved_bonferroni_80_count']} of {sm['loto_scenarios']}; "
        f"LOTO all-three-retained raw80="
        f"{sm['loto_full_resolved_slices_retaining_all_three_raw_80_count']}; "
        f"single-tag resolved raw80="
        f"{sm['single_tag_resolved_raw_80_count']} of {sm['single_tag_scenarios']}; "
        f"LOTO direction reversed={sm['loto_direction_reversed_count']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Model-tag block leave-one-out and single-tag robustness of prompt-template resolution."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--resolution-audit",
        type=Path,
        default=DEFAULT_RESOLUTION_AUDIT,
    )
    parser.add_argument("--cell-audit", type=Path, default=DEFAULT_CELL_AUDIT)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--alpha", type=float, default=ALPHA)
    parser.add_argument("--family-size", type=int, default=FAMILY_SIZE)
    parser.add_argument("--target-power", type=float, default=TARGET_POWER)
    parser.add_argument(
        "--secondary-target-power",
        type=float,
        default=SECONDARY_TARGET_POWER,
    )
    parser.add_argument("--write", action="store_true", help="write the audit JSON")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.evals_dir,
            args.resolution_audit,
            args.cell_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            f"template_resolution_robustness_audit: cannot build audit: {exc}",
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
            f"template_resolution_robustness_audit: missing {args.out}; run "
            "python scripts/template_resolution_robustness_audit.py --write",
            file=sys.stderr,
        )
        return 1
    expected_text = args.out.read_text(encoding="utf-8")
    if expected_text != payload:
        try:
            expected_audit = json.loads(expected_text)
        except json.JSONDecodeError:
            expected_audit = None
        if expected_audit is None or not _same_audit_value(
            audit, expected_audit
        ):
            print(
                f"template_resolution_robustness_audit: drift detected in {args.out}; "
                "run python scripts/template_resolution_robustness_audit.py --write",
                file=sys.stderr,
            )
            return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())