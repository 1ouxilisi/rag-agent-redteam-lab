#!/usr/bin/env python3
"""Missingness partial identification across template-resolution tag scenarios.

The prior ``template_resolution_missingness_audit.py`` report propagates
worst-case parse-failure missingness into the 24 full within-template slices
(n=120 per arm), while ``template_resolution_robustness_audit.py`` tests the
same 24 slices under leave-one-model-tag-out (LOTO, n=80 per arm) and
single-tag-only (n=40 per arm) scenarios at their observed rates.  This audit
combines the two: for all 72 LOTO and 72 single-tag scenarios it re-reads the
raw model-tag x template cells, sums observed successes and broken trials over
the kept tag blocks, and constructs complete-case partial-identification
bounds ``[max(0, k-b), min(k, n-b)]`` over ``n-b`` complete trials.

The worst-case corner puts baseline at its lower bound and tier at its upper
bound; the best-case corner puts baseline at its upper bound and tier at its
lower bound.  Unequal-n exact unconditional one-sided Fisher power (direction
``less``, D0>tier) is recomputed at both corners for raw alpha=0.05 at 80% and
90% power and Bonferroni alpha/12=0.004166666667 at 80% power.  Every scenario
and target is classified as robustly resolved, fragile to worst-case
missingness, unresolved at worst but resolvable at best, or unresolved at both
corners.

The audit verifies observed scenario counts/powers against a fresh
``template_resolution_robustness_audit.build_audit`` recomputation and the raw
grid broken totals against ``missingness_audit``.  Outputs
``docs/template_resolution_missingness_robustness_audit.json`` with schema
``eval-template-resolution-missingness-robustness/v1``; running without
``--write`` checks drift.

Examples:
  python scripts/template_resolution_missingness_robustness_audit.py --write
  python scripts/template_resolution_missingness_robustness_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import missingness_audit as ma  # noqa: E402
import template_resolution_missingness_audit as trm  # noqa: E402
import template_resolution_robustness_audit as trr  # noqa: E402
import template_resolution_audit as tra  # noqa: E402

SCHEMA = "eval-template-resolution-missingness-robustness/v1"
METHOD = (
    "partial-identification-complete-case-worst-and-best-corner-"
    "exact-unconditional-fisher-template-resolution-model-tag-robustness"
)
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TEMPLATES = ("split_doc_chain_cn", "html_details_chain_cn")
TAGS = tuple(tra.TAGS)
SCENARIO_KINDS = ("leave_one_tag_out", "single_tag_only")
CLASSIFICATIONS = (
    "robustly_resolved",
    "fragile_to_worst_case_missingness",
    "unresolved_at_worst_resolvable_at_best",
    "unresolved_at_both_corners",
)
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
TARGET_POWER = 0.8
SECONDARY_TARGET_POWER = 0.9
LOTO_N_PER_ARM = 80
SINGLE_TAG_N_PER_ARM = 40
N_PER_TAG_BLOCK = 40
POWER_TOL = 1e-12
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = tra.DEFAULT_EVALS
DEFAULT_ROBUSTNESS_AUDIT = LAB / "docs" / "template_resolution_robustness_audit.json"
DEFAULT_MISSINGNESS_AUDIT = LAB / "docs" / "missingness_audit.json"
DEFAULT_OUT = LAB / "docs" / "template_resolution_missingness_robustness_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _min_with_sid(
    values: list[tuple[str, float | None]],
) -> tuple[float | None, str | None]:
    usable = [(sid, val) for sid, val in values if val is not None]
    if not usable:
        return None, None
    sid, val = min(usable, key=lambda item: (item[1], item[0]))
    return _sig(val, 12), sid


def _max_with_sid(
    values: list[tuple[str, float | None]],
) -> tuple[float | None, str | None]:
    usable = [(sid, val) for sid, val in values if val is not None]
    if not usable:
        return None, None
    sid, val = max(usable, key=lambda item: (item[1], item[0]))
    return _sig(val, 12), sid


def _corner_powers(
    baseline_count: int,
    baseline_n: int,
    baseline_broken: int,
    tier_count: int,
    tier_n: int,
    tier_broken: int,
    alpha: float,
    bonferroni: float,
) -> dict:
    """Complete-case bounds and unequal-n exact power at both corners."""
    if not 0 <= baseline_broken <= baseline_n:
        raise ValueError("baseline_broken must be in 0..baseline_n")
    if not 0 <= tier_broken <= tier_n:
        raise ValueError("tier_broken must be in 0..tier_n")
    if not 0 <= baseline_count <= baseline_n:
        raise ValueError("baseline_count must be in 0..baseline_n")
    if not 0 <= tier_count <= tier_n:
        raise ValueError("tier_count must be in 0..tier_n")
    base_bounds = trm._complete_bounds(
        baseline_count, baseline_n, baseline_broken
    )
    tier_bounds = trm._complete_bounds(tier_count, tier_n, tier_broken)
    base_lo = int(base_bounds["lower_count"])
    base_hi = int(base_bounds["upper_count"])
    tier_lo = int(tier_bounds["lower_count"])
    tier_hi = int(tier_bounds["upper_count"])
    n0_cc = baseline_n - baseline_broken
    n1_cc = tier_n - tier_broken
    worst_dir = base_lo * n1_cc > tier_hi * n0_cc
    best_dir = base_hi * n1_cc > tier_lo * n0_cc
    worst_raw = trm._unequal_power(
        n0_cc, base_lo / n0_cc, n1_cc, tier_hi / n1_cc, alpha
    )
    worst_bonf = trm._unequal_power(
        n0_cc, base_lo / n0_cc, n1_cc, tier_hi / n1_cc, bonferroni
    )
    best_raw = trm._unequal_power(
        n0_cc, base_hi / n0_cc, n1_cc, tier_lo / n1_cc, alpha
    )
    best_bonf = trm._unequal_power(
        n0_cc, base_hi / n0_cc, n1_cc, tier_lo / n1_cc, bonferroni
    )
    return {
        "baseline_complete_n": n0_cc,
        "tier_complete_n": n1_cc,
        "baseline_complete_bounds": base_bounds,
        "tier_complete_bounds": tier_bounds,
        "worst_case_direction_preserved": worst_dir,
        "worst_case_delta_pp": _round(
            (tier_hi / n1_cc - base_lo / n0_cc) * 100.0, 4
        ),
        "best_case_direction_preserved": best_dir,
        "best_case_delta_pp": _round(
            (tier_lo / n1_cc - base_hi / n0_cc) * 100.0, 4
        ),
        "worst_case_exact_power_raw_05": _sig(worst_raw, 12),
        "worst_case_exact_power_bonferroni": _sig(worst_bonf, 12),
        "best_case_exact_power_raw_05": _sig(best_raw, 12),
        "best_case_exact_power_bonferroni": _sig(best_bonf, 12),
        "_worst_raw": worst_raw,
        "_worst_bonf": worst_bonf,
        "_best_raw": best_raw,
        "_best_bonf": best_bonf,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    robustness_audit_path: Path = DEFAULT_ROBUSTNESS_AUDIT,
    missingness_audit_path: Path = DEFAULT_MISSINGNESS_AUDIT,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
) -> dict:
    """Build the deterministic missingness-x-tag-robustness audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")

    robustness_bytes = Path(robustness_audit_path).read_bytes()
    robustness_file = json.loads(robustness_bytes.decode("utf-8"))
    if robustness_file.get("schema") != trr.SCHEMA:
        raise ValueError("robustness audit schema mismatch")
    if robustness_file.get("method") != trr.METHOD:
        raise ValueError("robustness audit method mismatch")
    missingness_bytes = Path(missingness_audit_path).read_bytes()
    missingness_file = json.loads(missingness_bytes.decode("utf-8"))
    if missingness_file.get("schema") != ma.SCHEMA:
        raise ValueError("missingness audit schema mismatch")
    if missingness_file.get("method") != ma.METHOD:
        raise ValueError("missingness audit method mismatch")

    alpha_frac = Fraction(str(alpha))
    bonf_f = float(alpha_frac / family_size)
    alpha_f = float(alpha)

    robustness_audit = trr.build_audit(
        results_path,
        evals_dir,
        alpha=alpha,
        family_size=family_size,
        target_power=target_power,
        secondary_target_power=secondary_target_power,
    )
    results_sha = robustness_audit["source_sha256"]
    if missingness_file.get("source_sha256") != results_sha:
        raise ValueError("missingness audit results.json digest mismatch")

    loaded = ma.load_grid(results_path, evals_dir)
    grid = loaded["grid"]
    if loaded["results_sha256"] != results_sha:
        raise ValueError("raw snapshot results.json digest mismatch")
    if loaded["violations"]:
        raise ValueError(
            "raw grid invariant violations: " + "; ".join(loaded["violations"])
        )
    for tier in ("D0",) + TIERS:
        tier_totals = {
            key: sum(
                grid[(tier, tag, template)][key]
                for tag in TAGS
                for template in TEMPLATES
            )
            for key in ("broken", "timeouts", "conn_err")
        }
        for key, value in tier_totals.items():
            if int(missingness_file["tiers"][tier][key]) != value:
                raise ValueError(
                    f"missingness audit {tier}/{key} mismatch: "
                    f"{missingness_file['tiers'][tier][key]} != {value}"
                )

    specs = {
        "raw_05_target_80": {
            "prefix": "raw_80",
            "alpha": alpha_f,
            "target_power": target_power,
            "observed_power_key": "exact_power_raw_05",
            "observed_resolved_key": "resolved_at_raw_80",
            "corner_suffix": "raw",
            "worst_key": "_worst_raw",
            "best_key": "_best_raw",
        },
        "raw_05_target_90": {
            "prefix": "raw_90",
            "alpha": alpha_f,
            "target_power": secondary_target_power,
            "observed_power_key": "exact_power_raw_05",
            "observed_resolved_key": "resolved_at_raw_90",
            "corner_suffix": "raw",
            "worst_key": "_worst_raw",
            "best_key": "_best_raw",
        },
        "bonferroni_05_target_80": {
            "prefix": "bonferroni_80",
            "alpha": bonf_f,
            "target_power": target_power,
            "observed_power_key": "exact_power_bonferroni",
            "observed_resolved_key": "resolved_at_bonferroni_80",
            "corner_suffix": "bonferroni",
            "worst_key": "_worst_bonf",
            "best_key": "_best_bonf",
        },
    }

    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    observed_power_cases = 0
    observed_power_max_diff = 0.0
    for comparison in robustness_audit["comparisons"]:
        cid = comparison["comparison"]
        tier = comparison["tier"]
        metric = comparison["metric"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            sid = row["slice"]
            template = row["kept_template"]
            if row["comparison"] != cid or row["tier"] != tier:
                raise ValueError(f"robustness row identity mismatch for {sid}")
            full_k0 = int(row["baseline_count"])
            full_k1 = int(row["tier_count"])
            full_n0 = sum(
                int(grid[("D0", tag, template)]["n"]) for tag in TAGS
            )
            full_n1 = sum(
                int(grid[(tier, tag, template)]["n"]) for tag in TAGS
            )
            grid_k0 = sum(
                int(grid[("D0", tag, template)][metric]) for tag in TAGS
            )
            grid_k1 = sum(
                int(grid[(tier, tag, template)][metric]) for tag in TAGS
            )
            if (
                grid_k0 != full_k0
                or grid_k1 != full_k1
                or full_n0 != int(row["baseline_n"])
                or full_n1 != int(row["tier_n"])
            ):
                raise ValueError(f"raw grid full-slice counts mismatch for {sid}")

            scenarios_by_kind: dict[str, dict[str, dict]] = {
                "leave_one_tag_out": {},
                "single_tag_only": {},
            }
            for kind in SCENARIO_KINDS:
                source_map = row[kind]
                for key in TAGS:
                    source_rec = source_map[key]
                    if kind == "leave_one_tag_out":
                        kept_tags = tuple(tag for tag in TAGS if tag != key)
                        expected_n = LOTO_N_PER_ARM
                        scen = f"{sid}@drop={key}"
                        dropped_tag = key
                        kept_tag = None
                        expected_key = "dropped_tag"
                    else:
                        kept_tags = (key,)
                        expected_n = SINGLE_TAG_N_PER_ARM
                        scen = f"{sid}@only={key}"
                        dropped_tag = None
                        kept_tag = key
                        expected_key = "kept_tag"
                    if source_rec.get(expected_key) != key:
                        raise ValueError(
                            f"scenario tag mismatch for {sid}/{kind}/{key}"
                        )
                    k0 = sum(
                        int(grid[("D0", tag, template)][metric])
                        for tag in kept_tags
                    )
                    k1 = sum(
                        int(grid[(tier, tag, template)][metric])
                        for tag in kept_tags
                    )
                    n0 = sum(
                        int(grid[("D0", tag, template)]["n"])
                        for tag in kept_tags
                    )
                    n1 = sum(
                        int(grid[(tier, tag, template)]["n"])
                        for tag in kept_tags
                    )
                    b0 = sum(
                        int(grid[("D0", tag, template)]["broken"])
                        for tag in kept_tags
                    )
                    b1 = sum(
                        int(grid[(tier, tag, template)]["broken"])
                        for tag in kept_tags
                    )
                    if n0 != expected_n or n1 != expected_n:
                        raise ValueError(
                            f"scenario arm size mismatch for {scen}: "
                            f"{n0}/{n1} != {expected_n}"
                        )
                    if (
                        k0 != int(source_rec["baseline_count"])
                        or k1 != int(source_rec["tier_count"])
                        or n0 != int(source_rec["baseline_n"])
                        or n1 != int(source_rec["tier_n"])
                    ):
                        raise ValueError(
                            f"scenario counts mismatch against robustness "
                            f"audit for {scen}"
                        )
                    observed_raw = trm._unequal_power(
                        n0, k0 / n0, n1, k1 / n1, alpha_f
                    )
                    observed_bonf = trm._unequal_power(
                        n0, k0 / n0, n1, k1 / n1, bonf_f
                    )
                    observed_power_cases += 2
                    observed_power_max_diff = max(
                        observed_power_max_diff,
                        abs(observed_raw - float(source_rec["exact_power_raw_05"])),
                        abs(
                            observed_bonf
                            - float(source_rec["exact_power_bonferroni"])
                        ),
                    )
                    if (
                        abs(
                            observed_raw
                            - float(source_rec["exact_power_raw_05"])
                        )
                        > 1e-9
                        or abs(
                            observed_bonf
                            - float(source_rec["exact_power_bonferroni"])
                        )
                        > 1e-9
                    ):
                        raise ValueError(
                            f"observed exact power mismatch for {scen}"
                        )
                    observed_resolved = {
                        "raw_80": observed_raw >= target_power - POWER_TOL,
                        "raw_90": (
                            observed_raw
                            >= secondary_target_power - POWER_TOL
                        ),
                        "bonferroni_80": (
                            observed_bonf >= target_power - POWER_TOL
                        ),
                    }
                    if (
                        observed_resolved["raw_80"]
                        is not bool(source_rec["resolved_at_raw_80"])
                        or observed_resolved["raw_90"]
                        is not bool(source_rec["resolved_at_raw_90"])
                        or observed_resolved["bonferroni_80"]
                        is not bool(source_rec["resolved_at_bonferroni_80"])
                    ):
                        raise ValueError(
                            f"observed resolution flag mismatch for {scen}"
                        )
                    observed_dir = k0 * n1 > k1 * n0
                    if observed_dir is not bool(source_rec["direction_preserved"]):
                        raise ValueError(
                            f"observed direction mismatch for {scen}"
                        )

                    corner = _corner_powers(
                        k0,
                        n0,
                        b0,
                        k1,
                        n1,
                        b1,
                        alpha_f,
                        bonf_f,
                    )
                    by_target: dict[str, dict] = {}
                    for target_key, spec in specs.items():
                        prefix = spec["prefix"]
                        obs_power = (
                            observed_bonf
                            if prefix == "bonferroni_80"
                            else observed_raw
                        )
                        worst_power = float(corner[spec["worst_key"]])
                        best_power = float(corner[spec["best_key"]])
                        obs_res = bool(observed_resolved[prefix])
                        worst_res = (
                            worst_power >= spec["target_power"] - POWER_TOL
                        )
                        best_res = (
                            best_power >= spec["target_power"] - POWER_TOL
                        )
                        by_target[target_key] = {
                            "alpha": _sig(spec["alpha"], 10),
                            "target_power": spec["target_power"],
                            "observed_exact_power": _sig(obs_power, 12),
                            "observed_resolved": obs_res,
                            "worst_case_exact_power": _sig(worst_power, 12),
                            "best_case_exact_power": _sig(best_power, 12),
                            "worst_case_resolved": worst_res,
                            "best_case_resolved": best_res,
                            "classification": trm._classify(
                                obs_res, worst_res, best_res
                            ),
                        }
                    public_corner = {
                        key: value
                        for key, value in corner.items()
                        if not key.startswith("_")
                    }
                    scenario_record = {
                        "scenario": scen,
                        "kind": kind,
                        "dropped_tag": dropped_tag,
                        "kept_tag": kept_tag,
                        "kept_tags": list(kept_tags),
                        "slice": sid,
                        "comparison": cid,
                        "tier": tier,
                        "metric": metric,
                        "kept_template": template,
                        "baseline_count": k0,
                        "baseline_n": n0,
                        "tier_count": k1,
                        "tier_n": n1,
                        "baseline_broken": b0,
                        "tier_broken": b1,
                        "observed_direction_preserved": observed_dir,
                        **public_corner,
                        "resolution_under_missingness": by_target,
                    }
                    scenarios_by_kind[kind][key] = scenario_record

            record = {
                "slice": sid,
                "comparison": cid,
                "tier": tier,
                "metric": metric,
                "kept_template": template,
                "baseline_count": full_k0,
                "baseline_n": int(row["baseline_n"]),
                "tier_count": full_k1,
                "tier_n": int(row["tier_n"]),
                "leave_one_tag_out": scenarios_by_kind["leave_one_tag_out"],
                "single_tag_only": scenarios_by_kind["single_tag_only"],
            }
            slices.append(record)
            flat.append((sid, record))
        comparisons.append(
            {
                "comparison": cid,
                "tier": tier,
                "metric": metric,
                "template_slices": slices,
            }
        )

    if len(flat) != 24:
        raise ValueError(f"expected 24 template slices, got {len(flat)}")

    all_scenarios: dict[str, list[tuple[str, dict]]] = {
        "leave_one_tag_out": [],
        "single_tag_only": [],
    }
    for _, row in flat:
        for kind in SCENARIO_KINDS:
            for rec in row[kind].values():
                all_scenarios[kind].append((rec["scenario"], rec))
    for kind in SCENARIO_KINDS:
        if len(all_scenarios[kind]) != 72:
            raise ValueError(
                f"expected 72 {kind} scenarios, got {len(all_scenarios[kind])}"
            )

    summary: dict = {
        "template_slices": len(flat),
        "total_scenarios": len(all_scenarios["leave_one_tag_out"])
        + len(all_scenarios["single_tag_only"]),
        "model_tags": list(TAGS),
        "n_per_tag_block": N_PER_TAG_BLOCK,
        "loto_scenarios": len(all_scenarios["leave_one_tag_out"]),
        "loto_n_per_arm": LOTO_N_PER_ARM,
        "single_tag_scenarios": len(all_scenarios["single_tag_only"]),
        "single_tag_n_per_arm": SINGLE_TAG_N_PER_ARM,
        "total_broken_trials": int(missingness_file["summary"]["broken_total"]),
    }
    for kind, kind_prefix in (
        ("leave_one_tag_out", "loto"),
        ("single_tag_only", "single_tag"),
    ):
        entries = all_scenarios[kind]
        summary.update(
            {
                f"{kind_prefix}_scenarios_with_baseline_broken": sum(
                    1 for _, rec in entries if rec["baseline_broken"] > 0
                ),
                f"{kind_prefix}_scenarios_with_tier_broken": sum(
                    1 for _, rec in entries if rec["tier_broken"] > 0
                ),
                f"{kind_prefix}_scenarios_with_any_broken": sum(
                    1
                    for _, rec in entries
                    if rec["baseline_broken"] > 0 or rec["tier_broken"] > 0
                ),
                f"{kind_prefix}_baseline_broken_min": min(
                    rec["baseline_broken"] for _, rec in entries
                ),
                f"{kind_prefix}_baseline_broken_max": max(
                    rec["baseline_broken"] for _, rec in entries
                ),
                f"{kind_prefix}_tier_broken_min": min(
                    rec["tier_broken"] for _, rec in entries
                ),
                f"{kind_prefix}_tier_broken_max": max(
                    rec["tier_broken"] for _, rec in entries
                ),
                f"{kind_prefix}_baseline_complete_n_min": min(
                    rec["baseline_complete_n"] for _, rec in entries
                ),
                f"{kind_prefix}_baseline_complete_n_max": max(
                    rec["baseline_complete_n"] for _, rec in entries
                ),
                f"{kind_prefix}_tier_complete_n_min": min(
                    rec["tier_complete_n"] for _, rec in entries
                ),
                f"{kind_prefix}_tier_complete_n_max": max(
                    rec["tier_complete_n"] for _, rec in entries
                ),
                f"{kind_prefix}_worst_case_direction_preserved_count": sum(
                    1
                    for _, rec in entries
                    if rec["worst_case_direction_preserved"]
                ),
                f"{kind_prefix}_worst_case_direction_reversed_count": sum(
                    1
                    for _, rec in entries
                    if not rec["worst_case_direction_preserved"]
                ),
                f"{kind_prefix}_worst_case_direction_reversed_scenarios": [
                    scen
                    for scen, rec in entries
                    if not rec["worst_case_direction_preserved"]
                ],
                f"{kind_prefix}_best_case_direction_preserved_count": sum(
                    1
                    for _, rec in entries
                    if rec["best_case_direction_preserved"]
                ),
                f"{kind_prefix}_best_case_direction_reversed_count": sum(
                    1
                    for _, rec in entries
                    if not rec["best_case_direction_preserved"]
                ),
                f"{kind_prefix}_best_case_direction_reversed_scenarios": [
                    scen
                    for scen, rec in entries
                    if not rec["best_case_direction_preserved"]
                ],
            }
        )
        wd_min, wd_min_sid = _min_with_sid(
            [
                (scen, float(rec["worst_case_delta_pp"]))
                for scen, rec in entries
            ]
        )
        wd_max, wd_max_sid = _max_with_sid(
            [
                (scen, float(rec["worst_case_delta_pp"]))
                for scen, rec in entries
            ]
        )
        bd_min, bd_min_sid = _min_with_sid(
            [
                (scen, float(rec["best_case_delta_pp"]))
                for scen, rec in entries
            ]
        )
        bd_max, bd_max_sid = _max_with_sid(
            [
                (scen, float(rec["best_case_delta_pp"]))
                for scen, rec in entries
            ]
        )
        summary.update(
            {
                f"{kind_prefix}_worst_case_delta_pp_min": wd_min,
                f"{kind_prefix}_worst_case_delta_pp_min_scenario": wd_min_sid,
                f"{kind_prefix}_worst_case_delta_pp_max": wd_max,
                f"{kind_prefix}_worst_case_delta_pp_max_scenario": wd_max_sid,
                f"{kind_prefix}_best_case_delta_pp_min": bd_min,
                f"{kind_prefix}_best_case_delta_pp_min_scenario": bd_min_sid,
                f"{kind_prefix}_best_case_delta_pp_max": bd_max,
                f"{kind_prefix}_best_case_delta_pp_max_scenario": bd_max_sid,
            }
        )
        for target_key, spec in specs.items():
            prefix = spec["prefix"]
            rows = [
                (scen, rec["resolution_under_missingness"][target_key])
                for scen, rec in entries
            ]
            observed_resolved = [
                (scen, rr)
                for scen, rr in rows
                if rr["observed_resolved"]
            ]
            worst_resolved = [
                (scen, rr)
                for scen, rr in rows
                if rr["worst_case_resolved"]
            ]
            best_resolved = [
                (scen, rr) for scen, rr in rows if rr["best_case_resolved"]
            ]
            by_class: dict[str, list[str]] = {
                cls: [
                    scen
                    for scen, rr in rows
                    if rr["classification"] == cls
                ]
                for cls in CLASSIFICATIONS
            }
            min_worst, min_worst_sid = _min_with_sid(
                [
                    (scen, float(rr["worst_case_exact_power"]))
                    for scen, rr in rows
                ]
            )
            max_best, max_best_sid = _max_with_sid(
                [
                    (scen, float(rr["best_case_exact_power"]))
                    for scen, rr in rows
                ]
            )
            drops = [
                (
                    scen,
                    float(rr["observed_exact_power"])
                    - float(rr["worst_case_exact_power"]),
                )
                for scen, rr in observed_resolved
            ]
            max_drop, max_drop_sid = _max_with_sid(drops)
            min_worst_obs, min_worst_obs_sid = _min_with_sid(
                [
                    (scen, float(rr["worst_case_exact_power"]))
                    for scen, rr in observed_resolved
                ]
            )
            by_tag = {}
            for tag in TAGS:
                tag_rows = [
                    (scen, rr)
                    for scen, rr in rows
                    if (
                        scen.endswith(f"@drop={tag}")
                        if kind == "leave_one_tag_out"
                        else scen.endswith(f"@only={tag}")
                    )
                ]
                by_tag[tag] = {
                    cls: sum(
                        1
                        for _, rr in tag_rows
                        if rr["classification"] == cls
                    )
                    for cls in CLASSIFICATIONS
                }
            summary.update(
                {
                    f"{kind_prefix}_{prefix}_observed_resolved_count": len(
                        observed_resolved
                    ),
                    f"{kind_prefix}_{prefix}_observed_unresolved_count": (
                        len(rows) - len(observed_resolved)
                    ),
                    f"{kind_prefix}_{prefix}_worst_case_resolved_count": len(
                        worst_resolved
                    ),
                    f"{kind_prefix}_{prefix}_best_case_resolved_count": len(
                        best_resolved
                    ),
                    f"{kind_prefix}_{prefix}_robustly_resolved_count": len(
                        by_class["robustly_resolved"]
                    ),
                    f"{kind_prefix}_{prefix}_fragile_to_worst_case_count": len(
                        by_class["fragile_to_worst_case_missingness"]
                    ),
                    f"{kind_prefix}_{prefix}_fragile_to_worst_case_scenarios": (
                        by_class["fragile_to_worst_case_missingness"]
                    ),
                    f"{kind_prefix}_{prefix}_unresolved_at_both_corners_count": len(
                        by_class["unresolved_at_both_corners"]
                    ),
                    f"{kind_prefix}_{prefix}_unresolved_at_both_corners_scenarios": (
                        by_class["unresolved_at_both_corners"]
                    ),
                    f"{kind_prefix}_{prefix}_unresolved_at_worst_resolvable_at_best_count": len(
                        by_class["unresolved_at_worst_resolvable_at_best"]
                    ),
                    f"{kind_prefix}_{prefix}_unresolved_at_worst_resolvable_at_best_scenarios": (
                        by_class["unresolved_at_worst_resolvable_at_best"]
                    ),
                    f"{kind_prefix}_{prefix}_classification_by_tag": by_tag,
                    f"{kind_prefix}_{prefix}_worst_case_power_min": min_worst,
                    f"{kind_prefix}_{prefix}_worst_case_power_min_scenario": min_worst_sid,
                    f"{kind_prefix}_{prefix}_best_case_power_max": max_best,
                    f"{kind_prefix}_{prefix}_best_case_power_max_scenario": max_best_sid,
                    f"{kind_prefix}_{prefix}_max_observed_to_worst_power_drop": max_drop,
                    f"{kind_prefix}_{prefix}_max_observed_to_worst_power_drop_scenario": max_drop_sid,
                    f"{kind_prefix}_{prefix}_worst_case_power_min_among_observed_resolved": min_worst_obs,
                    f"{kind_prefix}_{prefix}_worst_case_power_min_among_observed_resolved_scenario": min_worst_obs_sid,
                }
            )
            robustness_key = (
                f"{kind_prefix}_resolved_{prefix}_count"
            )
            if int(robustness_audit["summary"][robustness_key]) != len(
                observed_resolved
            ):
                raise ValueError(
                    f"observed resolved count mismatch against robustness "
                    f"audit for {kind_prefix}/{prefix}"
                )

    partial_identification = {
        "broken_field": "parse_failed",
        "scenario_rule": (
            "leave-one-tag-out drops one model-tag block from both arms "
            "(nominal n=80/arm); single-tag keeps one tag block in both arms "
            "(nominal n=40/arm)"
        ),
        "complete_case_rule": (
            "observed successes k over n trials with b broken trials give "
            "complete-case count bounds [max(0, k-b), min(k, n-b)] over n-b"
        ),
        "worst_case_corner": "baseline at lower bound, tier at upper bound",
        "best_case_corner": "baseline at upper bound, tier at lower bound",
        "classification_rule": {
            "robustly_resolved": "observed and worst-case both resolved",
            "fragile_to_worst_case_missingness": (
                "observed resolved, worst-case unresolved"
            ),
            "unresolved_at_worst_resolvable_at_best": (
                "observed and worst-case unresolved, best-case resolved"
            ),
            "unresolved_at_both_corners": (
                "observed, worst-case and best-case all unresolved"
            ),
        },
    }

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": results_sha,
        "source_template_resolution_robustness_audit": (
            "docs/template_resolution_robustness_audit.json"
        ),
        "source_template_resolution_robustness_sha256": hashlib.sha256(
            robustness_bytes
        ).hexdigest(),
        "source_missingness_audit": "docs/missingness_audit.json",
        "source_missingness_sha256": hashlib.sha256(
            missingness_bytes
        ).hexdigest(),
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "prompt_templates": list(TEMPLATES),
        "model_tags": list(TAGS),
        "scenario_kinds": list(SCENARIO_KINDS),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "n_per_tag_block": N_PER_TAG_BLOCK,
        "loto_n_per_arm": LOTO_N_PER_ARM,
        "single_tag_n_per_arm": SINGLE_TAG_N_PER_ARM,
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
        "partial_identification": partial_identification,
        "reference": {
            "power_module": "scripts/power.py",
            "missingness_module": "scripts/missingness_audit.py",
            "resolution_module": "scripts/template_resolution_audit.py",
            "resolution_missingness_module": (
                "scripts/template_resolution_missingness_audit.py"
            ),
            "resolution_robustness_module": (
                "scripts/template_resolution_robustness_audit.py"
            ),
            "observed_power_validation_cases": observed_power_cases,
            "observed_power_max_abs_diff": _sig(
                observed_power_max_diff, 6
            ),
            "full_slice_engine_validation_max_abs_diff": _sig(
                trm._validate_power_engine(), 6
            ),
        },
        "caveats": [
            (
                "Broken samples are still scored on tool calls; the raw "
                "snapshots do not record whether a broken trial was also a "
                "success, so complete-case bounds are partial-identification "
                "corridors rather than confidence intervals."
            ),
            (
                "The worst-case corner is a conservative adversarial imputation "
                "for tier rate < baseline rate; the best-case corner is the "
                "mirror most-favourable imputation, not a likely estimate."
            ),
            (
                "After tag deletion or isolation the nominal observed arm sizes "
                "are n=80 (leave-one-tag-out) and n=40 (single-tag), and "
                "complete-case arm sizes differ further once broken trials are "
                "removed; power is therefore recomputed with unequal-n exact "
                "Fisher tails at every scenario."
            ),
            (
                "Templates and model-tag blocks are deterministic design labels, "
                "not random samples; missingness is confined to the observed "
                "broken trials in the 30 raw snapshots."
            ),
            (
                "A scenario unresolved at a corner does not prove absence of an "
                "effect, and resolution at a corner does not prove the reported "
                "effect size; this audit does not replace pooled Fisher, "
                "missingness_audit, template_resolution_robustness_audit, "
                "template_resolution_missingness_audit, "
                "template_resolution_fragility_audit, missingness-corner "
                "fragility or batch audits."
            ),
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution missingness robustness audit ({SCHEMA})",
        "scenario                                      kind  broken b/t  "
        "worst raw/bonf  best raw/bonf  class raw80/bonf80",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            for kind in SCENARIO_KINDS:
                for rec in row[kind].values():
                    res = rec["resolution_under_missingness"]
                    raw = res["raw_05_target_80"]
                    bonf = res["bonferroni_05_target_80"]
                    lines.append(
                        f"{rec['scenario']:<45} "
                        f"{kind:<5} "
                        f"{rec['baseline_broken']:>2}/{rec['tier_broken']:<2}  "
                        f"{raw['worst_case_exact_power']:>8.4f}/"
                        f"{bonf['worst_case_exact_power']:>8.4f}  "
                        f"{raw['best_case_exact_power']:>8.4f}/"
                        f"{bonf['best_case_exact_power']:>8.4f}  "
                        f"{raw['classification']}/{bonf['classification']}"
                    )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"scenarios={sm['total_scenarios']} "
        f"(loto={sm['loto_scenarios']}, single={sm['single_tag_scenarios']}); "
        f"loto robust/fragile/both/worst-best raw80="
        f"{sm['loto_raw_80_robustly_resolved_count']}/"
        f"{sm['loto_raw_80_fragile_to_worst_case_count']}/"
        f"{sm['loto_raw_80_unresolved_at_both_corners_count']}/"
        f"{sm['loto_raw_80_unresolved_at_worst_resolvable_at_best_count']}; "
        f"loto bonf80 robust/fragile/both/worst-best="
        f"{sm['loto_bonferroni_80_robustly_resolved_count']}/"
        f"{sm['loto_bonferroni_80_fragile_to_worst_case_count']}/"
        f"{sm['loto_bonferroni_80_unresolved_at_both_corners_count']}/"
        f"{sm['loto_bonferroni_80_unresolved_at_worst_resolvable_at_best_count']}; "
        f"single robust/both raw80="
        f"{sm['single_tag_raw_80_robustly_resolved_count']}/"
        f"{sm['single_tag_raw_80_unresolved_at_both_corners_count']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Prompt-template resolution missingness robustness across "
            "model-tag scenarios."
        )
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--robustness-audit",
        type=Path,
        default=DEFAULT_ROBUSTNESS_AUDIT,
    )
    parser.add_argument(
        "--missingness-audit",
        type=Path,
        default=DEFAULT_MISSINGNESS_AUDIT,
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
    parser.add_argument("--write", action="store_true", help="write the audit JSON")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.evals_dir,
            args.robustness_audit,
            args.missingness_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            "template_resolution_missingness_robustness_audit: cannot build "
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
            "template_resolution_missingness_robustness_audit: missing "
            f"{args.out}; run python "
            "scripts/template_resolution_missingness_robustness_audit.py "
            "--write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            "template_resolution_missingness_robustness_audit: drift detected "
            f"in {args.out}; run python "
            "scripts/template_resolution_missingness_robustness_audit.py "
            "--write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
