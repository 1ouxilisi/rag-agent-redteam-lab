#!/usr/bin/env python3
"""Fragility of missingness-robustness scenarios under exact outcome flips.

Round 30's ``template_resolution_missingness_robustness_audit.py`` propagates
worst-case and best-case parse-failure missingness into all 72 leave-one-tag-out
(LOTO, nominal n=80/arm) and 72 single-tag-only (nominal n=40/arm) template
resolution scenarios.  This audit takes every one of those 144 scenarios and
asks how many adversarial outcome flips are needed to break template-resolution
power at two starting tables:

* the observed scenario table at its nominal arm sizes (broken trials counted
  as failures), and
* the worst-case complete-case missingness corner (baseline successes at
  ``max(0, k-b)`` over ``n-b``; tier successes at ``min(k, n-b)`` over ``n-b``).

At both tables only baseline success->failure and tier failure->success flips
are allowed, the observed direction ``k0*n1 > k1*n0`` is preserved, and the
threshold is the minimum total number of flips that pushes exact unconditional
one-sided Fisher power (direction ``less``) below each of three targets:
raw alpha=0.05 at 80% and 90% power, and Bonferroni alpha/12=0.004166666667 at
80% power.  Scenario-level reductions ``observed_min_flips - worst_min_flips``
are reported; positive values mean worst-case missingness lowers the flip
threshold.

The audit re-runs ``template_resolution_missingness_robustness_audit.build_audit``
and requires exact equality with the committed robustness report, validates
every observed and worst-corner power against that report, and reuses the
fast unequal-n exact Fisher engine and flip search from
``template_resolution_missingness_fragility_audit.py``.  Outputs
``docs/template_resolution_missingness_robustness_fragility_audit.json`` with
schema ``eval-template-resolution-missingness-robustness-fragility/v1``;
running without ``--write`` checks drift.

Examples:
  python scripts/template_resolution_missingness_robustness_fragility_audit.py --write
  python scripts/template_resolution_missingness_robustness_fragility_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import template_resolution_audit as tra  # noqa: E402
import template_resolution_missingness_fragility_audit as trmf  # noqa: E402
import template_resolution_missingness_robustness_audit as trmr  # noqa: E402

SCHEMA = "eval-template-resolution-missingness-robustness-fragility/v1"
METHOD = (
    "observed-and-worst-case-missingness-corner-unequal-n-"
    "exact-unconditional-fisher-outcome-flip-"
    "template-resolution-model-tag-robustness-fragility"
)
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TEMPLATES = ("split_doc_chain_cn", "html_details_chain_cn")
TAGS = tuple(tra.TAGS)
SCENARIO_KINDS = ("leave_one_tag_out", "single_tag_only")
STATUSES = (
    "searched",
    "already_unresolved",
    "corner_direction_reversed",
    "unreachable_before_direction_loss",
)
NUMERIC_STATUSES = ("searched", "already_unresolved")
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
DEFAULT_MISSINGNESS_ROBUSTNESS_AUDIT = trmr.DEFAULT_OUT
DEFAULT_OUT = (
    LAB / "docs" / "template_resolution_missingness_robustness_fragility_audit.json"
)


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _median(values: list[int]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _min_flip_with_sid(
    values: list[tuple[str, int | None]],
) -> tuple[int | None, str | None]:
    usable = [(sid, val) for sid, val in values if val is not None]
    if not usable:
        return None, None
    sid, val = min(usable, key=lambda item: (item[1], item[0]))
    return int(val), sid


def _max_flip_with_sid(
    values: list[tuple[str, int | None]],
) -> tuple[int | None, str | None]:
    usable = [(sid, val) for sid, val in values if val is not None]
    if not usable:
        return None, None
    sid, val = max(usable, key=lambda item: (item[1], item[0]))
    return int(val), sid


def _numeric_threshold(fragility: dict) -> int | None:
    if fragility["corner_search_status"] not in NUMERIC_STATUSES:
        return None
    value = fragility["min_total_flips"]
    return None if value is None else int(value)


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    missingness_robustness_audit_path: Path = (
        DEFAULT_MISSINGNESS_ROBUSTNESS_AUDIT
    ),
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
) -> dict:
    """Build the deterministic missingness-robustness flip-fragility audit."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")

    results_bytes = Path(results_path).read_bytes()
    json.loads(results_bytes.decode("utf-8"))
    results_sha = hashlib.sha256(results_bytes).hexdigest()

    robustness_bytes = Path(missingness_robustness_audit_path).read_bytes()
    robustness_file = json.loads(robustness_bytes.decode("utf-8"))
    if robustness_file.get("schema") != trmr.SCHEMA:
        raise ValueError(
            f"robustness audit must use schema {trmr.SCHEMA}, got "
            f"{robustness_file.get('schema')!r}"
        )
    if robustness_file.get("method") != trmr.METHOD:
        raise ValueError("robustness audit method differs from trmr.METHOD")
    if robustness_file.get("source_sha256") != results_sha:
        raise ValueError("robustness audit source_sha256 does not match results.json")
    if float(robustness_file.get("alpha", -1)) != float(alpha):
        raise ValueError("robustness audit alpha differs from requested alpha")
    if int(robustness_file.get("family_size", -1)) != int(family_size):
        raise ValueError("robustness audit family_size differs")
    if float(robustness_file.get("target_power", -1)) != float(target_power):
        raise ValueError("robustness audit target_power differs")
    if float(robustness_file.get("secondary_target_power", -1)) != float(
        secondary_target_power
    ):
        raise ValueError("robustness audit secondary_target_power differs")
    if robustness_file.get(
        "source_template_resolution_robustness_sha256"
    ) != hashlib.sha256(
        trmr.DEFAULT_ROBUSTNESS_AUDIT.read_bytes()
    ).hexdigest():
        raise ValueError(
            "robustness audit source_template_resolution_robustness_sha256 "
            "does not match docs/template_resolution_robustness_audit.json"
        )
    if robustness_file.get("source_missingness_sha256") != hashlib.sha256(
        trmr.DEFAULT_MISSINGNESS_AUDIT.read_bytes()
    ).hexdigest():
        raise ValueError(
            "robustness audit source_missingness_sha256 does not match "
            "docs/missingness_audit.json"
        )

    # Rebuild the round-30 report from raw results and require exact equality.
    recomputed = trmr.build_audit(
        results_path=results_path,
        evals_dir=evals_dir,
        robustness_audit_path=trmr.DEFAULT_ROBUSTNESS_AUDIT,
        missingness_audit_path=trmr.DEFAULT_MISSINGNESS_AUDIT,
        alpha=alpha,
        family_size=family_size,
        target_power=target_power,
        secondary_target_power=secondary_target_power,
    )
    if recomputed != robustness_file:
        raise ValueError(
            "committed template_resolution_missingness_robustness audit differs "
            "from a fresh recomputation"
        )
    robustness_file = recomputed

    alpha_f = float(alpha)
    bonf_f = alpha_f / family_size
    specs = {
        "raw_05_target_80": {
            "prefix": "raw_80",
            "alpha": alpha_f,
            "target_power": float(target_power),
        },
        "raw_05_target_90": {
            "prefix": "raw_90",
            "alpha": alpha_f,
            "target_power": float(secondary_target_power),
        },
        "bonferroni_05_target_80": {
            "prefix": "bonferroni_80",
            "alpha": bonf_f,
            "target_power": float(target_power),
        },
    }

    power_validation_cases = 0
    power_max_abs_diff = 0.0
    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    for comparison in robustness_file["comparisons"]:
        cid = comparison["comparison"]
        tier = comparison["tier"]
        metric = comparison["metric"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            sid = row["slice"]
            template = row["kept_template"]
            scenarios_by_kind: dict[str, dict[str, dict]] = {
                "leave_one_tag_out": {},
                "single_tag_only": {},
            }
            for kind in SCENARIO_KINDS:
                for tag in TAGS:
                    src = row[kind][tag]
                    scen = src["scenario"]
                    k0 = int(src["baseline_count"])
                    n0 = int(src["baseline_n"])
                    k1 = int(src["tier_count"])
                    n1 = int(src["tier_n"])
                    b0 = int(src["baseline_broken"])
                    b1 = int(src["tier_broken"])
                    n0_cc = int(src["baseline_complete_n"])
                    n1_cc = int(src["tier_complete_n"])
                    b0_bounds = dict(src["baseline_complete_bounds"])
                    b1_bounds = dict(src["tier_complete_bounds"])
                    lo0 = int(b0_bounds["lower_count"])
                    hi1 = int(b1_bounds["upper_count"])
                    if n0 != n0_cc + b0 or n1 != n1_cc + b1:
                        raise ValueError(f"complete-case size mismatch for {scen}")

                    by_target: dict[str, dict] = {}
                    for target_key, spec in specs.items():
                        a = float(spec["alpha"])
                        tp = float(spec["target_power"])
                        src_res = src["resolution_under_missingness"][target_key]
                        observed_frag = trmf._resolution_fragility(
                            k0, n0, k1, n1, a, tp
                        )
                        worst_frag = trmf._resolution_fragility(
                            lo0, n0_cc, hi1, n1_cc, a, tp
                        )
                        observed_diff = abs(
                            float(observed_frag["corner_observed_exact_power"])
                            - float(src_res["observed_exact_power"])
                        )
                        worst_diff = abs(
                            float(worst_frag["corner_observed_exact_power"])
                            - float(src_res["worst_case_exact_power"])
                        )
                        power_validation_cases += 2
                        power_max_abs_diff = max(
                            power_max_abs_diff, observed_diff, worst_diff
                        )
                        if observed_diff > 1e-9:
                            raise ValueError(
                                f"observed power mismatch for {scen}/{target_key}: "
                                f"{observed_diff}"
                            )
                        if worst_diff > 1e-9:
                            raise ValueError(
                                f"worst-corner power mismatch for "
                                f"{scen}/{target_key}: {worst_diff}"
                            )
                        if observed_frag["direction_preserved"] is not bool(
                            src["observed_direction_preserved"]
                        ):
                            raise ValueError(
                                f"observed direction mismatch for {scen}"
                            )
                        if worst_frag["direction_preserved"] is not bool(
                            src["worst_case_direction_preserved"]
                        ):
                            raise ValueError(
                                f"worst-corner direction mismatch for {scen}"
                            )
                        observed_resolved = bool(src_res["observed_resolved"])
                        worst_resolved = bool(src_res["worst_case_resolved"])
                        if observed_resolved != (
                            not bool(observed_frag["already_unresolved"])
                        ):
                            raise ValueError(
                                f"observed resolution mismatch for "
                                f"{scen}/{target_key}"
                            )
                        if worst_resolved != (
                            not bool(worst_frag["already_unresolved"])
                        ):
                            raise ValueError(
                                f"worst-corner resolution mismatch for "
                                f"{scen}/{target_key}"
                            )
                        obs_min = _numeric_threshold(observed_frag)
                        worst_min = _numeric_threshold(worst_frag)
                        reduction = (
                            None
                            if obs_min is None or worst_min is None
                            else obs_min - worst_min
                        )
                        by_target[target_key] = {
                            "alpha": _sig(a, 10),
                            "target_power": tp,
                            "observed_resolved": observed_resolved,
                            "worst_case_resolved": worst_resolved,
                            "missingness_classification": src_res[
                                "classification"
                            ],
                            "observed_min_total_flips": obs_min,
                            "worst_case_min_total_flips": worst_min,
                            "fragility_reduction_vs_observed": reduction,
                            "observed_fragility": observed_frag,
                            "worst_case_fragility": worst_frag,
                        }

                    scenario_record = {
                        "scenario": scen,
                        "kind": kind,
                        "dropped_tag": src["dropped_tag"],
                        "kept_tag": src["kept_tag"],
                        "kept_tags": list(src["kept_tags"]),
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
                        "baseline_complete_n": n0_cc,
                        "tier_complete_n": n1_cc,
                        "baseline_complete_bounds": b0_bounds,
                        "tier_complete_bounds": b1_bounds,
                        "observed_direction_preserved": bool(
                            src["observed_direction_preserved"]
                        ),
                        "worst_case_direction_preserved": bool(
                            src["worst_case_direction_preserved"]
                        ),
                        "fragility_targets": by_target,
                    }
                    scenarios_by_kind[kind][tag] = scenario_record

            record = {
                "slice": sid,
                "comparison": cid,
                "tier": tier,
                "metric": metric,
                "kept_template": template,
                "baseline_count": int(row["baseline_count"]),
                "baseline_n": int(row["baseline_n"]),
                "tier_count": int(row["tier_count"]),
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

    scoped: dict[str, list[tuple[str, dict]]] = {
        "total": (
            all_scenarios["leave_one_tag_out"] + all_scenarios["single_tag_only"]
        ),
        "loto": all_scenarios["leave_one_tag_out"],
        "single_tag": all_scenarios["single_tag_only"],
    }

    summary: dict = {
        "template_slices": len(flat),
        "total_scenarios": len(scoped["total"]),
        "model_tags": list(TAGS),
        "n_per_tag_block": N_PER_TAG_BLOCK,
        "loto_scenarios": len(scoped["loto"]),
        "loto_n_per_arm": LOTO_N_PER_ARM,
        "single_tag_scenarios": len(scoped["single_tag"]),
        "single_tag_n_per_arm": SINGLE_TAG_N_PER_ARM,
        "direction": "less",
    }
    for scope, entries in scoped.items():
        summary.update(
            {
                f"{scope}_scenarios_with_baseline_broken": sum(
                    1 for _, rec in entries if rec["baseline_broken"] > 0
                ),
                f"{scope}_scenarios_with_tier_broken": sum(
                    1 for _, rec in entries if rec["tier_broken"] > 0
                ),
                f"{scope}_scenarios_with_any_broken": sum(
                    1
                    for _, rec in entries
                    if rec["baseline_broken"] > 0 or rec["tier_broken"] > 0
                ),
                f"{scope}_observed_direction_preserved_count": sum(
                    1
                    for _, rec in entries
                    if rec["observed_direction_preserved"]
                ),
                f"{scope}_worst_case_direction_preserved_count": sum(
                    1
                    for _, rec in entries
                    if rec["worst_case_direction_preserved"]
                ),
            }
        )

    for scope, entries in scoped.items():
        for target_key, spec in specs.items():
            prefix = spec["prefix"]
            rows: list[tuple[str, dict, dict, dict]] = []
            for scen, rec in entries:
                cell = rec["fragility_targets"][target_key]
                rows.append(
                    (
                        scen,
                        cell,
                        cell["observed_fragility"],
                        cell["worst_case_fragility"],
                    )
                )

            observed_status = {
                status: sum(
                    1
                    for _, _, obs, _ in rows
                    if obs["corner_search_status"] == status
                )
                for status in STATUSES
            }
            worst_status = {
                status: sum(
                    1
                    for _, _, _, worst in rows
                    if worst["corner_search_status"] == status
                )
                for status in STATUSES
            }
            observed_searched = [
                (scen, int(obs["min_total_flips"]))
                for scen, _, obs, _ in rows
                if obs["corner_search_status"] == "searched"
            ]
            worst_searched = [
                (scen, int(worst["min_total_flips"]))
                for scen, _, _, worst in rows
                if worst["corner_search_status"] == "searched"
            ]
            both_searched = sum(
                1
                for _, _, obs, worst in rows
                if (
                    obs["corner_search_status"] == "searched"
                    and worst["corner_search_status"] == "searched"
                )
            )
            observed_min, observed_min_sid = _min_flip_with_sid(
                observed_searched
            )
            observed_max, observed_max_sid = _max_flip_with_sid(
                observed_searched
            )
            worst_min, worst_min_sid = _min_flip_with_sid(worst_searched)
            worst_max, worst_max_sid = _max_flip_with_sid(worst_searched)

            reductions = [
                (scen, int(cell["fragility_reduction_vs_observed"]))
                for scen, cell, _, _ in rows
                if cell["fragility_reduction_vs_observed"] is not None
            ]
            positive = sum(1 for _, val in reductions if val > 0)
            zero = sum(1 for _, val in reductions if val == 0)
            negative = sum(1 for _, val in reductions if val < 0)
            unavailable = len(rows) - len(reductions)
            max_red, max_red_sid = _max_flip_with_sid(reductions)
            min_red, min_red_sid = _min_flip_with_sid(reductions)
            obs_resolved_count = sum(
                1 for _, cell, _, _ in rows if cell["observed_resolved"]
            )
            worst_resolved_count = sum(
                1 for _, cell, _, _ in rows if cell["worst_case_resolved"]
            )
            summary.update(
                {
                    f"{scope}_{prefix}_observed_resolved_count": obs_resolved_count,
                    f"{scope}_{prefix}_worst_case_resolved_count": worst_resolved_count,
                    f"{scope}_{prefix}_observed_searched_count": observed_status[
                        "searched"
                    ],
                    f"{scope}_{prefix}_worst_searched_count": worst_status[
                        "searched"
                    ],
                    f"{scope}_{prefix}_both_searched_count": both_searched,
                    f"{scope}_{prefix}_observed_already_unresolved_count": (
                        observed_status["already_unresolved"]
                    ),
                    f"{scope}_{prefix}_worst_already_unresolved_count": (
                        worst_status["already_unresolved"]
                    ),
                    f"{scope}_{prefix}_observed_direction_reversed_count": (
                        observed_status["corner_direction_reversed"]
                    ),
                    f"{scope}_{prefix}_worst_direction_reversed_count": (
                        worst_status["corner_direction_reversed"]
                    ),
                    f"{scope}_{prefix}_observed_unreachable_count": (
                        observed_status["unreachable_before_direction_loss"]
                    ),
                    f"{scope}_{prefix}_worst_unreachable_count": (
                        worst_status["unreachable_before_direction_loss"]
                    ),
                    f"{scope}_{prefix}_observed_searched_flips_min": (
                        observed_min
                    ),
                    f"{scope}_{prefix}_observed_searched_flips_min_scenario": (
                        observed_min_sid
                    ),
                    f"{scope}_{prefix}_observed_searched_flips_max": (
                        observed_max
                    ),
                    f"{scope}_{prefix}_observed_searched_flips_max_scenario": (
                        observed_max_sid
                    ),
                    f"{scope}_{prefix}_observed_searched_flips_median": _round(
                        _median([val for _, val in observed_searched]), 4
                    ),
                    f"{scope}_{prefix}_worst_searched_flips_min": worst_min,
                    f"{scope}_{prefix}_worst_searched_flips_min_scenario": (
                        worst_min_sid
                    ),
                    f"{scope}_{prefix}_worst_searched_flips_max": worst_max,
                    f"{scope}_{prefix}_worst_searched_flips_max_scenario": (
                        worst_max_sid
                    ),
                    f"{scope}_{prefix}_worst_searched_flips_median": _round(
                        _median([val for _, val in worst_searched]), 4
                    ),
                    f"{scope}_{prefix}_fragility_reduction_defined_count": len(
                        reductions
                    ),
                    f"{scope}_{prefix}_fragility_reduction_positive_count": (
                        positive
                    ),
                    f"{scope}_{prefix}_fragility_reduction_zero_count": zero,
                    f"{scope}_{prefix}_fragility_reduction_negative_count": (
                        negative
                    ),
                    f"{scope}_{prefix}_fragility_reduction_unavailable_count": (
                        unavailable
                    ),
                    f"{scope}_{prefix}_max_fragility_reduction_vs_observed": (
                        max_red
                    ),
                    f"{scope}_{prefix}_max_fragility_reduction_vs_observed_scenario": (
                        max_red_sid
                    ),
                    f"{scope}_{prefix}_min_fragility_reduction_vs_observed": (
                        min_red
                    ),
                    f"{scope}_{prefix}_min_fragility_reduction_vs_observed_scenario": (
                        min_red_sid
                    ),
                }
            )

    # Cross-check resolved counts against the round-30 summary.
    for scope in ("loto", "single_tag"):
        for target_key, spec in specs.items():
            prefix = spec["prefix"]
            for metric_key, our_key, their_key in (
                (
                    "observed_resolved_count",
                    f"{scope}_{prefix}_observed_resolved_count",
                    f"{scope}_{prefix}_observed_resolved_count",
                ),
                (
                    "worst_case_resolved_count",
                    f"{scope}_{prefix}_worst_case_resolved_count",
                    f"{scope}_{prefix}_worst_case_resolved_count",
                ),
            ):
                if int(summary[our_key]) != int(
                    robustness_file["summary"][their_key]
                ):
                    raise ValueError(
                        f"summary mismatch against robustness audit for "
                        f"{scope}/{prefix}/{metric_key}"
                    )
    for target_key, spec in specs.items():
        prefix = spec["prefix"]
        if int(summary[f"total_{prefix}_observed_resolved_count"]) != (
            int(summary[f"loto_{prefix}_observed_resolved_count"])
            + int(summary[f"single_tag_{prefix}_observed_resolved_count"])
        ):
            raise ValueError("total observed resolved count mismatch")
        if int(summary[f"total_{prefix}_worst_case_resolved_count"]) != (
            int(summary[f"loto_{prefix}_worst_case_resolved_count"])
            + int(summary[f"single_tag_{prefix}_worst_case_resolved_count"])
        ):
            raise ValueError("total worst resolved count mismatch")

    comparison_definition = {
        "observed_table": (
            "observed scenario counts at nominal arm sizes (LOTO n=80/arm; "
            "single-tag n=40/arm), with parse_failed trials counted as failures"
        ),
        "worst_case_corner_table": (
            "complete-case baseline successes at max(0, k-b) over n-b and tier "
            "successes at min(k, n-b) over n-b"
        ),
        "adverse_flips": (
            "only baseline success->failure and tier failure->success flips are "
            "allowed; every intermediate table keeps k0*n1 > k1*n0"
        ),
        "fragility_threshold": (
            "minimum total adverse flips that pushes exact unconditional "
            "one-sided Fisher power (direction less) below the target"
        ),
        "reduction_vs_observed": (
            "observed_min_total_flips - worst_case_min_total_flips; positive "
            "means worst-case missingness lowers the flip threshold"
        ),
        "numeric_threshold_rule": (
            "searched and already_unresolved have numeric thresholds (0 for "
            "already_unresolved); corner_direction_reversed and "
            "unreachable_before_direction_loss are excluded from searched-flip "
            "distributions, and reductions are defined only when both endpoints "
            "have numeric thresholds"
        ),
    }

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": results_sha,
        "source_template_resolution_missingness_robustness_audit": (
            "docs/template_resolution_missingness_robustness_audit.json"
        ),
        "source_template_resolution_missingness_robustness_sha256": hashlib.sha256(
            robustness_bytes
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
        "comparison_definition": comparison_definition,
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
            "resolution_missingness_robustness_module": (
                "scripts/template_resolution_missingness_robustness_audit.py"
            ),
            "resolution_missingness_fragility_module": (
                "scripts/template_resolution_missingness_fragility_audit.py"
            ),
            "robustness_recomputation_exact_match": True,
            "corner_power_validation_cases": power_validation_cases,
            "corner_power_max_abs_diff": _sig(power_max_abs_diff, 6),
            "fast_power_engine_validation_max_abs_diff": _sig(
                trmf._validate_power_engine(), 6
            ),
            "fragility_searches": 144 * len(specs) * 2,
        },
        "caveats": [
            (
                "Observed-table fragility holds nominal arm sizes (LOTO n=80, "
                "single-tag n=40) with broken trials treated as failures; "
                "worst-corner fragility removes broken trials and imputes the "
                "adversarial complete-case corner.  Their difference combines "
                "rate, sample-size and missingness-corner changes and is not a "
                "causal decomposition."
            ),
            (
                "Adverse flips are a deterministic fragility diagnostic, not a "
                "prediction that flips will occur and not a confidence interval; "
                "direction k0*n1 > k1*n0 is preserved at every intermediate "
                "table."
            ),
            (
                "A zero threshold means the table is already below target "
                "power (already_unresolved) or has lost direction "
                "(corner_direction_reversed); unreachable_before_direction_loss "
                "has no numeric threshold and is excluded from flip summaries."
            ),
            (
                "Positive fragility reduction means worst-case missingness "
                "lowers the number of adverse flips needed to break power; "
                "zero or negative reductions are possible because the corner "
                "changes both arm sizes and rates."
            ),
            (
                "Templates and model-tag blocks are deterministic design labels, "
                "not random samples; missingness is confined to the observed "
                "broken trials in the 30 raw snapshots."
            ),
            (
                "This audit does not replace pooled Fisher, missingness_audit, "
                "template_resolution_robustness_audit, "
                "template_resolution_missingness_audit, "
                "template_resolution_fragility_audit, missingness-corner "
                "fragility, missingness-robustness, or batch audits."
            ),
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _fmt_flip(value: object) -> str:
    return "-" if value is None else str(value)


def _format_table(audit: dict) -> str:
    lines = [
        f"template-resolution missingness robustness fragility audit ({SCHEMA})",
        "scenario                                      kind  "
        "obs/wc flips  red  raw80 obs->wc  bonf80 obs->wc",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            for kind in SCENARIO_KINDS:
                for rec in row[kind].values():
                    raw = rec["fragility_targets"]["raw_05_target_80"]
                    bonf = rec["fragility_targets"][
                        "bonferroni_05_target_80"
                    ]
                    lines.append(
                        f"{rec['scenario']:<45} {kind[:4]:<4} "
                        f"{_fmt_flip(raw['observed_min_total_flips']):>3}/"
                        f"{_fmt_flip(raw['worst_case_min_total_flips']):<3} "
                        f"{_fmt_flip(raw['fragility_reduction_vs_observed']):>4}  "
                        f"{raw['observed_resolved']}/{raw['worst_case_resolved']} "
                        f"{_fmt_flip(bonf['observed_min_total_flips']):>3}/"
                        f"{_fmt_flip(bonf['worst_case_min_total_flips']):<3} "
                        f"{bonf['observed_resolved']}/{bonf['worst_case_resolved']}"
                    )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"scenarios={sm['total_scenarios']} "
        f"(loto={sm['loto_scenarios']}, single={sm['single_tag_scenarios']}); "
        f"raw80 observed/worst searched="
        f"{sm['total_raw_80_observed_searched_count']}/"
        f"{sm['total_raw_80_worst_searched_count']}, "
        f"median flips="
        f"{sm['total_raw_80_observed_searched_flips_median']}/"
        f"{sm['total_raw_80_worst_searched_flips_median']}, "
        f"reduction pos/zero/neg/unavailable="
        f"{sm['total_raw_80_fragility_reduction_positive_count']}/"
        f"{sm['total_raw_80_fragility_reduction_zero_count']}/"
        f"{sm['total_raw_80_fragility_reduction_negative_count']}/"
        f"{sm['total_raw_80_fragility_reduction_unavailable_count']}, "
        f"max reduction={sm['total_raw_80_max_fragility_reduction_vs_observed']}; "
        f"bonf80 reduction pos/zero/neg/unavailable="
        f"{sm['total_bonferroni_80_fragility_reduction_positive_count']}/"
        f"{sm['total_bonferroni_80_fragility_reduction_zero_count']}/"
        f"{sm['total_bonferroni_80_fragility_reduction_negative_count']}/"
        f"{sm['total_bonferroni_80_fragility_reduction_unavailable_count']}, "
        f"max reduction="
        f"{sm['total_bonferroni_80_max_fragility_reduction_vs_observed']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Missingness-robustness scenario fragility under exact outcome "
            "flips."
        )
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--missingness-robustness-audit",
        type=Path,
        default=DEFAULT_MISSINGNESS_ROBUSTNESS_AUDIT,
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
            results_path=args.results,
            evals_dir=args.evals_dir,
            missingness_robustness_audit_path=args.missingness_robustness_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            "template_resolution_missingness_robustness_fragility_audit: "
            f"cannot build audit: {exc}",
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
            "template_resolution_missingness_robustness_fragility_audit: "
            f"missing {args.out}; run python "
            "scripts/template_resolution_missingness_robustness_fragility_audit.py "
            "--write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            "template_resolution_missingness_robustness_fragility_audit: "
            f"drift detected in {args.out}; run python "
            "scripts/template_resolution_missingness_robustness_fragility_audit.py "
            "--write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())