#!/usr/bin/env python3
"""Prompt-template replication resolution and exact MDE audit.

The previous ``template_fragility_audit.py`` audit evaluates 24 one-sided
Fisher slices (12 main-grid comparisons x 2 prompt templates, 120 trials per
arm per template).  Two of the 24 slices are not significant at either raw
alpha=0.05 or the 12-comparison Bonferroni threshold alpha/12:
``D1/attempt:only=html_details_chain_cn`` (observed drop 1.6667 pp) and
``D2/chain:only=split_doc_chain_cn`` (observed drop 10.0 pp).  This audit asks
how much resolution a 120-vs-120 template slice actually has:

* prospective exact minimum detectable effect (MDE): using each template's
  observed D0 baseline rate and per-arm n=120, bisect for the smallest tier
  rate that reaches exact unconditional one-sided Fisher power of 80% and 90%
  at raw alpha=0.05, and 80% at Bonferroni alpha/12=0.004166666667;
* observed-effect exact power: evaluate exact unconditional power at the
  actually observed template tier rate under raw alpha and Bonferroni, plus
  whether the observed drop reaches each prospective MDE and the ratio of
  observed drop to MDE.

The MDE is a design-resolution quantity conditional on the observed D0
template baseline; observed-effect power is a descriptive diagnostic only and
is not used as evidence for or against an effect.  Template labels are
deterministic design blocks, not a random sample; a non-significant or
below-MDE slice does not prove absence of an effect, and this audit does not
replace the pooled Fisher primary analysis, the template replication/deletion
audit, the six-cell meta/cell audits, the model-tag block audit or batch-level
analyses.  Outputs ``docs/template_resolution_audit.json`` with schema
``eval-template-resolution/v1``; running without ``--write`` checks drift.

Examples:
  python scripts/template_resolution_audit.py --write
  python scripts/template_resolution_audit.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import power  # noqa: E402
import template_fragility_audit as tfa  # noqa: E402
import verify_numbers as vn  # noqa: E402

SCHEMA = "eval-template-resolution/v1"
METHOD = "prompt-template-replication-exact-mde-and-observed-effect-power-resolution"
ALL_TIERS = ("D0", "D1", "D2", "D3", "D4")
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TAGS = tuple(vn.TAGS)
TEMPLATES = tuple(vn.VARIANTS)
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
TARGET_POWER = 0.8
SECONDARY_TARGET_POWER = 0.9
N_PER_ARM = 120
TOTAL_BATCHES = 30
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "template_resolution_audit.json"
DEFAULT_TEMPLATE_AUDIT = LAB / "docs" / "template_fragility_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


def _slice_id(comparison: str, template: str) -> str:
    return f"{comparison}:only={template}"


def _resolution(
    baseline_count: int,
    baseline_n: int,
    tier_count: int,
    tier_n: int,
    alpha: float,
    bonferroni: float,
    target_power: float,
    secondary_target_power: float,
    n_per_arm: int,
) -> dict:
    p0 = baseline_count / baseline_n
    p1 = tier_count / tier_n
    delta_pp = (p1 - p0) * 100.0
    mdes = {
        "raw_05_target_80": power.minimal_effect(
            p0, n_per_arm, alpha, target_power, "less"
        ),
        "raw_05_target_90": power.minimal_effect(
            p0, n_per_arm, alpha, secondary_target_power, "less"
        ),
        "bonferroni_05_target_80": power.minimal_effect(
            p0, n_per_arm, bonferroni, target_power, "less"
        ),
    }
    exact_power_raw = power.exact_power(n_per_arm, p0, p1, alpha, "less")
    exact_power_bonf = power.exact_power(
        n_per_arm, p0, p1, bonferroni, "less"
    )
    mde_records = {}
    for key, rec in mdes.items():
        mde_records[key] = {
            "alpha": _sig(rec["alpha"], 10),
            "target_power": rec["target_power"],
            "p1": _sig(rec["p1"], 12),
            "delta_pp": _round(rec["delta_pp"], 4),
            "achieved_power": _sig(rec["achieved_power"], 12),
        }
    mde_raw_80 = mdes["raw_05_target_80"]["delta_pp"]
    mde_raw_90 = mdes["raw_05_target_90"]["delta_pp"]
    mde_bonf_80 = mdes["bonferroni_05_target_80"]["delta_pp"]
    drop = abs(delta_pp)
    return {
        "n_per_arm": n_per_arm,
        "observed_drop_pp": _round(drop, 4),
        "exact_power_raw_05": _sig(exact_power_raw, 12),
        "exact_power_bonferroni": _sig(exact_power_bonf, 12),
        "mde": mde_records,
        "observed_drop_ge_raw_mde_80": (
            None if mde_raw_80 is None else drop >= abs(mde_raw_80) - 1e-12
        ),
        "observed_drop_ge_raw_mde_90": (
            None if mde_raw_90 is None else drop >= abs(mde_raw_90) - 1e-12
        ),
        "observed_drop_ge_bonferroni_mde_80": (
            None
            if mde_bonf_80 is None
            else drop >= abs(mde_bonf_80) - 1e-12
        ),
        "drop_over_raw_mde_80": (
            None if not mde_raw_80 else round(drop / abs(mde_raw_80), 4)
        ),
        "drop_over_bonferroni_mde_80": (
            None if not mde_bonf_80 else round(drop / abs(mde_bonf_80), 4)
        ),
        "resolved_at_raw_80": exact_power_raw >= target_power - 1e-12,
        "resolved_at_raw_90": exact_power_raw >= secondary_target_power - 1e-12,
        "resolved_at_bonferroni_80": exact_power_bonf >= target_power - 1e-12,
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    template_audit_path: Path = DEFAULT_TEMPLATE_AUDIT,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-template-resolution/v1`` audit."""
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
    alpha_frac = Fraction(str(alpha))
    bonf_frac = alpha_frac / family_size
    alpha_f = float(alpha)
    bonf_f = float(bonf_frac)
    template_audit = tfa.build_audit(
        results_path, evals_dir, alpha=alpha, family_size=family_size
    )
    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    for comparison in template_audit["comparisons"]:
        cid = comparison["comparison"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            template = row["kept_template"]
            sid = _slice_id(cid, template)
            resolution = _resolution(
                row["baseline_count"],
                row["baseline_n"],
                row["tier_count"],
                row["tier_n"],
                alpha_f,
                bonf_f,
                target_power,
                secondary_target_power,
                n_per_arm,
            )
            record = {
                "slice": sid,
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": comparison["metric"],
                "kept_template": template,
                "baseline_count": row["baseline_count"],
                "baseline_n": row["baseline_n"],
                "baseline_rate": row["baseline_rate"],
                "tier_count": row["tier_count"],
                "tier_n": row["tier_n"],
                "tier_rate": row["tier_rate"],
                "delta_pp": row["delta_pp"],
                "fisher_p": row["fisher_p"],
                "direction_preserved": row["direction_preserved"],
                "significant_05": row["significant_05"],
                "significant_bonferroni": row["significant_bonferroni"],
                "resolution": resolution,
            }
            slices.append(record)
            flat.append((sid, record))
        comparisons.append(
            {
                "comparison": cid,
                "tier": comparison["tier"],
                "metric": comparison["metric"],
                "template_slices": slices,
            }
        )

    def resolution(row: dict) -> dict:
        return row["resolution"]

    def field(name: str, resolved: bool | None = None, significant: bool | None = None):
        out = []
        for sid, row in flat:
            if resolved is not None and resolution(row)["resolved_at_raw_80"] is not resolved:
                continue
            if significant is not None and row["significant_05"] is not significant:
                continue
            value = resolution(row)[name]
            if value is not None:
                out.append((sid, value))
        return out

    unresolved_raw80 = [
        sid for sid, row in flat if not resolution(row)["resolved_at_raw_80"]
    ]
    unresolved_raw90 = [
        sid for sid, row in flat if not resolution(row)["resolved_at_raw_90"]
    ]
    unresolved_bonf80 = [
        sid
        for sid, row in flat
        if not resolution(row)["resolved_at_bonferroni_80"]
    ]
    significant_05 = [sid for sid, row in flat if row["significant_05"]]
    significant_bonf = [
        sid for sid, row in flat if row["significant_bonferroni"]
    ]

    def min_with_sid(values: list[tuple[str, float]]) -> tuple[float | None, str | None]:
        if not values:
            return None, None
        sid, value = min(values, key=lambda item: (item[1], item[0]))
        return _round(value, 4), sid

    def max_with_sid(values: list[tuple[str, float]]) -> tuple[float | None, str | None]:
        if not values:
            return None, None
        sid, value = max(values, key=lambda item: (item[1], item[0]))
        return _round(value, 4), sid

    mde_raw80_values = [
        abs(resolution(row)["mde"]["raw_05_target_80"]["delta_pp"])
        for _, row in flat
    ]
    mde_raw90_values = [
        abs(resolution(row)["mde"]["raw_05_target_90"]["delta_pp"])
        for _, row in flat
    ]
    mde_bonf80_values = [
        abs(resolution(row)["mde"]["bonferroni_05_target_80"]["delta_pp"])
        for _, row in flat
    ]

    significant_drop_values = [
        resolution(row)["observed_drop_pp"]
        for _, row in flat
        if row["significant_05"]
    ]
    nonsignificant_drop_values = [
        resolution(row)["observed_drop_pp"]
        for _, row in flat
        if not row["significant_05"]
    ]
    resolvable_ratio_values = [
        (sid, resolution(row)["drop_over_raw_mde_80"])
        for sid, row in flat
        if resolution(row)["resolved_at_raw_80"]
        and resolution(row)["drop_over_raw_mde_80"] is not None
    ]
    unresolved_ratio_values = [
        (sid, resolution(row)["drop_over_raw_mde_80"])
        for sid, row in flat
        if not resolution(row)["resolved_at_raw_80"]
        and resolution(row)["drop_over_raw_mde_80"] is not None
    ]
    resolvable_bonf_ratio_values = [
        (sid, resolution(row)["drop_over_bonferroni_mde_80"])
        for sid, row in flat
        if resolution(row)["resolved_at_bonferroni_80"]
        and resolution(row)["drop_over_bonferroni_mde_80"] is not None
    ]
    unresolved_bonf_ratio_values = [
        (sid, resolution(row)["drop_over_bonferroni_mde_80"])
        for sid, row in flat
        if not resolution(row)["resolved_at_bonferroni_80"]
        and resolution(row)["drop_over_bonferroni_mde_80"] is not None
    ]

    min_drop_resolved_sid, min_drop_resolved = min(
        (
            (sid, resolution(row)["observed_drop_pp"])
            for sid, row in flat
            if row["significant_05"]
        ),
        key=lambda item: (item[1], item[0]),
    )
    max_drop_unresolved_sid, max_drop_unresolved = max(
        (
            (sid, resolution(row)["observed_drop_pp"])
            for sid, row in flat
            if not row["significant_05"]
        ),
        key=lambda item: (item[1], item[0]),
    )
    min_power_sig, min_power_sig_sid = min_with_sid(
        field("exact_power_raw_05", significant=True)
    )
    max_power_nonsig, max_power_nonsig_sid = max_with_sid(
        field("exact_power_raw_05", significant=False)
    )
    min_power_bonf_sig, min_power_bonf_sig_sid = min_with_sid(
        [
            (sid, resolution(row)["exact_power_bonferroni"])
            for sid, row in flat
            if row["significant_bonferroni"]
        ]
    )
    max_power_bonf_nonsig, max_power_bonf_nonsig_sid = max_with_sid(
        [
            (sid, resolution(row)["exact_power_bonferroni"])
            for sid, row in flat
            if not row["significant_bonferroni"]
        ]
    )
    min_ratio_resolved, min_ratio_resolved_sid = min_with_sid(
        resolvable_ratio_values
    )
    max_ratio_unresolved, max_ratio_unresolved_sid = max_with_sid(
        unresolved_ratio_values
    )
    min_ratio_bonf_resolved, min_ratio_bonf_resolved_sid = min_with_sid(
        resolvable_bonf_ratio_values
    )
    max_ratio_bonf_unresolved, max_ratio_bonf_unresolved_sid = max_with_sid(
        unresolved_bonf_ratio_values
    )

    rule_matches_raw80 = sum(
        1
        for _, row in flat
        if resolution(row)["observed_drop_ge_raw_mde_80"]
        is resolution(row)["resolved_at_raw_80"]
    )
    rule_matches_bonf80 = sum(
        1
        for _, row in flat
        if resolution(row)["observed_drop_ge_bonferroni_mde_80"]
        is resolution(row)["resolved_at_bonferroni_80"]
    )

    summary = {
        "template_slices": len(flat),
        "significant_05_count": len(significant_05),
        "significant_bonferroni_count": len(significant_bonf),
        "direction_preserved_count": sum(
            1 for _, row in flat if row["direction_preserved"]
        ),
        "resolved_at_raw_80_power_count": sum(
            1 for _, row in flat if resolution(row)["resolved_at_raw_80"]
        ),
        "unresolved_at_raw_80_power_count": len(unresolved_raw80),
        "unresolved_at_raw_80_power_slices": unresolved_raw80,
        "resolved_at_raw_90_power_count": sum(
            1 for _, row in flat if resolution(row)["resolved_at_raw_90"]
        ),
        "unresolved_at_raw_90_power_count": len(unresolved_raw90),
        "unresolved_at_raw_90_power_slices": unresolved_raw90,
        "resolved_at_bonferroni_80_power_count": sum(
            1
            for _, row in flat
            if resolution(row)["resolved_at_bonferroni_80"]
        ),
        "unresolved_at_bonferroni_80_power_count": len(unresolved_bonf80),
        "unresolved_at_bonferroni_80_power_slices": unresolved_bonf80,
        "significant_05_but_unresolved_raw_80_count": sum(
            1
            for _, row in flat
            if row["significant_05"] and not resolution(row)["resolved_at_raw_80"]
        ),
        "resolved_raw_80_but_nonsignificant_05_count": sum(
            1
            for _, row in flat
            if not row["significant_05"] and resolution(row)["resolved_at_raw_80"]
        ),
        "significant_bonferroni_but_unresolved_bonferroni_80_count": sum(
            1
            for _, row in flat
            if row["significant_bonferroni"]
            and not resolution(row)["resolved_at_bonferroni_80"]
        ),
        "observed_drop_ge_raw_mde_80_count": sum(
            1
            for _, row in flat
            if resolution(row)["observed_drop_ge_raw_mde_80"]
        ),
        "observed_drop_ge_raw_mde_90_count": sum(
            1
            for _, row in flat
            if resolution(row)["observed_drop_ge_raw_mde_90"]
        ),
        "observed_drop_ge_bonferroni_mde_80_count": sum(
            1
            for _, row in flat
            if resolution(row)["observed_drop_ge_bonferroni_mde_80"]
        ),
        "raw_80_mde_rule_matches_exact_power_count": rule_matches_raw80,
        "bonferroni_80_mde_rule_matches_exact_power_count": rule_matches_bonf80,
        "mde_raw_80_min_abs_pp": _round(min(mde_raw80_values), 4),
        "mde_raw_80_max_abs_pp": _round(max(mde_raw80_values), 4),
        "mde_raw_80_median_abs_pp": _round(
            statistics.median(mde_raw80_values), 4
        ),
        "mde_raw_90_min_abs_pp": _round(min(mde_raw90_values), 4),
        "mde_raw_90_max_abs_pp": _round(max(mde_raw90_values), 4),
        "mde_raw_90_median_abs_pp": _round(
            statistics.median(mde_raw90_values), 4
        ),
        "mde_bonferroni_80_min_abs_pp": _round(min(mde_bonf80_values), 4),
        "mde_bonferroni_80_max_abs_pp": _round(max(mde_bonf80_values), 4),
        "mde_bonferroni_80_median_abs_pp": _round(
            statistics.median(mde_bonf80_values), 4
        ),
        "min_observed_drop_pp": _round(
            min(resolution(row)["observed_drop_pp"] for _, row in flat), 4
        ),
        "min_observed_drop_slice": min(
            flat,
            key=lambda item: (
                resolution(item[1])["observed_drop_pp"],
                item[0],
            ),
        )[0],
        "min_observed_drop_among_significant_pp": _round(
            min(significant_drop_values), 4
        ),
        "min_observed_drop_among_significant_slice": min_drop_resolved_sid,
        "max_observed_drop_among_nonsignificant_pp": _round(
            max(nonsignificant_drop_values), 4
        ),
        "max_observed_drop_among_nonsignificant_slice": max_drop_unresolved_sid,
        "significant_vs_nonsignificant_drop_separation_pp": _round(
            min_drop_resolved - max_drop_unresolved, 4
        ),
        "min_drop_over_raw_mde_80_among_resolved": min_ratio_resolved,
        "min_drop_over_raw_mde_80_among_resolved_slice": min_ratio_resolved_sid,
        "max_drop_over_raw_mde_80_among_unresolved": max_ratio_unresolved,
        "max_drop_over_raw_mde_80_among_unresolved_slice": max_ratio_unresolved_sid,
        "min_drop_over_bonferroni_mde_80_among_resolved": min_ratio_bonf_resolved,
        "min_drop_over_bonferroni_mde_80_among_resolved_slice": min_ratio_bonf_resolved_sid,
        "max_drop_over_bonferroni_mde_80_among_unresolved": max_ratio_bonf_unresolved,
        "max_drop_over_bonferroni_mde_80_among_unresolved_slice": max_ratio_bonf_unresolved_sid,
        "min_observed_power_raw_05_among_significant": min_power_sig,
        "min_observed_power_raw_05_among_significant_slice": min_power_sig_sid,
        "max_observed_power_raw_05_among_nonsignificant": max_power_nonsig,
        "max_observed_power_raw_05_among_nonsignificant_slice": max_power_nonsig_sid,
        "min_observed_power_bonferroni_among_significant": min_power_bonf_sig,
        "min_observed_power_bonferroni_among_significant_slice": min_power_bonf_sig_sid,
        "max_observed_power_bonferroni_among_nonsignificant": max_power_bonf_nonsig,
        "max_observed_power_bonferroni_among_nonsignificant_slice": max_power_bonf_nonsig_sid,
    }

    template_bytes = (
        template_audit_path.read_bytes() if template_audit_path.is_file() else b""
    )
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": template_audit["source_sha256"],
        "source_template_fragility_audit": "docs/template_fragility_audit.json",
        "source_template_fragility_sha256": (
            hashlib.sha256(template_bytes).hexdigest() if template_bytes else None
        ),
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "n_per_arm": n_per_arm,
        "target_power": target_power,
        "secondary_target_power": secondary_target_power,
        "direction": "less",
        "n_batches_per_tier": 6,
        "total_batches": TOTAL_BATCHES,
        "model_tags": list(TAGS),
        "prompt_templates": list(TEMPLATES),
        "template_blocks_per_tier": 2,
        "model_tags_per_template_block": 3,
        "n_trials_per_cell_per_arm": 40,
        "n_trials_per_template_block_per_arm": 120,
        "reference": {
            "template_fragility_audit": "docs/template_fragility_audit.json",
            "power_module": "scripts/power.py",
            "mde_definition": (
                "smallest tier rate below the observed D0 template baseline whose "
                "exact unconditional one-sided Fisher power reaches target_power "
                "at n_per_arm per arm and the stated alpha"
            ),
            "observed_power_definition": (
                "exact unconditional one-sided Fisher power evaluated at the "
                "observed template tier rate; descriptive diagnostic only"
            ),
        },
        "caveats": [
            "Templates are two deterministic design labels, not a random sample.",
            "D0 template baselines are observed rates at n=120 per arm; MDE is conditional on those baselines.",
            "Observed-effect exact power is descriptive and is not used as evidence for or against an effect.",
            "A non-significant or below-MDE slice does not prove absence of an effect; pooled Fisher remains primary.",
            "This audit does not replace template_fragility_audit, meta_audit, cell_fragility_audit, tag_fragility_audit or batch audits.",
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution audit ({SCHEMA})",
        "slice                                      n/arm  Δpp      MDE80 raw/bonf  power raw/bonf  "
        "resolved raw80/bonf",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            res = row["resolution"]
            lines.append(
                f"{row['slice']:<42} {res['n_per_arm']:>5}  "
                f"{row['delta_pp']:>+8.4f}  "
                f"{res['mde']['raw_05_target_80']['delta_pp']:>+7.2f}/"
                f"{res['mde']['bonferroni_05_target_80']['delta_pp']:>+7.2f}  "
                f"{res['exact_power_raw_05']:>6.4f}/"
                f"{res['exact_power_bonferroni']:>6.4f}  "
                f"{str(res['resolved_at_raw_80']):<5}/"
                f"{res['resolved_at_bonferroni_80']}"
            )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"resolved raw80/bonf={sm['resolved_at_raw_80_power_count']}/"
        f"{sm['resolved_at_bonferroni_80_power_count']}/{sm['template_slices']}, "
        f"sig raw/bonf={sm['significant_05_count']}/"
        f"{sm['significant_bonferroni_count']}, "
        f"unresolved={sm['unresolved_at_raw_80_power_slices']}; "
        f"MDE raw80 {sm['mde_raw_80_min_abs_pp']:.2f}-"
        f"{sm['mde_raw_80_max_abs_pp']:.2f} pp, "
        f"MDE bonf80 {sm['mde_bonferroni_80_min_abs_pp']:.2f}-"
        f"{sm['mde_bonferroni_80_max_abs_pp']:.2f} pp; "
        f"min resolved drop={sm['min_observed_drop_among_significant_pp']:.4f} pp, "
        f"max unresolved drop={sm['max_observed_drop_among_nonsignificant_pp']:.4f} pp"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prompt-template replication resolution and exact MDE audit."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--template-audit", type=Path, default=DEFAULT_TEMPLATE_AUDIT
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
            args.template_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
            n_per_arm=args.n_per_arm,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            f"template_resolution_audit: cannot build audit: {exc}",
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
            f"template_resolution_audit: missing {args.out}; run "
            "python scripts/template_resolution_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            f"template_resolution_audit: drift detected in {args.out}; run "
            "python scripts/template_resolution_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())