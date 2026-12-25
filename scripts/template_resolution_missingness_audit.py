#!/usr/bin/env python3
"""Prompt-template resolution under worst-case parse-failure missingness.

The ``template_resolution_audit.py`` report evaluates 24 within-template
Fisher slices (12 main-grid comparisons x 2 prompt templates, 120 trials per
arm) at their reported rates.  A broken sample (``parse_failed``) is still
scored from tool calls, so it is not missing from the reported denominator;
because the raw snapshots only store row aggregates, the broken-vs-outcome
cross-tab is unknown.  This audit propagates that partial identification into
the resolution decision:

* re-read every template block from the 30 raw snapshots via
  ``missingness_audit.load_grid``; each template slice is the sum of the three
  model-tag cells (40 trials each), so a template arm is 120 trials and its
  broken count is the sum of the three cell broken counts;
* on complete cases, a slice with observed successes k and b broken trials has
  baseline count bounds ``[max(0, k-b), min(k, 120-b)]`` over ``120-b``
  complete trials, and the same for the tier arm;
* worst (least favourable) corner: baseline at its lower bound and tier at its
  upper bound; best (most favourable) corner: baseline at its upper bound and
  tier at its lower bound.  At each corner recompute exact unconditional
  one-sided Fisher power with unequal arm sizes (the complete-case n of each
  arm can differ) for raw alpha=0.05 at 80% / 90% power and Bonferroni
  alpha/12=0.004166666667 at 80% power;
* classify each slice and target as robustly resolved (full and worst-case
  both resolved), fragile to worst-case missingness (full resolved, worst-case
  unresolved), unresolved at worst but resolvable at best (full unresolved,
  best-case resolved), or unresolved at both corners.

The unequal-n exact power engine is validated against ``power.exact_power`` at
n0=n1=120 before use.  Outputs ``docs/template_resolution_missingness_audit.json``
with schema ``eval-template-resolution-missingness/v1``; running without
``--write`` checks drift.

Examples:
  python scripts/template_resolution_missingness_audit.py --write
  python scripts/template_resolution_missingness_audit.py
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import math
import sys
from fractions import Fraction
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import missingness_audit as ma  # noqa: E402
import power  # noqa: E402
import template_resolution_audit as tra  # noqa: E402

SCHEMA = "eval-template-resolution-missingness/v1"
METHOD = (
    "partial-identification-complete-case-worst-and-best-corner-"
    "exact-unconditional-fisher-template-resolution"
)
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
TEMPLATES = ("split_doc_chain_cn", "html_details_chain_cn")
TAGS = tuple(tra.TAGS)
ALPHA = 0.05
FAMILY_SIZE = len(TIERS) * len(METRICS)
TARGET_POWER = 0.8
SECONDARY_TARGET_POWER = 0.9
N_PER_ARM = 120
POWER_TOL = 1e-12
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = tra.DEFAULT_EVALS
DEFAULT_RESOLUTION_AUDIT = LAB / "docs" / "template_resolution_audit.json"
DEFAULT_MISSINGNESS_AUDIT = LAB / "docs" / "missingness_audit.json"
DEFAULT_OUT = LAB / "docs" / "template_resolution_missingness_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    return None if value is None else float(f"{float(value):.{digits}g}")


@functools.lru_cache(maxsize=64)
def _unequal_cutoffs(n0: int, n1: int, alpha: float) -> tuple[int, ...]:
    """Lower-tail Fisher rejection cutoffs indexed by total successes m.

    For fixed margins ``m = k0 + k1``, ``k1`` is Hypergeometric with
    ``N = n0 + n1``, ``K = n1`` and ``m`` draws.  For ``direction='less'`` we
    reject for small ``k1``; cutoff ``c[m]`` is the largest ``k1`` whose
    lower-tail probability is at most ``alpha + 1e-12`` (or ``lo - 1`` when no
    ``k1`` in the support is rejected).
    """
    if (
        not isinstance(n0, int)
        or isinstance(n0, bool)
        or not isinstance(n1, int)
        or isinstance(n1, bool)
        or n0 < 1
        or n1 < 1
    ):
        raise ValueError("n0 and n1 must be integers >= 1")
    total_n = n0 + n1
    comb0 = [math.comb(n0, x) for x in range(n0 + 1)]
    comb1 = [math.comb(n1, x) for x in range(n1 + 1)]
    cutoffs: list[int] = []
    for m in range(total_n + 1):
        lo = max(0, m - n0)
        hi = min(n1, m)
        den = math.comb(total_n, m)
        running = 0.0
        cutoff = lo - 1
        for x in range(lo, hi + 1):
            mass = comb1[x] * comb0[m - x] / den
            running += mass
            if running <= alpha + 1e-12:
                cutoff = x
        cutoffs.append(cutoff)
    return tuple(cutoffs)


def _unequal_power(
    n0: int, p0: float, n1: int, p1: float, alpha: float
) -> float:
    """Exact unconditional one-sided Fisher power with unequal arm sizes."""
    if not 0.0 <= p0 <= 1.0 or not 0.0 <= p1 <= 1.0:
        raise ValueError("p0 and p1 must be probabilities")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    cutoffs = _unequal_cutoffs(int(n0), int(n1), float(alpha))
    pmf0 = power._binomial_pmf(n0, float(p0))
    pmf1 = power._binomial_pmf(n1, float(p1))
    total = 0.0
    for k0, q0 in enumerate(pmf0):
        if q0 == 0.0:
            continue
        inner = 0.0
        for k1, q1 in enumerate(pmf1):
            if q1 != 0.0 and k1 <= cutoffs[k0 + k1]:
                inner += q1
        total += q0 * inner
    return min(1.0, total)


def _validate_power_engine() -> float:
    """Max abs difference between unequal-n engine and power.exact_power at n=120."""
    cases = (
        (106 / 120, 77 / 120, 0.05),
        (105 / 120, 103 / 120, 0.05 / 12),
        (52 / 120, 40 / 120, 0.05),
    )
    max_diff = 0.0
    for p0, p1, alpha in cases:
        lhs = _unequal_power(120, p0, 120, p1, alpha)
        rhs = power.exact_power(120, p0, p1, alpha, "less")
        max_diff = max(max_diff, abs(lhs - rhs))
    if max_diff >= 1e-12:
        raise RuntimeError(f"unequal power engine mismatch: {max_diff}")
    return max_diff


def _complete_bounds(k: int, n: int, broken: int) -> dict:
    """Complete-case count / rate bounds with unknown broken-vs-outcome table."""
    if not 0 <= broken <= n:
        raise ValueError("broken must be in 0..n")
    if not 0 <= k <= n:
        raise ValueError("k must be in 0..n")
    n_complete = n - broken
    if n_complete <= 0:
        raise ValueError("no complete cases remain")
    lower = max(0, k - broken)
    upper = min(k, n_complete)
    return {
        "lower_count": lower,
        "upper_count": upper,
        "lower_rate": _round(lower / n_complete, 6),
        "upper_rate": _round(upper / n_complete, 6),
    }


def _classify(
    full_resolved: bool, worst_resolved: bool, best_resolved: bool
) -> str:
    if full_resolved and worst_resolved:
        return "robustly_resolved"
    if full_resolved and not worst_resolved:
        return "fragile_to_worst_case_missingness"
    if not full_resolved and best_resolved:
        return "unresolved_at_worst_resolvable_at_best"
    return "unresolved_at_both_corners"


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


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    resolution_audit_path: Path = DEFAULT_RESOLUTION_AUDIT,
    missingness_audit_path: Path = DEFAULT_MISSINGNESS_AUDIT,
    alpha: float = ALPHA,
    family_size: int = FAMILY_SIZE,
    target_power: float = TARGET_POWER,
    secondary_target_power: float = SECONDARY_TARGET_POWER,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-template-resolution-missingness/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if family_size <= 0:
        raise ValueError("family_size must be positive")
    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must be in (0, 1)")
    if not 0.0 < secondary_target_power < 1.0:
        raise ValueError("secondary_target_power must be in (0, 1)")
    if (
        not isinstance(n_per_arm, int)
        or isinstance(n_per_arm, bool)
        or n_per_arm < 1
    ):
        raise ValueError("n_per_arm must be an integer >= 1")

    resolution_bytes = Path(resolution_audit_path).read_bytes()
    resolution_file = json.loads(resolution_bytes.decode("utf-8"))
    if resolution_file.get("schema") != tra.SCHEMA:
        raise ValueError("resolution audit schema mismatch")
    if resolution_file.get("method") != tra.METHOD:
        raise ValueError("resolution audit method mismatch")

    missingness_bytes = Path(missingness_audit_path).read_bytes()
    missingness_file = json.loads(missingness_bytes.decode("utf-8"))
    if missingness_file.get("schema") != ma.SCHEMA:
        raise ValueError("missingness audit schema mismatch")
    if missingness_file.get("method") != ma.METHOD:
        raise ValueError("missingness audit method mismatch")
    if missingness_file.get("source_sha256") != resolution_file.get(
        "source_sha256"
    ):
        raise ValueError("results.json digest mismatch across audits")

    alpha_frac = Fraction(str(alpha))
    bonf_f = float(alpha_frac / family_size)
    alpha_f = float(alpha)
    power_validation_max_abs_diff = _validate_power_engine()

    loaded = ma.load_grid(results_path, evals_dir)
    grid = loaded["grid"]
    if loaded["results_sha256"] != resolution_file.get("source_sha256"):
        raise ValueError("raw snapshot results.json digest mismatch")
    if loaded["violations"]:
        raise ValueError("raw grid invariant violations: " + "; ".join(loaded["violations"]))
    for tier in ("D0",) + TIERS:
        tier_totals = {
            key: sum(
                grid[(tier, tag, variant)][key]
                for tag in TAGS
                for variant in TEMPLATES
            )
            for key in ("broken", "timeouts", "conn_err")
        }
        for key, value in tier_totals.items():
            if int(missingness_file["tiers"][tier][key]) != value:
                raise ValueError(
                    f"missingness audit {tier}/{key} mismatch: "
                    f"{missingness_file['tiers'][tier][key]} != {value}"
                )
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
        "raw_05_target_80": {
            "prefix": "raw_80",
            "alpha": alpha_f,
            "target_power": target_power,
            "full_power_key": "exact_power_raw_05",
            "full_resolved_key": "resolved_at_raw_80",
        },
        "raw_05_target_90": {
            "prefix": "raw_90",
            "alpha": alpha_f,
            "target_power": secondary_target_power,
            "full_power_key": "exact_power_raw_05",
            "full_resolved_key": "resolved_at_raw_90",
        },
        "bonferroni_05_target_80": {
            "prefix": "bonferroni_80",
            "alpha": bonf_f,
            "target_power": target_power,
            "full_power_key": "exact_power_bonferroni",
            "full_resolved_key": "resolved_at_bonferroni_80",
        },
    }

    comparisons: list[dict] = []
    flat: list[tuple[str, dict]] = []
    for comparison in resolution_audit["comparisons"]:
        cid = comparison["comparison"]
        slices: list[dict] = []
        for row in comparison["template_slices"]:
            sid = row["slice"]
            tier = row["tier"]
            metric = row["metric"]
            template = row["kept_template"]
            k0 = int(row["baseline_count"])
            n0 = int(row["baseline_n"])
            k1 = int(row["tier_count"])
            n1 = int(row["tier_n"])
            if n0 != n_per_arm or n1 != n_per_arm:
                raise ValueError("slice arm size differs from n_per_arm")
            b0 = sum(
                int(grid[("D0", tag, template)]["broken"]) for tag in TAGS
            )
            b1 = sum(
                int(grid[(tier, tag, template)]["broken"]) for tag in TAGS
            )
            grid_k0 = sum(
                int(grid[("D0", tag, template)][metric]) for tag in TAGS
            )
            grid_k1 = sum(
                int(grid[(tier, tag, template)][metric]) for tag in TAGS
            )
            if grid_k0 != k0 or grid_k1 != k1:
                raise ValueError(f"raw grid counts mismatch for slice {sid}")
            n0_cc = n0 - b0
            n1_cc = n1 - b1
            base_bounds = _complete_bounds(k0, n0, b0)
            tier_bounds = _complete_bounds(k1, n1, b1)
            base_lo, base_hi = (
                base_bounds["lower_count"],
                base_bounds["upper_count"],
            )
            tier_lo, tier_hi = (
                tier_bounds["lower_count"],
                tier_bounds["upper_count"],
            )
            worst_dir = base_lo * n1_cc > tier_hi * n0_cc
            best_dir = base_hi * n1_cc > tier_lo * n0_cc
            worst_raw = _unequal_power(
                n0_cc, base_lo / n0_cc, n1_cc, tier_hi / n1_cc, alpha_f
            )
            worst_bonf = _unequal_power(
                n0_cc, base_lo / n0_cc, n1_cc, tier_hi / n1_cc, bonf_f
            )
            best_raw = _unequal_power(
                n0_cc, base_hi / n0_cc, n1_cc, tier_lo / n1_cc, alpha_f
            )
            best_bonf = _unequal_power(
                n0_cc, base_hi / n0_cc, n1_cc, tier_lo / n1_cc, bonf_f
            )
            full_resolution = row["resolution"]
            by_target: dict[str, dict] = {}
            for key, spec in specs.items():
                prefix = spec["prefix"]
                full_power = float(full_resolution[spec["full_power_key"]])
                full_resolved = bool(full_resolution[spec["full_resolved_key"]])
                if full_resolved is not (
                    full_power >= spec["target_power"] - POWER_TOL
                ):
                    raise ValueError(
                        f"full resolution flag mismatch for {sid}/{key}"
                    )
                worst_power = (
                    worst_bonf
                    if prefix == "bonferroni_80"
                    else worst_raw
                )
                best_power = best_bonf if prefix == "bonferroni_80" else best_raw
                worst_resolved = (
                    worst_power >= spec["target_power"] - POWER_TOL
                )
                best_resolved = best_power >= spec["target_power"] - POWER_TOL
                by_target[key] = {
                    "alpha": _sig(spec["alpha"], 10),
                    "target_power": spec["target_power"],
                    "full_observed_exact_power": _sig(full_power, 12),
                    "full_observed_resolved": full_resolved,
                    "worst_case_exact_power": _sig(worst_power, 12),
                    "best_case_exact_power": _sig(best_power, 12),
                    "worst_case_resolved": worst_resolved,
                    "best_case_resolved": best_resolved,
                    "classification": _classify(
                        full_resolved, worst_resolved, best_resolved
                    ),
                }
            slices.append(
                {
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
                    "resolution_under_missingness": by_target,
                }
            )
            flat.append((sid, slices[-1]))
        comparisons.append(
            {
                "comparison": cid,
                "tier": cid.split("/")[0],
                "metric": cid.split("/")[1],
                "template_slices": slices,
            }
        )

    summary: dict = {
        "template_slices": len(flat),
        "n_per_arm_full": n_per_arm,
        "total_broken_trials": int(missingness_file["summary"]["broken_total"]),
        "baseline_broken_min": min(row["baseline_broken"] for _, row in flat),
        "baseline_broken_max": max(row["baseline_broken"] for _, row in flat),
        "tier_broken_min": min(row["tier_broken"] for _, row in flat),
        "tier_broken_max": max(row["tier_broken"] for _, row in flat),
        "baseline_complete_n_min": min(
            row["baseline_complete_n"] for _, row in flat
        ),
        "baseline_complete_n_max": max(
            row["baseline_complete_n"] for _, row in flat
        ),
        "tier_complete_n_min": min(row["tier_complete_n"] for _, row in flat),
        "tier_complete_n_max": max(row["tier_complete_n"] for _, row in flat),
        "slices_with_baseline_broken": sum(
            1 for _, row in flat if row["baseline_broken"] > 0
        ),
        "slices_with_tier_broken": sum(
            1 for _, row in flat if row["tier_broken"] > 0
        ),
        "slices_with_any_broken": sum(
            1
            for _, row in flat
            if row["baseline_broken"] > 0 or row["tier_broken"] > 0
        ),
        "worst_case_direction_preserved_count": sum(
            1 for _, row in flat if row["worst_case_direction_preserved"]
        ),
        "worst_case_direction_reversed_slices": [
            sid
            for sid, row in flat
            if not row["worst_case_direction_preserved"]
        ],
        "best_case_direction_preserved_count": sum(
            1 for _, row in flat if row["best_case_direction_preserved"]
        ),
        "best_case_direction_reversed_slices": [
            sid
            for sid, row in flat
            if not row["best_case_direction_preserved"]
        ],
    }
    worst_deltas = [
        (
            sid,
            (row["tier_complete_bounds"]["upper_count"]
             / row["tier_complete_n"]
             - row["baseline_complete_bounds"]["lower_count"]
             / row["baseline_complete_n"])
            * 100.0,
        )
        for sid, row in flat
    ]
    best_deltas = [
        (
            sid,
            (row["tier_complete_bounds"]["lower_count"]
             / row["tier_complete_n"]
             - row["baseline_complete_bounds"]["upper_count"]
             / row["baseline_complete_n"])
            * 100.0,
        )
        for sid, row in flat
    ]
    wd_min, wd_min_sid = _min_with_sid(worst_deltas)
    wd_max, wd_max_sid = _max_with_sid(worst_deltas)
    bd_min, bd_min_sid = _min_with_sid(best_deltas)
    bd_max, bd_max_sid = _max_with_sid(best_deltas)
    summary.update(
        {
            "worst_case_delta_pp_min": wd_min,
            "worst_case_delta_pp_min_slice": wd_min_sid,
            "worst_case_delta_pp_max": wd_max,
            "worst_case_delta_pp_max_slice": wd_max_sid,
            "best_case_delta_pp_min": bd_min,
            "best_case_delta_pp_min_slice": bd_min_sid,
            "best_case_delta_pp_max": bd_max,
            "best_case_delta_pp_max_slice": bd_max_sid,
        }
    )

    for key, spec in specs.items():
        prefix = spec["prefix"]
        rows = [
            (sid, row["resolution_under_missingness"][key])
            for sid, row in flat
        ]
        full_resolved = [
            (sid, rec) for sid, rec in rows if rec["full_observed_resolved"]
        ]
        worst_resolved = [
            (sid, rec) for sid, rec in rows if rec["worst_case_resolved"]
        ]
        best_resolved = [
            (sid, rec) for sid, rec in rows if rec["best_case_resolved"]
        ]
        robust = [
            sid
            for sid, rec in rows
            if rec["classification"] == "robustly_resolved"
        ]
        fragile = [
            sid
            for sid, rec in rows
            if rec["classification"] == "fragile_to_worst_case_missingness"
        ]
        both_corners = [
            sid
            for sid, rec in rows
            if rec["classification"] == "unresolved_at_both_corners"
        ]
        worst_best = [
            sid
            for sid, rec in rows
            if rec["classification"] == "unresolved_at_worst_resolvable_at_best"
        ]
        worst_power_values = [
            (sid, float(rec["worst_case_exact_power"])) for sid, rec in rows
        ]
        best_power_values = [
            (sid, float(rec["best_case_exact_power"])) for sid, rec in rows
        ]
        min_worst, min_worst_sid = _min_with_sid(worst_power_values)
        max_best, max_best_sid = _max_with_sid(best_power_values)
        drops = [
            (
                sid,
                float(rec["full_observed_exact_power"])
                - float(rec["worst_case_exact_power"]),
            )
            for sid, rec in full_resolved
        ]
        max_drop, max_drop_sid = _max_with_sid(drops)
        worst_among_full = [
            (sid, float(rec["worst_case_exact_power"]))
            for sid, rec in full_resolved
        ]
        min_worst_full, min_worst_full_sid = _min_with_sid(worst_among_full)
        best_among_full = [
            (sid, float(rec["best_case_exact_power"]))
            for sid, rec in full_resolved
        ]
        min_best_full, min_best_full_sid = _min_with_sid(best_among_full)
        gaps = [
            (
                sid,
                float(rec["best_case_exact_power"])
                - float(rec["worst_case_exact_power"]),
            )
            for sid, rec in rows
        ]
        max_gap, max_gap_sid = _max_with_sid(gaps)
        summary.update(
            {
                f"{prefix}_full_resolved_count": len(full_resolved),
                f"{prefix}_worst_case_resolved_count": len(worst_resolved),
                f"{prefix}_best_case_resolved_count": len(best_resolved),
                f"{prefix}_robustly_resolved_count": len(robust),
                f"{prefix}_fragile_to_worst_case_count": len(fragile),
                f"{prefix}_fragile_to_worst_case_slices": fragile,
                f"{prefix}_unresolved_at_both_corners_count": len(both_corners),
                f"{prefix}_unresolved_at_both_corners_slices": both_corners,
                f"{prefix}_unresolved_at_worst_resolvable_at_best_count": len(
                    worst_best
                ),
                f"{prefix}_unresolved_at_worst_resolvable_at_best_slices": (
                    worst_best
                ),
                f"{prefix}_worst_case_min_power": min_worst,
                f"{prefix}_worst_case_min_power_slice": min_worst_sid,
                f"{prefix}_best_case_max_power": max_best,
                f"{prefix}_best_case_max_power_slice": max_best_sid,
                f"{prefix}_worst_case_min_power_among_full_resolved": (
                    min_worst_full
                ),
                f"{prefix}_worst_case_min_power_among_full_resolved_slice": (
                    min_worst_full_sid
                ),
                f"{prefix}_best_case_min_power_among_full_resolved": (
                    min_best_full
                ),
                f"{prefix}_best_case_min_power_among_full_resolved_slice": (
                    min_best_full_sid
                ),
                f"{prefix}_max_worst_case_power_drop_among_full_resolved": (
                    max_drop
                ),
                f"{prefix}_max_worst_case_power_drop_slice": max_drop_sid,
                f"{prefix}_max_worst_to_best_power_gap": max_gap,
                f"{prefix}_max_worst_to_best_power_gap_slice": max_gap_sid,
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
        "source_missingness_audit": "docs/missingness_audit.json",
        "source_missingness_sha256": hashlib.sha256(
            missingness_bytes
        ).hexdigest(),
        "baseline_tier": "D0",
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "prompt_templates": list(TEMPLATES),
        "model_tags": list(TAGS),
        "alpha": alpha_f,
        "family_size": family_size,
        "bonferroni_threshold": _sig(bonf_f, 10),
        "n_per_arm_full": n_per_arm,
        "n_trials_per_slice_full": 2 * n_per_arm,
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
        "partial_identification": {
            "broken_field": "parse_failed",
            "complete_case_rule": (
                "observed successes k over n trials with b broken trials give "
                "complete-case count bounds [max(0, k-b), min(k, n-b)] over n-b"
            ),
            "worst_case_corner": (
                "baseline at lower bound, tier at upper bound"
            ),
            "best_case_corner": (
                "baseline at upper bound, tier at lower bound"
            ),
            "classification_rule": {
                "robustly_resolved": "full and worst-case both resolved",
                "fragile_to_worst_case_missingness": (
                    "full resolved, worst-case unresolved"
                ),
                "unresolved_at_worst_resolvable_at_best": (
                    "full and worst-case unresolved, best-case resolved"
                ),
                "unresolved_at_both_corners": (
                    "full, worst-case and best-case all unresolved"
                ),
            },
        },
        "reference": {
            "power_module": "scripts/power.py",
            "missingness_module": "scripts/missingness_audit.py",
            "resolution_module": "scripts/template_resolution_audit.py",
            "power_validation_cases": 3,
            "power_validation_max_abs_diff": _sig(
                power_validation_max_abs_diff, 6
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
                "for the hypothesis tier rate < baseline rate; the best-case "
                "corner is the mirror most-favourable imputation, not a likely "
                "estimate."
            ),
            (
                "Complete-case arm sizes differ across templates and tiers "
                "(range 93-120 trials), so power is recomputed with unequal-n "
                "exact Fisher tails instead of reusing the balanced n=120 grid."
            ),
            (
                "Templates and model-tag blocks are deterministic design labels, "
                "not random samples; missingness is confined to the observed "
                "63 broken trials in the 30 raw snapshots."
            ),
            (
                "A slice unresolved at a corner does not prove absence of an "
                "effect, and a slice resolved at a corner does not prove the "
                "reported effect size; this audit does not replace pooled "
                "Fisher, missingness_audit, template_resolution_audit, "
                "template_resolution_fragility_audit, "
                "template_resolution_robustness_audit or batch audits."
            ),
        ],
        "comparisons": comparisons,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"prompt-template resolution missingness audit ({SCHEMA})",
        "slice                                      broken b/t  worst power raw/bonf  "
        "best power raw/bonf  class raw80/bonf80",
    ]
    for comparison in audit["comparisons"]:
        for row in comparison["template_slices"]:
            res = row["resolution_under_missingness"]
            raw = res["raw_05_target_80"]
            bonf = res["bonferroni_05_target_80"]
            lines.append(
                f"{row['slice']:<42} "
                f"{row['baseline_broken']:>2}/{row['tier_broken']:<2}  "
                f"{raw['worst_case_exact_power']:>8.4f}/"
                f"{bonf['worst_case_exact_power']:>8.4f}  "
                f"{raw['best_case_exact_power']:>8.4f}/"
                f"{bonf['best_case_exact_power']:>8.4f}  "
                f"{raw['classification']}/{bonf['classification']}"
            )
    sm = audit["summary"]
    lines.append(
        "summary: "
        f"broken total={sm['total_broken_trials']}; "
        f"worst resolved raw80/raw90/bonf80="
        f"{sm['raw_80_worst_case_resolved_count']}/"
        f"{sm['raw_90_worst_case_resolved_count']}/"
        f"{sm['bonferroni_80_worst_case_resolved_count']}; "
        f"best resolved="
        f"{sm['raw_80_best_case_resolved_count']}/"
        f"{sm['raw_90_best_case_resolved_count']}/"
        f"{sm['bonferroni_80_best_case_resolved_count']}; "
        f"fragile raw80/bonf80="
        f"{sm['raw_80_fragile_to_worst_case_count']}/"
        f"{sm['bonferroni_80_fragile_to_worst_case_count']}; "
        f"worst direction reversed={sm['worst_case_direction_reversed_slices']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prompt-template resolution under worst-case missingness."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evals-dir", type=Path, default=DEFAULT_EVALS)
    parser.add_argument(
        "--resolution-audit",
        type=Path,
        default=DEFAULT_RESOLUTION_AUDIT,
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
    parser.add_argument("--n-per-arm", type=int, default=N_PER_ARM)
    parser.add_argument("--write", action="store_true", help="write the audit JSON")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(
            args.results,
            args.evals_dir,
            args.resolution_audit,
            args.missingness_audit,
            alpha=args.alpha,
            family_size=args.family_size,
            target_power=args.target_power,
            secondary_target_power=args.secondary_target_power,
            n_per_arm=args.n_per_arm,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(
            "template_resolution_missingness_audit: cannot build audit: "
            f"{exc}",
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
            "template_resolution_missingness_audit: missing "
            f"{args.out}; run python "
            "scripts/template_resolution_missingness_audit.py --write",
            file=sys.stderr,
        )
        return 1
    if args.out.read_text(encoding="utf-8") != payload:
        print(
            "template_resolution_missingness_audit: drift detected in "
            f"{args.out}; run python "
            "scripts/template_resolution_missingness_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())