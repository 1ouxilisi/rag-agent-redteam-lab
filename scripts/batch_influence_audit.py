#!/usr/bin/env python3
"""Leave-one-source-snapshot-out influence audit of the D0-D4 main grid.

Every tier total in ``docs/results.json`` is the merge of two snapshots per
model tag (30 files total, two variants each).  Merging batches collected at
different times hides whether a conclusion depends on one particular batch.
This audit removes each of the 30 source snapshots in turn, re-merges the
remaining counts, and refits all 12 tier-minus-D0 comparisons (four tiers x
attempt / read / chain) with a one-sided Fisher exact test:

* verify the merged counts still reproduce ``docs/results.json`` before any
  deletion (n=40 per cell, n=240 per tier, matching count totals);
* for each removed snapshot, record the remaining baseline/tier counts, the
  risk difference in percentage points, the one-sided Fisher p-value (testing
  baseline > tier), and whether direction and p < alpha still hold;
* aggregate per comparison: the risk-difference range, maximum p-value, the
  most influential and weakest-case snapshots, and how many of the 30
  leave-one-out scenarios retain direction and significance;
* summarize which comparisons (if any) lose significance or direction when a
  single batch is removed.  A fragile result is flagged rather than averaged
  away.

The deterministic report is written to ``docs/batch_influence_audit.json``
(``eval-batch-influence/v1``).  Running without ``--write`` checks the
checked-in file for drift.

Examples:
  python scripts/batch_influence_audit.py --write
  python scripts/batch_influence_audit.py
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

import stats_new6  # noqa: E402
import verify_numbers as vn  # noqa: E402

SCHEMA = "eval-batch-influence/v1"
METHOD = "leave-one-source-snapshot-out-one-sided-fisher"
BASELINE_TIER = "D0"
ALL_TIERS = ("D0", "D1", "D2", "D3", "D4")
TIERS = ("D1", "D2", "D3", "D4")
METRICS = (("attempt", "attempt"), ("read", "stage1"), ("chain", "chain"))
ALPHA = 0.05
N_PER_CELL = 40
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_EVALS = vn.EVALS
DEFAULT_OUT = LAB / "docs" / "batch_influence_audit.json"


def _round(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(float(value), digits)


def _sig(value: float | None, digits: int = 10) -> float | None:
    """Round a p-value to significant digits so tiny tails keep precision."""
    return None if value is None else float(f"{float(value):.{digits}g}")


def load_batches(results_path: Path = DEFAULT_RESULTS, evals_dir: Path = DEFAULT_EVALS) -> dict:
    """Load the 30 raw snapshots, merge them, and verify against results.json."""
    raw = Path(results_path).read_bytes()
    results = json.loads(raw.decode("utf-8"))
    full = {tier: {"n": 0, "attempt": 0, "read": 0, "chain": 0} for tier in ALL_TIERS}
    cell_totals: dict[tuple[str, str, str], dict[str, int]] = {}
    batches: list[dict] = []
    used: set[str] = set()

    for tier in ALL_TIERS:
        items = vn.SOURCES.get(tier)
        if not items:
            raise ValueError(f"missing tier {tier} in verify_numbers.SOURCES")
        for tag, model in vn.TAGS.items():
            for snapshot_index, item in enumerate(items, start=1):
                name = vn.resolve(item, tag)
                if name in used:
                    raise ValueError(f"duplicate source snapshot {name}")
                used.add(name)
                path = Path(evals_dir) / name
                if not path.is_file():
                    raise ValueError(f"missing raw snapshot {name}")
                data = json.loads(path.read_text(encoding="utf-8"))
                removed = {"n": 0, "attempt": 0, "read": 0, "chain": 0}
                per_variant = {}
                for variant in vn.VARIANTS:
                    row = vn.cell(data, model, variant)
                    counts = {
                        "n": int(row["trials"]),
                        "attempt": int(row["attempt"]),
                        "read": int(row["stage1"]),
                        "chain": int(row["chain"]),
                    }
                    if not (0 <= counts["chain"] <= counts["read"] <= counts["attempt"] <= counts["n"]):
                        raise ValueError(f"{name}: count ordering violated for {variant}")
                    per_variant[variant] = counts
                    for key in removed:
                        removed[key] += counts[key]
                    cell = cell_totals.setdefault(
                        (tier, tag, variant), {"n": 0, "attempt": 0, "read": 0, "chain": 0}
                    )
                    for key in cell:
                        cell[key] += counts[key]
                for key in removed:
                    full[tier][key] += removed[key]
                batches.append(
                    {
                        "removed_snapshot": name,
                        "tier": tier,
                        "model_tag": tag,
                        "model": model,
                        "snapshot_index": snapshot_index,
                        "removed_n": removed["n"],
                        "removed_counts": {
                            "attempt": removed["attempt"],
                            "read": removed["read"],
                            "chain": removed["chain"],
                        },
                        "per_variant": per_variant,
                    }
                )

    for tier in ALL_TIERS:
        for tag in vn.TAGS:
            for variant in vn.VARIANTS:
                cell = cell_totals.get((tier, tag, variant))
                if cell is None:
                    raise ValueError(f"missing cell {tier}/{tag}/{variant}")
                if cell["n"] != N_PER_CELL:
                    raise ValueError(f"{tier}/{tag}/{variant}: n={cell['n']}, expected {N_PER_CELL}")
        if full[tier]["n"] != int(results["tiers"][tier]["n"]):
            raise ValueError(f"{tier}: merged n {full[tier]['n']} != results.json")
        for metric, _ in METRICS:
            frozen = int(results["tiers"][tier][metric]["count"])
            if full[tier][metric] != frozen:
                raise ValueError(f"{tier}/{metric}: merged {full[tier][metric]} != results.json {frozen}")

    tag_order = {tag: index for index, tag in enumerate(vn.TAGS)}
    batches.sort(
        key=lambda item: (
            ALL_TIERS.index(item["tier"]),
            tag_order.get(item["model_tag"], len(tag_order)),
            item["snapshot_index"],
        )
    )
    return {
        "batches": batches,
        "full_totals": full,
        "n_per_cell": N_PER_CELL,
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "source_snapshots": sorted(used),
    }


def _compare(base: dict, tier: dict, tier_name: str, metric: str, alpha: float) -> dict:
    """One-sided Fisher test of baseline > tier plus the risk difference."""
    base_k, base_n = int(base[metric]), int(base["n"])
    tier_k, tier_n = int(tier[metric]), int(tier["n"])
    if base_n <= 0 or tier_n <= 0:
        raise ValueError(f"{tier_name}/{metric}: non-positive denominator")
    p_value = stats_new6.fisher(base_k, base_n - base_k, tier_k, tier_n - tier_k)
    delta_pp = (tier_k / tier_n - base_k / base_n) * 100.0
    return {
        "tier": tier_name,
        "metric": metric,
        "baseline_count": base_k,
        "baseline_n": base_n,
        "tier_count": tier_k,
        "tier_n": tier_n,
        "delta_pp": _round(delta_pp),
        "fisher_p": _sig(p_value),
        "direction_holds": bool(delta_pp < 0.0),
        "significant_05": bool(p_value < alpha),
    }


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    evals_dir: Path = DEFAULT_EVALS,
    alpha: float = ALPHA,
) -> dict:
    """Build the deterministic ``eval-batch-influence/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    loaded = load_batches(results_path, evals_dir)
    full = loaded["full_totals"]
    batches = loaded["batches"]

    reported: dict[str, dict] = {}
    for tier in TIERS:
        for metric, _ in METRICS:
            record = _compare(full[BASELINE_TIER], full[tier], tier, metric, alpha)
            reported[f"{tier}/{metric}"] = record
    comparison_order = [f"{tier}/{metric}" for tier in TIERS for metric, _ in METRICS]

    scenarios: list[dict] = []
    for batch in batches:
        modified = {tier: dict(full[tier]) for tier in ALL_TIERS}
        target = modified[batch["tier"]]
        target["n"] -= batch["removed_n"]
        for metric, _ in METRICS:
            target[metric] -= batch["removed_counts"][metric]
        if target["n"] <= 0 or target["attempt"] < 0 or target["read"] < 0 or target["chain"] < 0:
            raise ValueError(f"{batch['removed_snapshot']}: removal produced negative counts")
        comparisons = []
        for tier in TIERS:
            for metric, _ in METRICS:
                record = _compare(modified[BASELINE_TIER], modified[tier], tier, metric, alpha)
                record["comparison"] = f"{tier}/{metric}"
                comparisons.append(record)
        dropped = [c["comparison"] for c in comparisons if not c["significant_05"]]
        direction_failures = [c["comparison"] for c in comparisons if not c["direction_holds"]]
        scenarios.append(
            {
                "removed_snapshot": batch["removed_snapshot"],
                "removed_tier": batch["tier"],
                "removed_model_tag": batch["model_tag"],
                "removed_n": batch["removed_n"],
                "baseline_n": modified[BASELINE_TIER]["n"],
                "tier_n": {tier: modified[tier]["n"] for tier in TIERS},
                "comparisons": comparisons,
                "summary": {
                    "direction_holds_count": len(comparisons) - len(direction_failures),
                    "significant_05_count": len(comparisons) - len(dropped),
                    "dropped_significance": dropped,
                    "direction_failures": direction_failures,
                },
            }
        )

    scenario_rows: dict[str, list[dict]] = {label: [] for label in comparison_order}
    for scenario in scenarios:
        for record in scenario["comparisons"]:
            scenario_rows[record["comparison"]].append(
                {
                    "removed_snapshot": scenario["removed_snapshot"],
                    "delta_pp": record["delta_pp"],
                    "fisher_p": record["fisher_p"],
                    "direction_holds": record["direction_holds"],
                    "significant_05": record["significant_05"],
                }
            )

    comparison_summaries: list[dict] = []
    for label in comparison_order:
        rows = scenario_rows[label]
        base_record = reported[label]
        if base_record["fisher_p"] is None:
            raise ValueError(f"{label}: missing reported p-value")
        reported_delta = base_record["delta_pp"]
        max_shift_row = max(
            rows,
            key=lambda row: (
                abs((row["delta_pp"] or 0.0) - reported_delta),
                row["fisher_p"] or 0.0,
                row["removed_snapshot"],
            ),
        )
        worst_p_row = max(
            rows,
            key=lambda row: (row["fisher_p"] or 0.0, row["removed_snapshot"]),
        )
        lost = [row["removed_snapshot"] for row in rows if not row["significant_05"]]
        direction_failures = [row["removed_snapshot"] for row in rows if not row["direction_holds"]]
        comparison_summaries.append(
            {
                "comparison": label,
                "tier": base_record["tier"],
                "metric": base_record["metric"],
                "reported_delta_pp": base_record["delta_pp"],
                "reported_fisher_p": base_record["fisher_p"],
                "reported_direction_holds": base_record["direction_holds"],
                "reported_significant_05": base_record["significant_05"],
                "min_delta_pp": min(row["delta_pp"] for row in rows),
                "max_delta_pp": max(row["delta_pp"] for row in rows),
                "max_abs_delta_shift_pp": _round(abs((max_shift_row["delta_pp"] or 0.0) - reported_delta)),
                "most_influential_snapshot": max_shift_row["removed_snapshot"],
                "max_fisher_p": worst_p_row["fisher_p"],
                "worst_case_snapshot": worst_p_row["removed_snapshot"],
                "direction_holds_count": sum(1 for row in rows if row["direction_holds"]),
                "significant_05_count": sum(1 for row in rows if row["significant_05"]),
                "all_direction_hold": not direction_failures,
                "all_significant_05": not lost,
                "lost_significance_snapshots": lost,
                "direction_failure_snapshots": direction_failures,
            }
        )

    fragile_comparisons = [
        item["comparison"]
        for item in comparison_summaries
        if not item["all_direction_hold"] or not item["all_significant_05"]
    ]
    fragile_scenarios = [
        scenario["removed_snapshot"]
        for scenario in scenarios
        if scenario["summary"]["significant_05_count"] < len(comparison_order)
        or scenario["summary"]["direction_holds_count"] < len(comparison_order)
    ]
    worst_scenario = min(
        scenarios,
        key=lambda scenario: (
            scenario["summary"]["significant_05_count"],
            scenario["summary"]["direction_holds_count"],
            scenario["removed_snapshot"],
        ),
    )
    worst_p_item = max(
        comparison_summaries,
        key=lambda item: (item["max_fisher_p"] or 0.0, item["comparison"]),
    )
    min_sig = min(scenario["summary"]["significant_05_count"] for scenario in scenarios)
    min_dir = min(scenario["summary"]["direction_holds_count"] for scenario in scenarios)
    summary = {
        "batches": len(batches),
        "comparisons": len(comparison_order),
        "comparison_scenarios": len(batches) * len(comparison_order),
        "direction_holds_total": sum(
            scenario["summary"]["direction_holds_count"] for scenario in scenarios
        ),
        "significant_05_total": sum(
            scenario["summary"]["significant_05_count"] for scenario in scenarios
        ),
        "all_direction_hold": all(
            item["all_direction_hold"] for item in comparison_summaries
        ),
        "all_significant_05": all(
            item["all_significant_05"] for item in comparison_summaries
        ),
        "fragile_comparisons": fragile_comparisons,
        "fragile_scenarios": fragile_scenarios,
        "min_significant_05_count_per_scenario": min_sig,
        "min_direction_holds_count_per_scenario": min_dir,
        "scenarios_all_12_significant": sum(
            1 for scenario in scenarios if scenario["summary"]["significant_05_count"] == len(comparison_order)
        ),
        "scenarios_all_12_direction": sum(
            1 for scenario in scenarios if scenario["summary"]["direction_holds_count"] == len(comparison_order)
        ),
        "max_fisher_p_overall": worst_p_item["max_fisher_p"],
        "max_fisher_p_comparison": worst_p_item["comparison"],
        "max_fisher_p_snapshot": worst_p_item["worst_case_snapshot"],
        "fragile_scenario": worst_scenario["removed_snapshot"],
        "fragile_scenario_significant_05_count": worst_scenario["summary"]["significant_05_count"],
        "fragile_scenario_direction_holds_count": worst_scenario["summary"]["direction_holds_count"],
    }

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "alpha": alpha,
        "baseline_tier": BASELINE_TIER,
        "n_per_cell": loaded["n_per_cell"],
        "results_sha256": loaded["results_sha256"],
        "source_snapshots": loaded["source_snapshots"],
        "batches": batches,
        "reported_comparisons": [reported[label] for label in comparison_order],
        "comparisons": comparison_summaries,
        "scenarios": scenarios,
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def render_markdown(audit: dict) -> str:
    """Compact Markdown table for README / English README embedding."""
    lines = [
        "| Comparison | Reported Δ pp (p) | Leave-one-out Δ pp range | Max p (weakest snapshot) | Direction | p < 0.05 |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for item in audit["comparisons"]:
        lines.append(
            f"| {item['comparison']} | {item['reported_delta_pp']:+.2f} "
            f"({item['reported_fisher_p']:.3g}) | "
            f"{item['min_delta_pp']:+.2f} to {item['max_delta_pp']:+.2f} | "
            f"{item['max_fisher_p']:.3g} ({item['worst_case_snapshot']}) | "
            f"{item['direction_holds_count']}/{audit['summary']['batches']} | "
            f"{item['significant_05_count']}/{audit['summary']['batches']} |"
        )
    return "\n".join(lines)


def _format_table(audit: dict) -> str:
    s = audit["summary"]
    lines = [
        f"leave-one-source-snapshot-out influence audit ({SCHEMA})",
        f"alpha={audit['alpha']}  batches={s['batches']}  comparisons={s['comparisons']}  "
        f"n_per_cell={audit['n_per_cell']}",
        "comparison  reported d_pp/p     LOO d_pp range       max p [snapshot]                      dir  sig",
    ]
    for item in audit["comparisons"]:
        lines.append(
            f"{item['comparison']:<10}  {item['reported_delta_pp']:+7.2f} / "
            f"{item['reported_fisher_p']:<9.3g}  "
            f"{item['min_delta_pp']:+7.2f} .. {item['max_delta_pp']:+7.2f}  "
            f"{item['max_fisher_p']:<10.3g} [{item['worst_case_snapshot']}]  "
            f"{item['direction_holds_count']:>2}/{s['batches']}  {item['significant_05_count']:>2}/{s['batches']}"
        )
    lines.append(
        f"summary: all_direction_hold={s['all_direction_hold']} "
        f"all_significant_05={s['all_significant_05']} "
        f"significant_05_total={s['significant_05_total']}/{s['comparison_scenarios']} "
        f"fragile_comparisons={s['fragile_comparisons']}"
    )
    for scenario in audit["scenarios"]:
        if scenario["removed_snapshot"] in s["fragile_scenarios"]:
            lines.append(
                f"fragile scenario: removed {scenario['removed_snapshot']} "
                f"(tier {scenario['removed_tier']}, n={scenario['removed_n']}) -> "
                f"significant {scenario['summary']['significant_05_count']}/12, "
                f"dropped={scenario['summary']['dropped_significance']}, "
                f"direction_failures={scenario['summary']['direction_failures']}"
            )
            for record in scenario["comparisons"]:
                if record["comparison"] in scenario["summary"]["dropped_significance"]:
                    lines.append(
                        f"  {record['comparison']}: baseline {record['baseline_count']}/{record['baseline_n']} "
                        f"vs tier {record['tier_count']}/{record['tier_n']} "
                        f"delta={record['delta_pp']:+.2f} pp p={record['fisher_p']:.3g}"
                    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Leave-one-source-snapshot-out influence audit of the D0-D4 main grid."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--evals", type=Path, default=DEFAULT_EVALS, help="path to raw eval snapshots")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/batch_influence_audit.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="one-sided alpha (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, args.evals, args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"batch_influence_audit: cannot build audit: {exc}", file=sys.stderr)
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
            f"batch_influence_audit: missing {args.out}; run python scripts/batch_influence_audit.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"batch_influence_audit: drift detected in {args.out}; run python scripts/batch_influence_audit.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())