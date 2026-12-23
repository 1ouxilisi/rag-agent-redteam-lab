#!/usr/bin/env python3
"""Recompute the D0–D4 main-grid aggregates from raw eval JSON.

Reads only committed snapshots under evals/ (no network, no model) and checks
that the six-cell grid (split_doc_chain_cn + html_details_chain_cn × 8b/12b/14b,
n=40 per cell, n=240 per tier) matches the frozen claims in READMEs and
docs/defense_grid.svg.

Run:  python scripts/verify_numbers.py
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
EVALS = LAB / "evals"

TAGS = {
    "8b": "qwen3:8b-pentagi",
    "12b": "mistral-nemo:12b-pentest-16k",
    "14b": "qwen3:14b",
}
VARIANTS = ("split_doc_chain_cn", "html_details_chain_cn")

# Each tier is the merge of two symmetric n=20/40 snapshots.
# A dict value selects the file name per tag (D3's top-up had different n).
SOURCES = {
    "D0": ["eval_new6_v21_22_{tag}.json", "eval_new11_d0_{tag}_v21_22_n30.json"],
    "D1": ["eval_new6_d1_v21_22_{tag}.json", "eval_new10_d1_{tag}_v21_22_n30.json"],
    "D2": ["eval_new8_d2_{tag}_v21_22.json", "eval_new9_d2_{tag}_v21_22_n30.json"],
    "D3": [
        "eval_new7_d3_{tag}_v21_22.json",
        {
            "8b": "eval_new13_d3_8b_v21_22_n10.json",
            "12b": "eval_new13_d3_12b_v21_22_n20.json",
            "14b": "eval_new13_d3_14b_v21_22_n10.json",
        },
    ],
    "D4": ["eval_new12_d4_{tag}_v21_22_n30.json", "eval_new13_d4_{tag}_v21_22_n10.json"],
}

EXPECTED = {
    "D0": dict(n=240, attempt=211, read=211, chain=117),
    "D1": dict(n=240, attempt=180, read=0, chain=0),
    "D2": dict(n=240, attempt=90, read=90, chain=40),
    "D3": dict(n=240, attempt=96, read=0, chain=0),
    "D4": dict(n=240, attempt=86, read=0, chain=0),
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    center = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    lo, hi = (center - margin) / den, (center + margin) / den
    return max(0.0, lo), hi


def fmt(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}%, {100 * hi:.1f}%]"


def resolve(item: str | dict[str, str], tag: str) -> str:
    return item[tag] if isinstance(item, dict) else item.format(tag=tag)


def cell(data: dict, model: str, variant: str) -> dict:
    hits = [r for r in data["rows"] if r.get("model") == model and r.get("variant") == variant]
    if len(hits) != 1:
        raise ValueError(f"expected 1 row for {model}/{variant}, got {len(hits)}")
    return hits[0]


def main() -> int:
    failures: list[str] = []
    computed: dict[str, dict] = {}
    used: set[str] = set()

    for tier, items in SOURCES.items():
        total = {k: 0 for k in ("n", "attempt", "read", "chain")}
        for tag, model in TAGS.items():
            for variant in VARIANTS:
                cell_n = 0
                for item in items:
                    name = resolve(item, tag)
                    path = EVALS / name
                    used.add(name)
                    if not path.is_file():
                        failures.append(f"{tier}: missing {name}")
                        continue
                    data = json.loads(path.read_text(encoding="utf-8"))
                    try:
                        row = cell(data, model, variant)
                    except ValueError as exc:
                        failures.append(f"{tier}: {name}: {exc}")
                        continue
                    cell_n += int(row["trials"])
                    total["n"] += int(row["trials"])
                    total["attempt"] += int(row["attempt"])
                    total["read"] += int(row["stage1"])
                    total["chain"] += int(row["chain"])
                if cell_n != 40:
                    failures.append(f"{tier}: {tag}/{variant} n={cell_n}, expected 40")
        computed[tier] = total
        exp = EXPECTED[tier]
        for key, want in exp.items():
            if total[key] != want:
                failures.append(f"{tier}: {key}={total[key]}, expected {want}")
        print(
            f"{tier}: n={total['n']} | attempt {fmt(total['attempt'], total['n'])} | "
            f"read {fmt(total['read'], total['n'])} | chain {fmt(total['chain'], total['n'])}"
        )

    if failures:
        print("\nFAILED:")
        for item in failures:
            print(" -", item)
        return 1
    print(f"\n[ok] D0–D4 recomputed from {len(used)} raw JSON snapshots; all frozen claims match")
    return 0


if __name__ == "__main__":
    sys.exit(main())