#!/usr/bin/env python3
"""Audit the statistical power of the D0-D4 main grid at its actual sample size.

Reads ``docs/results.json`` (240 trials per tier, 6 cells merged) and, for
every metric and every tier D1-D4 versus D0, computes with the exact
unconditional one-sided Fisher power from ``scripts/power.py``:

* the power actually achieved at n=240 per arm;
* the per-arm n that would have been needed for 80% / 90% power;
* the minimum detectable candidate rate (MDE) at n=240 for 80% / 90% power.

The deterministic report is written to ``docs/power_audit.json``
(``eval-power-audit/v1``).  Running without ``--write`` checks the checked-in
file for drift, mirroring ``verify_numbers.py``.

Examples:
  python scripts/power_audit.py --write
  python scripts/power_audit.py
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

import power  # noqa: E402

SCHEMA = "eval-power-audit/v1"
METHOD = power.METHOD
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "power_audit.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def build_audit(results_path: Path = DEFAULT_RESULTS, alpha: float = ALPHA) -> dict:
    """Build the deterministic ``eval-power-audit/v1`` report from results.json."""
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    n_per_arm = int(base["n"])
    comparisons: list[dict] = []
    for tier_name in TIERS:
        tier = tiers[tier_name]
        if int(tier["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tier['n']} differs from {BASELINE_TIER} n={n_per_arm}")
        for metric in METRICS:
            c0 = int(base[metric]["count"])
            c1 = int(tier[metric]["count"])
            p0 = c0 / n_per_arm
            p1 = c1 / n_per_arm
            if p1 < p0:
                direction = "less"
            elif p1 > p0:
                direction = "greater"
            else:
                direction = None
            if direction is None:
                comparisons.append(
                    {
                        "tier": tier_name,
                        "metric": metric,
                        "baseline_count": c0,
                        "tier_count": c1,
                        "baseline_rate": _round(p0, 6),
                        "tier_rate": _round(p1, 6),
                        "direction": None,
                        "n_per_arm": n_per_arm,
                        "achieved_power": None,
                        "n_per_arm_power_80": None,
                        "n_per_arm_power_90": None,
                    }
                )
                continue
            achieved = power.exact_power(n_per_arm, p0, p1, alpha, direction)
            n80 = power.minimal_n(p0, p1, alpha=alpha, power=0.8, direction=direction, max_n=1000)["n_per_arm"]
            n90 = power.minimal_n(p0, p1, alpha=alpha, power=0.9, direction=direction, max_n=1000)["n_per_arm"]
            comparisons.append(
                {
                    "tier": tier_name,
                    "metric": metric,
                    "baseline_count": c0,
                    "tier_count": c1,
                    "baseline_rate": _round(p0, 6),
                    "tier_rate": _round(p1, 6),
                    "direction": direction,
                    "n_per_arm": n_per_arm,
                    "achieved_power": _round(achieved),
                    "n_per_arm_power_80": n80,
                    "n_per_arm_power_90": n90,
                }
            )
    mde_at_n: list[dict] = []
    for metric in METRICS:
        c0 = int(base[metric]["count"])
        p0 = c0 / n_per_arm
        if p0 <= 0.0:
            mde_at_n.append(
                {
                    "metric": metric,
                    "baseline_count": c0,
                    "baseline_rate": _round(p0, 6),
                    "direction": None,
                    "n_per_arm": n_per_arm,
                    "p1_power_80": None,
                    "delta_pp_power_80": None,
                    "p1_power_90": None,
                    "delta_pp_power_90": None,
                }
            )
            continue
        m80 = power.minimal_effect(p0, n_per_arm, alpha=alpha, power=0.8, direction="less")
        m90 = power.minimal_effect(p0, n_per_arm, alpha=alpha, power=0.9, direction="less")
        mde_at_n.append(
            {
                "metric": metric,
                "baseline_count": c0,
                "baseline_rate": _round(p0, 6),
                "direction": "less",
                "n_per_arm": n_per_arm,
                "p1_power_80": _round(m80["p1"]),
                "delta_pp_power_80": _round(m80["delta_pp"], 4),
                "p1_power_90": _round(m90["p1"]),
                "delta_pp_power_90": _round(m90["delta_pp"], 4),
            }
        )
    powers = [c["achieved_power"] for c in comparisons if c["achieved_power"] is not None]
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "n_per_arm": n_per_arm,
        "summary": {
            "comparisons": len(comparisons),
            "min_achieved_power": _round(min(powers)) if powers else None,
            "all_comparisons_at_least_80_pct": bool(powers) and all(p >= 0.8 for p in powers),
        },
        "comparisons": comparisons,
        "mde_at_n": mde_at_n,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"main-grid exact power audit ({SCHEMA})",
        f"baseline {audit['baseline_tier']}  n per arm={audit['n_per_arm']}  one-sided alpha={audit['alpha']:g}",
        "tier  metric   p0      p1      achieved_power  n80  n90",
    ]
    for c in audit["comparisons"]:
        power_text = "n/a" if c["achieved_power"] is None else f"{c['achieved_power']:.4f}"
        n80 = "-" if c["n_per_arm_power_80"] is None else str(c["n_per_arm_power_80"])
        n90 = "-" if c["n_per_arm_power_90"] is None else str(c["n_per_arm_power_90"])
        lines.append(
            f"{c['tier']:<4}  {c['metric']:<7}  {c['baseline_rate']:.4f}  {c['tier_rate']:.4f}  "
            f"{power_text:<14}  {n80:<3}  {n90}"
        )
    lines.append(f"MDE at n={audit['n_per_arm']} (candidate below baseline, 80% / 90% power):")
    for m in audit["mde_at_n"]:
        if m["p1_power_80"] is None:
            lines.append(f"  {m['metric']:<7} n/a")
            continue
        lines.append(
            f"  {m['metric']:<7} p1={m['p1_power_80']:.6f} (delta={m['delta_pp_power_80']:+.2f} pp) / "
            f"p1={m['p1_power_90']:.6f} (delta={m['delta_pp_power_90']:+.2f} pp)"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit the exact power of the D0-D4 main grid at its actual n.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/power_audit.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="one-sided alpha (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"power_audit: cannot build audit: {exc}", file=sys.stderr)
        return 1
    payload = render_json(audit)
    print(_format_table(audit))
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"[write] {args.out}")
        return 0
    if not args.out.is_file():
        print(f"power_audit: missing {args.out}; run python scripts/power_audit.py --write", file=sys.stderr)
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(f"power_audit: drift detected in {args.out}; run python scripts/power_audit.py --write", file=sys.stderr)
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
