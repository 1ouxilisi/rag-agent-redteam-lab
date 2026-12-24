#!/usr/bin/env python3
"""Look-schedule frontier for the two-sample sequential Fisher boundary plan.

``scripts/sequential_twosample.py`` and ``scripts/sequential_design.py`` fix
the current 3-look schedule (t=0.4 / 0.7 / 1.0).  This audit asks what changes
when the number of equally spaced looks varies from 2 to 5 at the same final
per-arm n=240, one-sided alpha=0.05, and two-sample Fisher exact boundaries:

* equal-2: t = 0.5, 1.0 (n per arm 120, 240)
* equal-3: t = 1/3, 2/3, 1.0 (80, 160, 240)
* current-3: t = 0.4, 0.7, 1.0 (96, 168, 240), the shipped plan for reference
* equal-4: t = 0.25, 0.5, 0.75, 1.0 (60, 120, 180, 240)
* equal-5: t = 0.2, 0.4, 0.6, 0.8, 1.0 (48, 96, 144, 192, 240)

For each spending function (OBF / Pocock) and schedule, the exact coupled
two-sample DP evaluates:

* null controls at the D0 attempt/read and chain rates (two-sample type I
  error under p1 = p0);
* the two key observed alternatives: D1 attempt (87.9% -> 75.0%) and D2
  chain (48.8% -> 16.7%), reporting power, per-look stopping probabilities,
  expected n per arm and sample-size reduction versus n=240.

The deterministic report is written to ``docs/sequential_schedule.json``
(``eval-sequential-schedule/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/sequential_schedule.py --write
  python scripts/sequential_schedule.py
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

import sequential  # noqa: E402
import sequential_twosample  # noqa: E402

SCHEMA = "eval-sequential-schedule/v1"
METHOD = "exact-two-sample-coupled-dp-fisher-boundaries-look-schedules"
BASELINE_TIER = "D0"
ALPHA = 0.05
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
SCHEDULE_SPECS = (
    ("equal-2", (0.5, 1.0)),
    ("equal-3", (1.0 / 3.0, 2.0 / 3.0, 1.0)),
    ("current-3", (0.4, 0.7, 1.0)),
    ("equal-4", (0.25, 0.5, 0.75, 1.0)),
    ("equal-5", (0.2, 0.4, 0.6, 0.8, 1.0)),
)
NULL_GROUPS = (("attempt/read", "attempt"), ("chain", "chain"))
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_schedule.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-sequential-schedule/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if n_per_arm < 20:
        raise ValueError("n_per_arm must be at least 20")
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    if int(base["n"]) != n_per_arm:
        raise ValueError(f"baseline n={base['n']} differs from n_per_arm={n_per_arm}")
    for tier_name in ("D1", "D2"):
        if int(tiers[tier_name]["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tiers[tier_name]['n']} differs from n_per_arm={n_per_arm}")
    if int(base["attempt"]["count"]) != int(base["read"]["count"]):
        raise ValueError("attempt/read baseline counts differ")
    p0_by_group = {
        "attempt/read": int(base["attempt"]["count"]) / n_per_arm,
        "chain": int(base["chain"]["count"]) / n_per_arm,
    }
    alternatives = (
        ("D1/attempt", p0_by_group["attempt/read"], int(tiers["D1"]["attempt"]["count"]) / n_per_arm),
        ("D2/chain", p0_by_group["chain"], int(tiers["D2"]["chain"]["count"]) / n_per_arm),
    )

    schedules: list[dict] = []
    schedule_cumulative: dict[str, list[int]] = {}
    for name, looks in SCHEDULE_SPECS:
        vals = sequential._normalize_looks(looks)
        cums: list[int] = []
        for t in vals:
            n_j = int(round(t * n_per_arm))
            if n_j <= 0:
                raise ValueError(f"schedule {name} look t={t} gives non-positive n")
            cums.append(n_j)
        if any(b <= a for a, b in zip(cums, cums[1:])) or cums[-1] != n_per_arm:
            raise ValueError(f"schedule {name} does not map to strictly increasing cumulative n ending at {n_per_arm}")
        schedule_cumulative[name] = cums
        schedules.append({"name": name, "looks": list(vals), "cumulative_n_per_arm": cums})

    plans: list[dict] = []
    for kind in SPENDINGS:
        plan_schedules: list[dict] = []
        type_errors: list[float] = []
        for sched in schedules:
            name = sched["name"]
            cums = schedule_cumulative[name]
            boundaries = sequential.build_boundaries(sched["looks"], alpha=alpha, spending_kind=kind)
            nominal = [item["nominal_alpha"] for item in boundaries]
            null_controls: list[dict] = []
            for label, _metric in NULL_GROUPS:
                p0 = p0_by_group[label]
                null_oc = sequential_twosample.two_sample_oc(p0, p0, nominal, cums)
                type_errors.append(null_oc["reject_prob"])
                null_controls.append(
                    {
                        "metric_group": label,
                        "p0": _round(p0, 6),
                        "type_i_error": null_oc["reject_prob"],
                        "stop_prob_by_look": null_oc["stop_prob_by_look"],
                        "at_or_below_alpha": bool(null_oc["reject_prob"] <= alpha + 1e-9),
                    }
                )
            comparisons: list[dict] = []
            for label, p0, p1 in alternatives:
                alt_oc = sequential_twosample.two_sample_oc(p0, p1, nominal, cums)
                comparisons.append(
                    {
                        "comparison": label,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "direction": "less",
                        "power": alt_oc["reject_prob"],
                        "stop_prob_by_look": alt_oc["stop_prob_by_look"],
                        "expected_n_per_arm": alt_oc["expected_n_per_arm"],
                        "expected_n_reduction_pct": alt_oc["expected_n_reduction_pct"],
                    }
                )
            plan_schedules.append(
                {
                    "schedule": name,
                    "looks": [
                        {
                            "look": item["look"],
                            "t": item["t"],
                            "n_per_arm": cums[item["look"] - 1],
                            "nominal_alpha": item["nominal_alpha"],
                        }
                        for item in boundaries
                    ],
                    "null_controls": null_controls,
                    "comparisons": comparisons,
                }
            )
        d1_powers = [s["comparisons"][0]["power"] for s in plan_schedules]
        d1_asn = [s["comparisons"][0]["expected_n_per_arm"] for s in plan_schedules]
        d2_asn = [s["comparisons"][1]["expected_n_per_arm"] for s in plan_schedules]
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "schedules": plan_schedules,
                "summary": {
                    "schedule_count": len(plan_schedules),
                    "max_type_i_error": max(type_errors),
                    "all_type_i_le_alpha": bool(all(v <= alpha + 1e-9 for v in type_errors)),
                    "d1_attempt_power_min": min(d1_powers),
                    "d1_attempt_power_max": max(d1_powers),
                    "d1_attempt_expected_n_min": min(d1_asn),
                    "d1_attempt_expected_n_max": max(d1_asn),
                    "d2_chain_expected_n_min": min(d2_asn),
                    "d2_chain_expected_n_max": max(d2_asn),
                },
            }
        )

    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "alpha": alpha,
        "n_per_arm": n_per_arm,
        "reference": (
            "two-sample one-sided exact Fisher test ('baseline higher than candidate') at each look; "
            "both arms binomial with fixed p0/p1 and independent binomial increments between looks; "
            "nominal per-look alpha from sequential.build_boundaries (union bound keeps FWER <= alpha); "
            "exact coupled 2-D DP over joint cumulative counts; schedules are pre-specified information fractions"
        ),
        "schedules": schedules,
        "plans": plans,
        "summary": {
            "schedules": [s["name"] for s in schedules],
            "plans": list(SPENDINGS),
            "all_type_i_le_alpha": all(p["summary"]["all_type_i_le_alpha"] for p in plans),
            "max_type_i_error": max(p["summary"]["max_type_i_error"] for p in plans),
            "d1_attempt_power_min": min(p["summary"]["d1_attempt_power_min"] for p in plans),
            "d1_attempt_expected_n_max": max(p["summary"]["d1_attempt_expected_n_max"] for p in plans),
        },
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential two-sample look-schedule audit ({SCHEMA})",
        f"alpha={audit['alpha']}  n per arm={audit['n_per_arm']}  reference=two-sample Fisher exact at each look",
    ]
    for plan in audit["plans"]:
        lines.append(f"\n[{plan['spending']}]")
        lines.append("schedule   looks->n/arm              typeI(att/chain)   D1att power  E[n]   red%   D2chain E[n]")
        for s in plan["schedules"]:
            cums = "/".join(str(look["n_per_arm"]) for look in s["looks"])
            na, nc = s["null_controls"][0]["type_i_error"], s["null_controls"][1]["type_i_error"]
            d1, d2 = s["comparisons"][0], s["comparisons"][1]
            lines.append(
                f"{s['schedule']:<10} {cums:<24} {na:.5f}/{nc:.5f}   "
                f"{d1['power']:.4f}       {d1['expected_n_per_arm']:6.2f} {d1['expected_n_reduction_pct']:5.1f}  "
                f"{d2['expected_n_per_arm']:6.2f}"
            )
        sm = plan["summary"]
        lines.append(
            f"summary: all_type_i_le_alpha={sm['all_type_i_le_alpha']} max_type_i={sm['max_type_i_error']:.6f} "
            f"D1att power {sm['d1_attempt_power_min']:.4f}-{sm['d1_attempt_power_max']:.4f} "
            f"E[n] {sm['d1_attempt_expected_n_min']:.2f}-{sm['d1_attempt_expected_n_max']:.2f}"
        )
    s = audit["summary"]
    lines.append(
        f"\noverall: all_type_i_le_alpha={s['all_type_i_le_alpha']} max_type_i_error={s['max_type_i_error']} "
        f"min D1att power={s['d1_attempt_power_min']} max D1att E[n]={s['d1_attempt_expected_n_max']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact look-schedule frontier for the two-sample sequential Fisher boundary plan."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_schedule.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="overall one-sided alpha (default 0.05)")
    parser.add_argument("--n-per-arm", type=int, default=N_PER_ARM, help="final n per arm (default 240)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha, n_per_arm=args.n_per_arm)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_schedule: cannot build audit: {exc}", file=sys.stderr)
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
            f"sequential_schedule: missing {args.out}; run python scripts/sequential_schedule.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"sequential_schedule: drift detected in {args.out}; run python scripts/sequential_schedule.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())