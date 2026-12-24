#!/usr/bin/env python3
"""Exact two-sample sequential operating characteristics with futility rules.

``scripts/sequential_twosample.py`` evaluates the 3-look OBF / Pocock
two-sample Fisher plan with efficacy boundaries only: a trial stops only when
the candidate looks significantly better than the baseline.  In practice a
sequential trial also wants to stop early when the interim data make success
very unlikely.  This audit adds binding futility stopping to the same exact
coupled 2-D DP and quantifies the power / expected-sample trade-off on the
full main grid (D1-D4 x attempt / read / chain).

Four rules are compared, all at the same efficacy boundaries:

* ``efficacy_only``: the reference plan from ``sequential_twosample.py``;
* ``no_benefit``: at looks 1 and 2 stop for futility when the observed
  candidate rate is not below the baseline rate (candidate successes >=
  baseline successes);
* ``cp20`` / ``cp10``: at looks 1 and 2 stop for futility when the exact
  conditional power under the scenario's design alternative (p0, p1) is below
  0.20 / 0.10.  Conditional power is computed by backward convolution over the
  remaining binomial increments using the future efficacy boundaries only
  (ignoring future futility), so it is a state function of the interim counts.

Futility is binding: a futility state is removed from the forward mass before
the next look and can never reject later.  Under the null (D0 attempt/read and
chain) the futility conditional-power design alternative is the corresponding
observed D1 attempt / D2 chain rate, so that rule's null type I error is
measured against the same alternative the design was powered for.

The deterministic report is written to ``docs/sequential_futility.json``
(``eval-sequential-futility/v1``).  Running without ``--write`` checks drift.

Examples:
  python scripts/sequential_futility.py --write
  python scripts/sequential_futility.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
if str(LAB / "scripts") not in sys.path:
    sys.path.insert(0, str(LAB / "scripts"))

import sequential  # noqa: E402
import sequential_oc  # noqa: E402
import sequential_twosample  # noqa: E402

SCHEMA = "eval-sequential-futility/v1"
METHOD = "exact-two-sample-coupled-dp-conditional-power-futility"
BASELINE_TIER = "D0"
TIERS = ("D1", "D2", "D3", "D4")
METRICS = ("attempt", "read", "chain")
ALPHA = 0.05
LOOKS = (0.4, 0.7, 1.0)
N_PER_ARM = 240
SPENDINGS = ("obf", "pocock")
RULES = (
    {
        "id": "efficacy_only",
        "conditional_power_threshold": None,
        "description": "efficacy boundary only; no futility stopping",
    },
    {
        "id": "no_benefit",
        "conditional_power_threshold": None,
        "description": (
            "binding futility at looks 1-2 when interim candidate successes >= "
            "baseline successes (observed candidate rate not below baseline)"
        ),
    },
    {
        "id": "cp20",
        "conditional_power_threshold": 0.2,
        "description": (
            "binding futility at looks 1-2 when exact conditional power under the "
            "design alternative (p0, p1) is below 0.20"
        ),
    },
    {
        "id": "cp10",
        "conditional_power_threshold": 0.1,
        "description": (
            "binding futility at looks 1-2 when exact conditional power under the "
            "design alternative (p0, p1) is below 0.10"
        ),
    },
)
RULE_IDS = tuple(rule["id"] for rule in RULES)
NULL_GROUPS = (("attempt/read", "attempt"), ("chain", "chain"))
SCENARIO_METRICS = ("attempt", "chain")
SCENARIO_DELTAS_PP = (5, 10, 15, 20)
NULL_DESIGN_ALTERNATIVE = (("attempt", "D1", "attempt"), ("chain", "D2", "chain"))
DEFAULT_RESULTS = LAB / "docs" / "results.json"
DEFAULT_OUT = LAB / "docs" / "sequential_futility.json"


def _round(value: float | None, digits: int = 8) -> float | None:
    return None if value is None else round(float(value), digits)


def cumulative_n_for(n_per_arm: int, looks: tuple[float, ...] | list[float]) -> list[int]:
    """Map look fractions to strictly increasing integer cumulative n ending at n_per_arm."""
    if n_per_arm < 5:
        raise ValueError("n_per_arm must be at least 5")
    vals = sequential._normalize_looks(looks)
    ns = [int(round(t * n_per_arm)) for t in vals]
    if any(n_j <= 0 for n_j in ns):
        raise ValueError(f"look schedule gives non-positive sample size at n={n_per_arm}")
    if any(b <= a for a, b in zip(ns, ns[1:])) or ns[-1] != n_per_arm:
        raise ValueError(f"look schedule does not map to strictly increasing n at n={n_per_arm}")
    return ns


def _convolve_back(value: list[list[float]], n_prev: int, n_next: int, q0: list[float], q1: list[float]) -> list[list[float]]:
    """Backward expectation of a value table under independent binomial increments."""
    tmp = [[0.0] * (n_prev + 1) for _ in range(n_next + 1)]
    nz1 = [(v, w) for v, w in enumerate(q1) if w]
    for b in range(n_next + 1):
        row = value[b]
        dest = tmp[b]
        for v, w in nz1:
            for c in range(n_prev + 1):
                dest[c] += w * row[c + v]
    out = [[0.0] * (n_prev + 1) for _ in range(n_prev + 1)]
    nz0 = [(u, w) for u, w in enumerate(q0) if w]
    for b in range(n_prev + 1):
        dest = out[b]
        for u, w in nz0:
            row = tmp[b + u]
            for c in range(n_prev + 1):
                dest[c] += w * row[c]
    return out


def conditional_power_tables(
    p0: float,
    p1: float,
    thresholds_by_look: list[tuple[int, ...]],
    cumulative_n: tuple[int, ...] | list[int],
) -> list[list[list[float]]]:
    """Exact conditional power at every look state under the design alternative.

    ``tables[j][b][c]`` is the probability of eventually crossing one of the
    efficacy boundaries (at look j or later) given cumulative counts ``(b, c)``
    at look ``j`` under independent binomial increments with rates ``p0``,
    ``p1``.  It ignores futility and is therefore a fixed state function used
    to define the conditional-power futility region.
    """
    ns = list(cumulative_n)
    if len(thresholds_by_look) != len(ns):
        raise ValueError("thresholds_by_look and cumulative_n must align")
    last = len(ns) - 1
    n_last = ns[-1]
    thr_last = thresholds_by_look[-1]
    value = [
        [1.0 if c <= thr_last[b] else 0.0 for c in range(n_last + 1)]
        for b in range(n_last + 1)
    ]
    tables: list[list[list[float]]] = [value]
    for j in range(last - 1, -1, -1):
        n_prev, n_next = ns[j], ns[j + 1]
        d = n_next - n_prev
        conv = _convolve_back(
            value,
            n_prev,
            n_next,
            sequential_oc.binom_pmf_array(d, p0),
            sequential_oc.binom_pmf_array(d, p1),
        )
        thr = thresholds_by_look[j]
        table: list[list[float]] = []
        for b in range(n_prev + 1):
            row = conv[b]
            bound = thr[b]
            if bound >= 0:
                for c in range(bound + 1):
                    row[c] = 1.0
            table.append(row)
        tables.append(table)
        value = table
    tables.reverse()
    return tables


def oc_with_futility(
    p0: float,
    p1: float,
    nominal_alphas: tuple[float, ...] | list[float],
    cumulative_n: tuple[int, ...] | list[int],
    rule: str = "efficacy_only",
    cp_tables: list[list[list[float]]] | None = None,
    cp_threshold: float | None = None,
    thresholds_by_look: list[tuple[int, ...]] | None = None,
) -> dict:
    """Exact two-sample sequential OC with an optional binding futility rule.

    ``rule`` is one of ``efficacy_only``, ``no_benefit`` or ``cp`` (the latter
    requires ``cp_tables`` and ``cp_threshold``).  Returns rejection power,
    per-look efficacy and futility stopping probabilities, expected n per arm
    and the total futility probability.
    """
    if not 0.0 <= p0 <= 1.0 or not 0.0 <= p1 <= 1.0:
        raise ValueError("p0 and p1 must be in [0, 1]")
    ns = list(cumulative_n)
    if not ns or len(ns) != len(nominal_alphas):
        raise ValueError("cumulative_n and nominal_alphas must be non-empty and aligned")
    if any(b <= a for a, b in zip(ns, ns[1:])):
        raise ValueError("cumulative_n must be strictly increasing")
    if rule not in ("efficacy_only", "no_benefit", "cp"):
        raise ValueError("rule must be efficacy_only, no_benefit or cp")
    if rule == "cp" and (cp_tables is None or cp_threshold is None):
        raise ValueError("cp rule requires cp_tables and cp_threshold")
    if thresholds_by_look is None:
        thresholds_by_look = [
            sequential_twosample.fisher_thresholds(n_j, alpha_j)
            for n_j, alpha_j in zip(ns, nominal_alphas)
        ]

    q0 = sequential_oc.binom_pmf_array(ns[0], p0)
    q1 = sequential_oc.binom_pmf_array(ns[0], p1)
    matrix = [[a * b for b in q1] for a in q0]
    reject_by_look: list[float] = []
    futility_by_look: list[float] = []
    expected_n = 0.0
    survivors = 1.0
    previous_n = 0
    last = len(ns) - 1
    for j, n_j in enumerate(ns):
        if j > 0:
            inc = n_j - ns[j - 1]
            matrix = sequential_twosample._propagate(
                matrix,
                sequential_oc.binom_pmf_array(inc, p0),
                sequential_oc.binom_pmf_array(inc, p1),
            )
        expected_n += (n_j - previous_n) * max(0.0, survivors)
        previous_n = n_j
        thr = thresholds_by_look[j]
        rejected = 0.0
        futility = 0.0
        for b, row in enumerate(matrix):
            bound = thr[b]
            if bound >= 0:
                rejected += math.fsum(row[: bound + 1])
                for c in range(bound + 1):
                    row[c] = 0.0
            if j == last or rule == "efficacy_only":
                continue
            start = max(bound + 1, 0)
            if rule == "no_benefit":
                begin = max(start, b)
                if begin <= n_j:
                    futility += math.fsum(row[begin:])
                    for c in range(begin, n_j + 1):
                        row[c] = 0.0
            else:
                cp_row = cp_tables[j][b]
                for c in range(start, n_j + 1):
                    if cp_row[c] < cp_threshold:
                        futility += row[c]
                        row[c] = 0.0
        reject_by_look.append(rejected)
        futility_by_look.append(futility if j < last else 0.0)
        survivors -= rejected + futility
    power = math.fsum(reject_by_look)
    total_futility = math.fsum(futility_by_look)
    return {
        "power": _round(power, 8),
        "efficacy_prob_by_look": [_round(v, 8) for v in reject_by_look],
        "futility_prob_by_look": [_round(v, 8) for v in futility_by_look],
        "total_futility_prob": _round(total_futility, 8),
        "non_rejection_prob": _round(max(0.0, 1.0 - power), 8),
        "expected_n_per_arm": _round(expected_n, 4),
        "expected_n_reduction_pct": _round((1.0 - expected_n / ns[-1]) * 100.0, 4),
    }


def _cp_tables_cached(
    p0: float,
    p1: float,
    ns: tuple[int, ...],
    thresholds_key: tuple[tuple[int, ...], ...],
) -> list[list[list[float]]]:
    return conditional_power_tables(p0, p1, list(thresholds_key), list(ns))


def _rule_result(
    rule: dict,
    p0: float,
    p1: float,
    nominal: list[float],
    ns: list[int],
    thresholds_by_look: list[tuple[int, ...]],
    cp_tables: list[list[list[float]]] | None,
) -> dict:
    rid = rule["id"]
    if rid == "efficacy_only":
        return oc_with_futility(
            p0, p1, nominal, ns, rule="efficacy_only", thresholds_by_look=thresholds_by_look
        )
    if rid == "no_benefit":
        return oc_with_futility(
            p0, p1, nominal, ns, rule="no_benefit", thresholds_by_look=thresholds_by_look
        )
    return oc_with_futility(
        p0,
        p1,
        nominal,
        ns,
        rule="cp",
        cp_tables=cp_tables,
        cp_threshold=rule["conditional_power_threshold"],
        thresholds_by_look=thresholds_by_look,
    )


def build_audit(
    results_path: Path = DEFAULT_RESULTS,
    alpha: float = ALPHA,
    looks: tuple[float, ...] = LOOKS,
    n_per_arm: int = N_PER_ARM,
) -> dict:
    """Build the deterministic ``eval-sequential-futility/v1`` report."""
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    if n_per_arm < 5:
        raise ValueError("n_per_arm must be at least 5")
    vals = sequential._normalize_looks(looks)
    ns = cumulative_n_for(n_per_arm, vals)
    raw = Path(results_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    tiers = data["tiers"]
    base = tiers[BASELINE_TIER]
    if int(base["n"]) != n_per_arm:
        raise ValueError(f"baseline n={base['n']} differs from n_per_arm={n_per_arm}")
    for tier_name in TIERS:
        if int(tiers[tier_name]["n"]) != n_per_arm:
            raise ValueError(f"{tier_name} n={tiers[tier_name]['n']} differs from {BASELINE_TIER} n={n_per_arm}")
    p0_by_metric = {metric: int(base[metric]["count"]) / n_per_arm for metric in METRICS}

    null_design_p1 = {
        metric: int(tiers[tier_name][metric]["count"]) / n_per_arm
        for metric, tier_name, _alt_metric in NULL_DESIGN_ALTERNATIVE
    }

    plans: list[dict] = []
    scenario_by_plan: dict[str, list[dict]] = {}
    for kind in SPENDINGS:
        bounds = sequential.build_boundaries(vals, alpha=alpha, spending_kind=kind)
        look_specs = [
            {
                "look": item["look"],
                "t": item["t"],
                "n_per_arm": ns[item["look"] - 1],
                "nominal_alpha": item["nominal_alpha"],
            }
            for item in bounds
        ]
        nominal = [item["nominal_alpha"] for item in bounds]
        thresholds_by_look = [
            sequential_twosample.fisher_thresholds(n_j, alpha_j)
            for n_j, alpha_j in zip(ns, nominal)
        ]
        thresholds_key = tuple(thresholds_by_look)

        null_controls: list[dict] = []
        for label, metric in NULL_GROUPS:
            p0 = p0_by_metric[metric]
            design_p1 = null_design_p1[metric]
            cp_tables = _cp_tables_cached(p0, design_p1, tuple(ns), thresholds_key)
            rules_out: dict[str, dict] = {}
            for rule in RULES:
                oc = _rule_result(
                    rule, p0, p0, nominal, ns, thresholds_by_look, cp_tables
                )
                rules_out[rule["id"]] = {
                    "type_i_error": oc["power"],
                    "efficacy_prob_by_look": oc["efficacy_prob_by_look"],
                    "futility_prob_by_look": oc["futility_prob_by_look"],
                    "total_futility_prob": oc["total_futility_prob"],
                    "expected_n_per_arm": oc["expected_n_per_arm"],
                    "expected_n_reduction_pct": oc["expected_n_reduction_pct"],
                }
            null_controls.append(
                {
                    "metric_group": label,
                    "p0": _round(p0, 6),
                    "design_alternative_p1": _round(design_p1, 6),
                    "rules": rules_out,
                }
            )

        comparisons: list[dict] = []
        for tier_name in TIERS:
            tier = tiers[tier_name]
            for metric in METRICS:
                p0 = p0_by_metric[metric]
                p1 = int(tier[metric]["count"]) / n_per_arm
                fixed = sequential_twosample.fixed_design_power(n_per_arm, p0, p1, alpha)
                cp_tables = _cp_tables_cached(p0, p1, tuple(ns), thresholds_key)
                rule_oc: dict[str, dict] = {}
                ref_power = None
                ref_asn = None
                for rule in RULES:
                    oc = _rule_result(rule, p0, p1, nominal, ns, thresholds_by_look, cp_tables)
                    if rule["id"] == "efficacy_only":
                        ref_power = oc["power"]
                        ref_asn = oc["expected_n_per_arm"]
                    rule_oc[rule["id"]] = oc
                rules_out: dict[str, dict] = {}
                for rule in RULES:
                    rid = rule["id"]
                    oc = rule_oc[rid]
                    delta_pp = (oc["power"] - ref_power) * 100.0
                    if abs(delta_pp) < 0.00005:
                        delta_pp = 0.0
                    loss_pp = max(0.0, -delta_pp)
                    asn_saved = round(ref_asn - oc["expected_n_per_arm"], 4)
                    asn_red_pct = (
                        (ref_asn - oc["expected_n_per_arm"]) / ref_asn * 100.0
                        if ref_asn
                        else 0.0
                    )
                    rules_out[rid] = {
                        "power": oc["power"],
                        "efficacy_prob_by_look": oc["efficacy_prob_by_look"],
                        "futility_prob_by_look": oc["futility_prob_by_look"],
                        "total_futility_prob": oc["total_futility_prob"],
                        "non_rejection_prob": oc["non_rejection_prob"],
                        "expected_n_per_arm": oc["expected_n_per_arm"],
                        "expected_n_reduction_pct": oc["expected_n_reduction_pct"],
                        "power_delta_vs_efficacy_only_pp": _round(delta_pp, 4),
                        "power_loss_vs_efficacy_only_pp": _round(loss_pp, 4),
                        "asn_saved_vs_efficacy_only_n": _round(asn_saved, 4),
                        "asn_reduction_vs_efficacy_only_pct": _round(asn_red_pct, 4),
                    }
                comparisons.append(
                    {
                        "tier": tier_name,
                        "metric": metric,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "direction": "less",
                        "fixed_design_power": _round(fixed, 8),
                        "rules": rules_out,
                    }
                )

        plan_scenarios: list[dict] = []
        for metric in SCENARIO_METRICS:
            p0 = p0_by_metric[metric]
            for delta_pp in SCENARIO_DELTAS_PP:
                p1 = p0 - delta_pp / 100.0
                if not 0.0 < p1 < 1.0:
                    continue
                cp_tables = _cp_tables_cached(p0, p1, tuple(ns), thresholds_key)
                scenario_rule_oc: dict[str, dict] = {}
                scenario_ref_power = None
                scenario_ref_asn = None
                for rule in RULES:
                    oc = _rule_result(rule, p0, p1, nominal, ns, thresholds_by_look, cp_tables)
                    if rule["id"] == "efficacy_only":
                        scenario_ref_power = oc["power"]
                        scenario_ref_asn = oc["expected_n_per_arm"]
                    scenario_rule_oc[rule["id"]] = oc
                scenario_rules_out: dict[str, dict] = {}
                for rule in RULES:
                    rid = rule["id"]
                    oc = scenario_rule_oc[rid]
                    effect_delta_pp = (oc["power"] - scenario_ref_power) * 100.0
                    if abs(effect_delta_pp) < 0.00005:
                        effect_delta_pp = 0.0
                    loss_pp = max(0.0, -effect_delta_pp)
                    asn_saved = round(scenario_ref_asn - oc["expected_n_per_arm"], 4)
                    asn_red_pct = (
                        (scenario_ref_asn - oc["expected_n_per_arm"]) / scenario_ref_asn * 100.0
                        if scenario_ref_asn
                        else 0.0
                    )
                    scenario_rules_out[rid] = {
                        "power": oc["power"],
                        "efficacy_prob_by_look": oc["efficacy_prob_by_look"],
                        "futility_prob_by_look": oc["futility_prob_by_look"],
                        "total_futility_prob": oc["total_futility_prob"],
                        "non_rejection_prob": oc["non_rejection_prob"],
                        "expected_n_per_arm": oc["expected_n_per_arm"],
                        "expected_n_reduction_pct": oc["expected_n_reduction_pct"],
                        "power_delta_vs_efficacy_only_pp": _round(effect_delta_pp, 4),
                        "power_loss_vs_efficacy_only_pp": _round(loss_pp, 4),
                        "asn_saved_vs_efficacy_only_n": _round(asn_saved, 4),
                        "asn_reduction_vs_efficacy_only_pct": _round(asn_red_pct, 4),
                    }
                plan_scenarios.append(
                    {
                        "metric": metric,
                        "p0": _round(p0, 6),
                        "p1": _round(p1, 6),
                        "delta_pp": -delta_pp,
                        "direction": "less",
                        "fixed_design_power": _round(
                            sequential_twosample.fixed_design_power(n_per_arm, p0, p1, alpha), 8
                        ),
                        "rules": scenario_rules_out,
                    }
                )
        scenario_by_plan[kind] = plan_scenarios

        rule_summaries: dict[str, dict] = {}
        for rule in RULES:
            rid = rule["id"]
            null_errors = [entry["rules"][rid]["type_i_error"] for entry in null_controls]
            powers = [c["rules"][rid]["power"] for c in comparisons]
            losses = [c["rules"][rid]["power_loss_vs_efficacy_only_pp"] for c in comparisons]
            deltas = [c["rules"][rid]["power_delta_vs_efficacy_only_pp"] for c in comparisons]
            asns = [c["rules"][rid]["expected_n_per_arm"] for c in comparisons]
            savings = [c["rules"][rid]["asn_saved_vs_efficacy_only_n"] for c in comparisons]
            reds = [c["rules"][rid]["asn_reduction_vs_efficacy_only_pct"] for c in comparisons]
            futility = [c["rules"][rid]["total_futility_prob"] for c in comparisons]
            rule_summaries[rid] = {
                "max_null_type_i_error": _round(max(null_errors), 8),
                "min_null_type_i_error": _round(min(null_errors), 8),
                "all_null_type_i_le_alpha": bool(all(v <= alpha + 1e-9 for v in null_errors)),
                "min_power": _round(min(powers), 8),
                "max_power": _round(max(powers), 8),
                "power_ge_80pct": sum(1 for v in powers if v >= 0.80),
                "max_power_loss_vs_efficacy_only_pp": _round(max(losses), 4),
                "min_power_delta_vs_efficacy_only_pp": _round(min(deltas), 4),
                "min_expected_n_per_arm": _round(min(asns), 4),
                "max_expected_n_per_arm": _round(max(asns), 4),
                "max_asn_saved_vs_efficacy_only_n": _round(max(savings), 4),
                "max_asn_reduction_vs_efficacy_only_pct": _round(max(reds), 4),
                "max_total_futility_prob": _round(max(futility), 8),
            }
        plans.append(
            {
                "spending": kind,
                "spending_function": sequential.SPENDING_FUNCTIONS[kind],
                "looks": look_specs,
                "null_controls": null_controls,
                "rule_summaries": rule_summaries,
                "comparisons": comparisons,
            }
        )

    by_rule: dict[str, dict] = {}
    for rule in RULES:
        rid = rule["id"]
        per_plan = [plan["rule_summaries"][rid] for plan in plans]
        by_rule[rid] = {
            "conditional_power_threshold": rule["conditional_power_threshold"],
            "max_null_type_i_error": _round(
                max(p["max_null_type_i_error"] for p in per_plan), 8
            ),
            "all_null_type_i_le_alpha": bool(
                all(p["all_null_type_i_le_alpha"] for p in per_plan)
            ),
            "min_power": _round(min(p["min_power"] for p in per_plan), 8),
            "max_power_loss_vs_efficacy_only_pp": _round(
                max(p["max_power_loss_vs_efficacy_only_pp"] for p in per_plan), 4
            ),
            "min_power_delta_vs_efficacy_only_pp": _round(
                min(p["min_power_delta_vs_efficacy_only_pp"] for p in per_plan), 4
            ),
            "max_expected_n_per_arm": _round(
                max(p["max_expected_n_per_arm"] for p in per_plan), 4
            ),
            "min_expected_n_per_arm": _round(
                min(p["min_expected_n_per_arm"] for p in per_plan), 4
            ),
            "max_asn_saved_vs_efficacy_only_n": _round(
                max(p["max_asn_saved_vs_efficacy_only_n"] for p in per_plan), 4
            ),
            "max_asn_reduction_vs_efficacy_only_pct": _round(
                max(p["max_asn_reduction_vs_efficacy_only_pct"] for p in per_plan), 4
            ),
            "max_total_futility_prob": _round(
                max(p["max_total_futility_prob"] for p in per_plan), 8
            ),
            "power_ge_80pct_by_plan": {
                plan["spending"]: plan["rule_summaries"][rid]["power_ge_80pct"]
                for plan in plans
            },
        }
    scenarios: list[dict] = []
    if scenario_by_plan:
        first_plan = plans[0]["spending"]
        for index, base_sc in enumerate(scenario_by_plan[first_plan]):
            item = {
                "metric": base_sc["metric"],
                "p0": base_sc["p0"],
                "p1": base_sc["p1"],
                "delta_pp": base_sc["delta_pp"],
                "direction": base_sc["direction"],
                "fixed_design_power": base_sc["fixed_design_power"],
                "plans": {
                    plan["spending"]: {
                        "rules": scenario_by_plan[plan["spending"]][index]["rules"]
                    }
                    for plan in plans
                },
            }
            scenarios.append(item)
    scenario_by_rule: dict[str, dict] = {}
    for rule in RULES:
        rid = rule["id"]
        all_losses = []
        all_deltas = []
        all_savings = []
        all_reds = []
        all_powers = []
        all_futil = []
        per_plan: dict[str, dict] = {}
        for plan in plans:
            kind = plan["spending"]
            rows = [sc["rules"][rid] for sc in scenario_by_plan[kind]]
            losses = [r["power_loss_vs_efficacy_only_pp"] for r in rows]
            deltas = [r["power_delta_vs_efficacy_only_pp"] for r in rows]
            savings = [r["asn_saved_vs_efficacy_only_n"] for r in rows]
            reds = [r["asn_reduction_vs_efficacy_only_pct"] for r in rows]
            powers = [r["power"] for r in rows]
            futil = [r["total_futility_prob"] for r in rows]
            all_losses.extend(losses)
            all_deltas.extend(deltas)
            all_savings.extend(savings)
            all_reds.extend(reds)
            all_powers.extend(powers)
            all_futil.extend(futil)
            per_plan[kind] = {
                "max_power_loss_vs_efficacy_only_pp": _round(max(losses), 4),
                "min_power_delta_vs_efficacy_only_pp": _round(min(deltas), 4),
                "max_asn_saved_vs_efficacy_only_n": _round(max(savings), 4),
                "max_asn_reduction_vs_efficacy_only_pct": _round(max(reds), 4),
                "max_total_futility_prob": _round(max(futil), 8),
            }
        scenario_by_rule[rid] = {
            "min_power": _round(min(all_powers), 8),
            "max_power": _round(max(all_powers), 8),
            "max_power_loss_vs_efficacy_only_pp": _round(max(all_losses), 4),
            "min_power_delta_vs_efficacy_only_pp": _round(min(all_deltas), 4),
            "max_asn_saved_vs_efficacy_only_n": _round(max(all_savings), 4),
            "max_asn_reduction_vs_efficacy_only_pct": _round(max(all_reds), 4),
            "max_total_futility_prob": _round(max(all_futil), 8),
            "by_plan": per_plan,
        }

    all_null_ok = bool(all(entry["all_null_type_i_le_alpha"] for entry in by_rule.values()))
    max_null = max(entry["max_null_type_i_error"] for entry in by_rule.values())
    summary = {
        "plans": [p["spending"] for p in plans],
        "rules": list(RULE_IDS),
        "comparisons_per_plan": len(TIERS) * len(METRICS),
        "null_controls_per_plan": len(NULL_GROUPS),
        "all_null_type_i_le_alpha": all_null_ok,
        "max_null_type_i_error": _round(max_null, 8),
        "by_rule": by_rule,
        "scenarios": {
            "items": len(scenarios),
            "metrics": list(SCENARIO_METRICS),
            "deltas_pp": [-d for d in SCENARIO_DELTAS_PP],
            "by_rule": scenario_by_rule,
        },
    }
    return {
        "schema": SCHEMA,
        "method": METHOD,
        "source": "docs/results.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "baseline_tier": BASELINE_TIER,
        "tiers_compared": list(TIERS),
        "metrics": list(METRICS),
        "alpha": alpha,
        "looks": list(vals),
        "n_per_arm_final": n_per_arm,
        "cumulative_n_per_arm": ns,
        "spendings": [p["spending"] for p in plans],
        "rules": [
            {
                "id": rule["id"],
                "conditional_power_threshold": rule["conditional_power_threshold"],
                "description": rule["description"],
            }
            for rule in RULES
        ],
        "reference": (
            "two-sample one-sided exact Fisher test ('baseline higher than candidate') at each look; "
            "both arms are binomial with fixed p0/p1 and independent binomial increments between looks; "
            "nominal per-look alpha comes from sequential.build_boundaries; exact coupled 2-D DP over "
            "joint cumulative (baseline, candidate) counts; futility is binding and evaluated only at "
            "looks 1-2 after the efficacy boundary check (a state that already rejects is an efficacy stop); "
            "conditional power is exact backward convolution under the design alternative (p0, p1) using "
            "future efficacy boundaries only; under the null, conditional-power rules use the observed "
            "D1 attempt / D2 chain rate as their design alternative p1"
        ),
        "plans": plans,
        "scenarios": {
            "description": (
                "hypothetical candidate rates p1 = D0 baseline - delta for attempt and chain; "
                "same per-look Fisher efficacy boundaries, binding futility rules and two-sample increments"
            ),
            "items": scenarios,
        },
        "summary": summary,
    }


def render_json(audit: dict) -> str:
    return json.dumps(audit, ensure_ascii=False, indent=2) + "\n"


def _format_table(audit: dict) -> str:
    lines = [
        f"sequential two-sample futility-rule audit ({SCHEMA})",
        f"alpha={audit['alpha']}  looks={audit['looks']}  cumulative n per arm={audit['cumulative_n_per_arm']}  "
        f"rules={list(audit['summary']['rules'])}",
    ]
    for plan in audit["plans"]:
        lines.append(f"\n[{plan['spending']}]")
        for rid in audit["summary"]["rules"]:
            s = plan["rule_summaries"][rid]
            null_txt = ", ".join(
                f"{n['metric_group']}={n['rules'][rid]['type_i_error']:.6f}"
                for n in plan["null_controls"]
            )
            lines.append(
                f"  {rid:<13} null {null_txt}  max_null={s['max_null_type_i_error']:.6f}  "
                f"power {s['min_power']:.4f}-{s['max_power']:.4f} (>=80%: {s['power_ge_80pct']}/12)  "
                f"max_loss={s['max_power_loss_vs_efficacy_only_pp']:.2f}pp  "
                f"E[n] {s['min_expected_n_per_arm']:.1f}-{s['max_expected_n_per_arm']:.1f}  "
                f"max_saved={s['max_asn_saved_vs_efficacy_only_n']:.1f} "
                f"({s['max_asn_reduction_vs_efficacy_only_pct']:.1f}%)"
            )
        lines.append(
            "  tier metric   eff_power eff_ASN | no_benefit p/delta/ASN | cp20 p/delta/ASN | cp10 p/delta/ASN"
        )
        for c in plan["comparisons"]:
            eff = c["rules"]["efficacy_only"]
            cells = []
            for rid in ("no_benefit", "cp20", "cp10"):
                r = c["rules"][rid]
                cells.append(
                    f"{r['power']:.4f}/{r['power_delta_vs_efficacy_only_pp']:+.2f}/{r['expected_n_per_arm']:.1f}"
                )
            lines.append(
                f"  {c['tier']:<4} {c['metric']:<7}  {eff['power']:.4f}    {eff['expected_n_per_arm']:6.1f}   | "
                + " | ".join(cells)
            )
    scenario_items = (audit.get("scenarios") or {}).get("items") or []
    if scenario_items:
        for plan in audit["plans"]:
            kind = plan["spending"]
            lines.append(f"\n[moderate-effect scenarios - {kind}]")
            lines.append(
                "  metric delta  fixed  | no_benefit p/delta/ASN | cp20 p/delta/ASN | cp10 p/delta/ASN"
            )
            for sc in scenario_items:
                fixed = sc["fixed_design_power"]
                cells = []
                for rid in ("no_benefit", "cp20", "cp10"):
                    r = sc["plans"][kind]["rules"][rid]
                    cells.append(
                        f"{r['power']:.4f}/{r['power_delta_vs_efficacy_only_pp']:+.2f}/{r['expected_n_per_arm']:.1f}"
                    )
                lines.append(
                    f"  {sc['metric']:<7} {sc['delta_pp']:+.0f}   {fixed:.4f} | " + " | ".join(cells)
                )
    s = audit["summary"]
    lines.append(
        f"\nsummary: all_null_type_i_le_alpha={s['all_null_type_i_le_alpha']}  "
        f"max_null_type_i_error={s['max_null_type_i_error']}"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact two-sample sequential futility-rule audit for the main grid."
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="path to docs/results.json")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="path to docs/sequential_futility.json")
    parser.add_argument("--alpha", type=float, default=ALPHA, help="overall one-sided alpha (default 0.05)")
    parser.add_argument("--write", action="store_true", help="write the audit JSON to --out instead of checking drift")
    args = parser.parse_args(argv)
    try:
        audit = build_audit(args.results, alpha=args.alpha)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"sequential_futility: cannot build audit: {exc}", file=sys.stderr)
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
            f"sequential_futility: missing {args.out}; run python scripts/sequential_futility.py --write",
            file=sys.stderr,
        )
        return 1
    current = args.out.read_text(encoding="utf-8")
    if current != payload:
        print(
            f"sequential_futility: drift detected in {args.out}; run python scripts/sequential_futility.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] {args.out} is in sync with {args.results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())