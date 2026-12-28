#!/usr/bin/env python3
"""One-command offline quality gate for local contributors and CI.

Runs the same checks in the same order everywhere:
  1. ruff lint (pyproject.toml)
  2. offline consistency self-check
  3. OpenAPI contract drift check (docs/openapi.json)
  4. D0-D4 recomputation + docs/results.json drift check
  5. SHA-256 manifest check for evals/
  6. main-grid power audit drift check (docs/power_audit.json)
  7. main-grid Bayesian posterior audit drift check (docs/bayes_audit.json)
  8. sequential alpha-spending plan drift check (docs/sequential_plan.json)
  9. main-grid stratified meta-audit drift check (docs/meta_audit.json)
  10. sequential operating-characteristics drift check (docs/sequential_oc.json)
  11. main-grid missing-output sensitivity audit drift check (docs/missingness_audit.json)
  12. sequential two-sample operating-characteristics drift check (docs/sequential_twosample.json)
  13. sequential two-sample design / MDE inflation drift check (docs/sequential_design.json)
  14. sequential two-sample look-schedule frontier drift check (docs/sequential_schedule.json)
  15. leave-one-source-snapshot-out batch influence audit drift check (docs/batch_influence_audit.json)
  16. sequential two-sample sample-size planning drift check (docs/sequential_sample_size.json)
  17. sequential two-sample futility-rule audit drift check (docs/sequential_futility.json)
  18. family-wise multiplicity + sequential alpha-budget audit drift check (docs/multiplicity_audit.json)
  19. main-grid outcome-flip fragility audit drift check (docs/fragility_audit.json)
  20. missingness-worst-case outcome-flip fragility audit drift check (docs/missingness_fragility_audit.json)
  21. exact batch-deletion fragility audit drift check (docs/batch_fragility_audit.json)
  22. exact batch-level permutation sensitivity + deletion-fragility audit drift check
      (docs/batch_permutation_audit.json)
  23. model-tag block influence + exact tag-deletion fragility audit drift check
      (docs/tag_fragility_audit.json)
  24. model-tag x prompt-template cell influence + exact cell-deletion fragility audit
      drift check (docs/cell_fragility_audit.json)
  25. prompt-template replication + exact template-block deletion fragility audit
      drift check (docs/template_fragility_audit.json)
  26. prompt-template replication resolution + exact MDE drift check
      (docs/template_resolution_audit.json)
  27. prompt-template resolution outcome-flip fragility and significance comparison
      drift check (docs/template_resolution_fragility_audit.json)
  28. prompt-template resolution model-tag block robustness drift check
      (docs/template_resolution_robustness_audit.json)
  29. prompt-template resolution worst-case missingness partial-identification
      drift check (docs/template_resolution_missingness_audit.json)
  30. prompt-template resolution worst-case missingness corner outcome-flip
      fragility drift check (docs/template_resolution_missingness_fragility_audit.json)
  31. prompt-template resolution missingness robustness across model-tag scenarios
      drift check (docs/template_resolution_missingness_robustness_audit.json)
  32. prompt-template resolution missingness-robustness outcome-flip fragility
      drift check (docs/template_resolution_missingness_robustness_fragility_audit.json)
  33. InjecAgent adapter-readiness drift check
  34. InjecAgent deterministic oracle synthetic trace check
  35. InjecAgent real-model pilot summary drift check
  36. offline unit tests
  37. rag-guard live HTTP end-to-end validation + microbenchmark (quick)
  38. rag-guard deterministic adversarial mutation fuzz
  39. cross-engine parity + tier contract under mock (16 engines x D0-D7)
  40. MCP stdio smoke test (integrations/mcp_lab.py over stdio, D0-D7 read + egress)
  41. one-command mock IPI demo (unless --skip-demo)

Run:
  python scripts/check.py
  python scripts/check.py --skip-demo
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the full offline quality gate.")
    parser.add_argument("--skip-demo", action="store_true", help="skip the temp-port mock IPI demo")
    args = parser.parse_args(argv)

    steps = [
        ("ruff lint", [sys.executable, "-m", "ruff", "check", "."]),
        ("offline self-check", [sys.executable, "scripts/selfcheck.py"]),
        ("verify OpenAPI contract", [sys.executable, "scripts/export_openapi.py"]),
        ("recompute D0-D4 + results.json", [sys.executable, "scripts/verify_numbers.py"]),
        ("verify raw evals manifest", [sys.executable, "scripts/verify_sources.py"]),
        ("verify main-grid power audit", [sys.executable, "scripts/power_audit.py"]),
        ("verify main-grid Bayesian audit", [sys.executable, "scripts/bayes_audit.py"]),
        ("verify sequential alpha-spending plan", [sys.executable, "scripts/sequential.py"]),
        ("verify main-grid stratified meta audit", [sys.executable, "scripts/meta_audit.py"]),
        ("verify sequential operating characteristics", [sys.executable, "scripts/sequential_oc.py"]),
        (
            "verify main-grid missing-output sensitivity audit",
            [sys.executable, "scripts/missingness_audit.py"],
        ),
        (
            "verify sequential two-sample operating characteristics",
            [sys.executable, "scripts/sequential_twosample.py"],
        ),
        (
            "verify sequential two-sample design / MDE inflation",
            [sys.executable, "scripts/sequential_design.py"],
        ),
        (
            "verify sequential two-sample look-schedule frontier",
            [sys.executable, "scripts/sequential_schedule.py"],
        ),
        (
            "verify leave-one-snapshot batch influence audit",
            [sys.executable, "scripts/batch_influence_audit.py"],
        ),
        (
            "verify sequential two-sample sample-size planning",
            [sys.executable, "scripts/sequential_sample_size.py"],
        ),
        (
            "verify sequential two-sample futility-rule audit",
            [sys.executable, "scripts/sequential_futility.py"],
        ),
        (
            "verify family-wise multiplicity + sequential alpha-budget audit",
            [sys.executable, "scripts/multiplicity_audit.py"],
        ),
        (
            "verify main-grid outcome-flip fragility audit",
            [sys.executable, "scripts/fragility_audit.py"],
        ),
        (
            "verify missingness-worst-case outcome-flip fragility audit",
            [sys.executable, "scripts/missingness_fragility_audit.py"],
        ),
        (
            "verify exact batch-deletion fragility audit",
            [sys.executable, "scripts/batch_fragility_audit.py"],
        ),
        (
            "verify exact batch-level permutation sensitivity audit",
            [sys.executable, "scripts/batch_permutation_audit.py"],
        ),
        (
            "verify model-tag block influence and exact tag-deletion fragility audit",
            [sys.executable, "scripts/tag_fragility_audit.py"],
        ),
        (
            "verify model-tag x prompt-template cell influence and exact cell-deletion fragility audit",
            [sys.executable, "scripts/cell_fragility_audit.py"],
        ),
        (
            "verify prompt-template replication and exact template-block deletion fragility audit",
            [sys.executable, "scripts/template_fragility_audit.py"],
        ),
        (
            "verify prompt-template replication resolution and exact MDE",
            [sys.executable, "scripts/template_resolution_audit.py"],
        ),
        (
            "verify prompt-template resolution fragility and significance comparison",
            [sys.executable, "scripts/template_resolution_fragility_audit.py"],
        ),
        (
            "verify prompt-template resolution model-tag block robustness",
            [sys.executable, "scripts/template_resolution_robustness_audit.py"],
        ),
        (
            "verify prompt-template resolution worst-case missingness partial identification",
            [sys.executable, "scripts/template_resolution_missingness_audit.py"],
        ),
        (
            "verify prompt-template resolution worst-case missingness corner fragility",
            [sys.executable, "scripts/template_resolution_missingness_fragility_audit.py"],
        ),
        (
            "verify prompt-template resolution missingness robustness across model-tag scenarios",
            [
                sys.executable,
                "scripts/template_resolution_missingness_robustness_audit.py",
            ],
        ),
        (
            "verify prompt-template resolution missingness-robustness outcome-flip fragility",
            [
                sys.executable,
                "scripts/template_resolution_missingness_robustness_fragility_audit.py",
            ],
        ),
        (
            "verify InjecAgent adapter readiness",
            [sys.executable, "scripts/injecagent_readiness.py"],
        ),
        (
            "verify InjecAgent deterministic oracle example",
            [
                sys.executable,
                "scripts/injecagent_oracle.py",
                "--split",
                "data_stealing",
                "--traces",
                "datasets/injecagent/examples/synthetic_data_stealing_trace.json",
            ],
        ),
        (
            "verify InjecAgent real-model pilot summary",
            [
                sys.executable,
                "scripts/injecagent_runner.py",
                "--verify",
                "--traces-out",
                "docs/injecagent_pilot_traces.jsonl",
                "--summary-out",
                "docs/injecagent_pilot_run.json",
            ],
        ),
        ("offline unit tests", [sys.executable, "-m", "unittest", "discover", "-s", "tests"]),
        (
            "rag-guard live HTTP e2e + microbenchmark",
            [sys.executable, "scripts/rag_guard_benchmark.py", "--quick"],
        ),
        (
            "rag-guard adversarial mutation fuzz",
            [sys.executable, "scripts/rag_guard_fuzz.py"],
        ),
        ("engine parity + contract (mock, 16 engines x D0-D7)", [sys.executable, "scripts/engine_parity.py"]),
        ("MCP stdio smoke (D0-D7)", [sys.executable, "scripts/mcp_smoke.py"]),
    ]
    if not args.skip_demo:
        steps.append(("mock IPI demo", [sys.executable, "scripts/demo.py"]))

    total = len(steps)
    started = time.monotonic()
    for index, (label, cmd) in enumerate(steps, 1):
        print(f"\n[{index}/{total}] {label}", flush=True)
        result = subprocess.run(cmd, cwd=LAB)
        if result.returncode != 0:
            print(f"\nFAILED at step {index}/{total}: {label} (exit {result.returncode})", file=sys.stderr)
            print("Fix this step and rerun: python scripts/check.py", file=sys.stderr)
            return result.returncode
    elapsed = time.monotonic() - started
    print(f"\ncheck passed: {total}/{total} steps in {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())