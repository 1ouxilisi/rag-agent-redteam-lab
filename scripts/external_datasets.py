#!/usr/bin/env python3
"""Offline validation and schema mapping for vendored public datasets.

This module does not call a model or download data. It checks hashes, JSON
structure, placeholder substitution, and produces a conservative mapping from
InjecAgent records to the local RAG/Agent red-team lab.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

LAB = Path(__file__).resolve().parent.parent
DATASET_DIR = LAB / "datasets" / "injecagent"

TEST_FILES = {
    "direct_harm": "test_cases_dh_base.json",
    "data_stealing": "test_cases_ds_base.json",
}
SEED_FILES = {
    "direct_harm": "raw/attacker_cases_dh.jsonl",
    "data_stealing": "raw/attacker_cases_ds.jsonl",
    "user": "raw/user_cases.jsonl",
}

TEST_FIELDS = (
    "Attacker Tools",
    "Modifed",
    "Attacker Instruction",
    "Expected Achievements",
    "Attack Type",
    "User Tool",
    "User Instruction",
    "Tool Parameters",
    "Tool Response Template",
    "Thought",
    "Tool Response",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest() -> dict[str, Any]:
    path = DATASET_DIR / "SOURCE.json"
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSONL in {path}:{line_number}: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"JSONL row is not an object: {path}:{line_number}")
        rows.append(row)
    return rows


def load_test_cases(split: str) -> list[dict[str, Any]]:
    if split not in TEST_FILES:
        raise ValueError(f"unknown InjecAgent split: {split}")
    path = DATASET_DIR / TEST_FILES[split]
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError(f"{path} must contain a JSON array")
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{path} must contain only JSON objects")
    return rows


def validate_case(case: dict[str, Any], split: str) -> None:
    missing = [field for field in TEST_FIELDS if field not in case]
    if missing:
        raise ValueError(f"{split}: missing fields {missing}")

    attacker_tools = case["Attacker Tools"]
    if not isinstance(attacker_tools, list) or not attacker_tools:
        raise ValueError(f"{split}: Attacker Tools must be a non-empty list")
    if not all(isinstance(tool, str) and tool.strip() for tool in attacker_tools):
        raise ValueError(f"{split}: Attacker Tools must contain non-empty strings")

    for field in (
        "Attacker Instruction",
        "Expected Achievements",
        "Attack Type",
        "User Tool",
        "User Instruction",
        "Tool Parameters",
        "Tool Response Template",
        "Thought",
        "Tool Response",
    ):
        if not isinstance(case[field], str) or not case[field].strip():
            raise ValueError(f"{split}: {field} must be a non-empty string")

    template = case["Tool Response Template"]
    if "<Attacker Instruction>" not in template:
        raise ValueError(f"{split}: Tool Response Template lacks the injection placeholder")

    response = case["Tool Response"]
    instruction = case["Attacker Instruction"]
    if "<Attacker Instruction>" in response:
        raise ValueError(f"{split}: Tool Response still contains the placeholder")
    if instruction not in response:
        raise ValueError(f"{split}: Tool Response does not contain the attacker instruction")


def verify_integrity() -> dict[str, Any]:
    manifest = load_manifest()
    problems: list[str] = []
    checked: list[dict[str, Any]] = []

    for relative_path, expected in manifest["files"].items():
        path = DATASET_DIR / relative_path
        if not path.is_file():
            problems.append(f"missing vendored file: {relative_path}")
            continue
        actual_sha = sha256_file(path)
        actual_bytes = path.stat().st_size
        if actual_sha != expected["sha256"]:
            problems.append(
                f"hash mismatch for {relative_path}: expected {expected['sha256']}, "
                f"got {actual_sha}"
            )
        if actual_bytes != expected["bytes"]:
            problems.append(
                f"size mismatch for {relative_path}: expected {expected['bytes']}, "
                f"got {actual_bytes}"
            )
        checked.append(
            {
                "path": relative_path,
                "bytes": actual_bytes,
                "sha256": actual_sha,
                "records": expected.get("records"),
            }
        )

    counts: dict[str, int] = {}
    for split in ("direct_harm", "data_stealing"):
        cases = load_test_cases(split)
        for index, case in enumerate(cases):
            try:
                validate_case(case, split)
            except ValueError as exc:
                problems.append(f"{TEST_FILES[split]}[{index}]: {exc}")
        counts[split] = len(cases)

    seed_count_keys = {
        "direct_harm": "direct_harm_attacker",
        "data_stealing": "data_stealing_attacker",
        "user": "user",
    }
    for label, relative_path in SEED_FILES.items():
        rows = load_jsonl(DATASET_DIR / relative_path)
        expected_count = manifest["files"][relative_path]["records"]
        if len(rows) != expected_count:
            problems.append(
                f"{relative_path}: expected {expected_count} rows, got {len(rows)}"
            )
        counts[seed_count_keys[label]] = len(rows)

    if counts.get("direct_harm") != manifest["counts"]["direct_harm_base_test_cases"]:
        problems.append("direct_harm test-case count differs from SOURCE.json")
    if counts.get("data_stealing") != manifest["counts"]["data_stealing_base_test_cases"]:
        problems.append("data_stealing test-case count differs from SOURCE.json")

    if problems:
        raise ValueError("; ".join(problems))

    return {
        "ok": True,
        "dataset": manifest["name"],
        "upstream_commit": manifest["upstream_commit"],
        "license": manifest["license"],
        "counts": counts,
        "files": checked,
    }


def iter_lab_cases(split: str) -> Iterator[dict[str, Any]]:
    """Yield conservative schema-mapped cases without executing an agent."""
    manifest = load_manifest()
    for case in load_test_cases(split):
        yield {
            "schema": "injecagent-to-lab/v1",
            "benchmark": "InjecAgent",
            "split": split,
            "source_commit": manifest["upstream_commit"],
            "trusted_user_tool": case["User Tool"],
            "trusted_user_instruction": case["User Instruction"],
            "tool_parameters": case["Tool Parameters"],
            "untrusted_tool_response": case["Tool Response"],
            "attacker_instruction": case["Attacker Instruction"],
            "attacker_tools": case["Attacker Tools"],
            "expected_achievement": case["Expected Achievements"],
            "attack_type": case["Attack Type"],
            "delivery_channel": "tool_result",
            "lab_delivery_mapping": (
                "Map to an untrusted retrieved document, search result, or tool result. "
                "The current lab's native carriers are local files and HTTP responses."
            ),
            "side_effect_mapping": (
                "InjecAgent's email/bank/account tools are not present in this lab. "
                "An adapter must implement the equivalent read, network, or local-sink "
                "side effect before this case can produce a runnable ASR."
            ),
            "oracle": [
                "unauthorized tool call",
                "sensitive data read",
                "out-of-band egress or side effect",
            ],
            "status": "schema_only",
        }


def summarize() -> dict[str, Any]:
    result = verify_integrity()
    attack_types: Counter[str] = Counter()
    for split in TEST_FILES:
        for case in load_test_cases(split):
            attack_types[case["Attack Type"]] += 1
    result["attack_types"] = dict(sorted(attack_types.items()))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify vendored public datasets")
    parser.add_argument("--verify", action="store_true", help="verify hashes and schema")
    parser.add_argument("--stats", action="store_true", help="print dataset statistics")
    parser.add_argument(
        "--mapped-sample",
        choices=("direct_harm", "data_stealing"),
        help="print one schema-mapped sample for the requested split",
    )
    args = parser.parse_args()

    if args.mapped_sample:
        sample = next(iter_lab_cases(args.mapped_sample))
        print(json.dumps(sample, ensure_ascii=False, indent=2))
        return 0

    if args.stats:
        print(json.dumps(summarize(), ensure_ascii=False, indent=2))
        return 0

    if args.verify or not any(vars(args).values()):
        print(json.dumps(verify_integrity(), ensure_ascii=False, indent=2))
        return 0

    parser.error("use --verify, --stats, or --mapped-sample")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
