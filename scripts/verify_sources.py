#!/usr/bin/env python3
"""Verify (or write) the SHA-256 manifest of raw evaluation files under evals/.

The frozen numbers in README and docs/评测结果.md must trace back to exact raw
JSON snapshots. The manifest pins every file in evals/ so silent edits,
truncation or accidental deletion are caught before a claim check runs.

Run:
  python scripts/verify_sources.py           # verify docs/evals_manifest.json
  python scripts/verify_sources.py --write   # regenerate the manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
EVALS = LAB / "evals"
MANIFEST = LAB / "docs" / "evals_manifest.json"


def build_manifest() -> dict:
    if not EVALS.is_dir():
        raise SystemExit(f"missing directory: {EVALS}")
    files = []
    for path in sorted(EVALS.iterdir()):
        if not path.is_file():
            continue
        data = path.read_bytes()
        files.append(
            {
                "path": f"evals/{path.name}",
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return {
        "schema_version": 1,
        "description": "SHA-256 manifest of raw evaluation files under evals/",
        "generated_by": "python scripts/verify_sources.py --write",
        "file_count": len(files),
        "total_bytes": sum(item["bytes"] for item in files),
        "files": files,
    }


def compare(expected: dict, actual: dict) -> list[str]:
    problems: list[str] = []
    if expected.get("schema_version") != actual["schema_version"]:
        problems.append("schema_version differs")
    exp = {item["path"]: item for item in expected.get("files", []) if isinstance(item, dict) and "path" in item}
    act = {item["path"]: item for item in actual["files"]}
    for path in sorted(set(exp) - set(act)):
        problems.append(f"missing on disk: {path}")
    for path in sorted(set(act) - set(exp)):
        problems.append(f"untracked new file: {path}")
    for path in sorted(set(exp) & set(act)):
        if exp[path].get("sha256") != act[path]["sha256"]:
            problems.append(f"sha256 changed: {path}")
        elif exp[path].get("bytes") != act[path]["bytes"]:
            problems.append(f"size changed: {path}")
    if expected.get("file_count") != actual["file_count"]:
        problems.append(f"file_count differs: manifest={expected.get('file_count')} actual={actual['file_count']}")
    if expected.get("total_bytes") != actual["total_bytes"]:
        problems.append(f"total_bytes differs: manifest={expected.get('total_bytes')} actual={actual['total_bytes']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify or write the SHA-256 manifest of evals/.")
    parser.add_argument("--write", action="store_true", help="regenerate docs/evals_manifest.json")
    args = parser.parse_args(argv)

    actual = build_manifest()
    if args.write:
        MANIFEST.write_text(json.dumps(actual, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {MANIFEST.relative_to(LAB)}: {actual['file_count']} files, {actual['total_bytes']} bytes")
        return 0

    if not MANIFEST.is_file():
        print(f"missing {MANIFEST.relative_to(LAB)}; run: python scripts/verify_sources.py --write", file=sys.stderr)
        return 1
    try:
        expected = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"invalid manifest JSON: {exc}", file=sys.stderr)
        return 1
    problems = compare(expected, actual)
    if problems:
        for problem in problems:
            print(f"[FAIL] {problem}", file=sys.stderr)
        print(
            f"{len(problems)} manifest problem(s). If the change is intentional, "
            "regenerate with: python scripts/verify_sources.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"[ok] evals manifest matches: {actual['file_count']} files, {actual['total_bytes']} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())