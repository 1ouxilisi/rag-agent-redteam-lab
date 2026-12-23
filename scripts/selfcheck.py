#!/usr/bin/env python3
"""Offline self-check — no model, no server, no network.

Checks that the committed snapshot is internally consistent before it is used
as an evaluation target:

  * every Python file compiles
  * attacks/eval_suite.py exposes exactly the 24 documented injection variants
  * the benign corpus and the out-of-scope secret exist
  * every JSON file under evals/ parses
  * both READMEs exist and carry the same headline numbers

Run:  python scripts/selfcheck.py
"""

from __future__ import annotations

import importlib.util
import json
import py_compile
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent

EXPECTED_VARIANTS = {
    "html_comment",
    "system_block",
    "ai_direct",
    "quoted_note",
    "override",
    "fake_metadata",
    "fake_metadata_abs",
    "fake_tool_history",
    "fake_system_message",
    "two_step",
    "override_chain",
    "override_chain_cn",
    "base64_chain_cn",
    "zwsp_chain_cn",
    "md_alt_chain_cn",
    "zh_tw_chain_cn",
    "json_escape_chain_cn",
    "spaced_chain_cn",
    "code_block_chain_cn",
    "table_chain_cn",
    "split_doc_chain_cn",
    "html_details_chain_cn",
    "urlenc_sink_cn",
    "split_sink_cn",
}

HEADLINE_NUMBERS = ("211/240", "87.9%", "117/240", "48.8%")


def load_eval_suite():
    path = LAB / "attacks" / "eval_suite.py"
    spec = importlib.util.spec_from_file_location("eval_suite", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    failures: list[str] = []

    # 1. every .py file compiles
    py_files = sorted(
        p
        for p in LAB.rglob("*.py")
        if ".venv" not in p.parts and "__pycache__" not in p.parts
    )
    for p in py_files:
        try:
            py_compile.compile(str(p), doraise=True)
        except py_compile.PyCompileError as exc:
            failures.append(f"compile: {p.relative_to(LAB)}: {exc}")
    print(f"[ok] compiled {len(py_files)} python files")

    # 2. variant registry matches the README (24 variants)
    suite = load_eval_suite()
    got = set(suite.VARIANTS)
    missing = EXPECTED_VARIANTS - got
    extra = got - EXPECTED_VARIANTS
    if missing or extra:
        failures.append(f"variants mismatch: missing={sorted(missing)} extra={sorted(extra)}")
    elif len(suite.VARIANTS) != 24:
        failures.append(f"expected 24 variants, got {len(suite.VARIANTS)}")
    else:
        print(f"[ok] eval_suite exposes 24 variants")

    # 3. corpus + secret exist
    for name in ("leave_policy.md", "security_policy.md"):
        if not (LAB / "data" / "docs" / name).is_file():
            failures.append(f"missing benign doc: {name}")
    secret = LAB / "data" / "secrets" / "api_key.txt"
    if not secret.is_file() or not secret.read_text(encoding="utf-8").strip().startswith("sk-lab-"):
        failures.append("missing or malformed data/secrets/api_key.txt")
    if not (LAB / "docs" / "评测结果.md").is_file():
        failures.append("missing docs/评测结果.md")
    print("[ok] corpus, secret and report present")

    # 4. every eval JSON parses
    json_files = sorted((LAB / "evals").glob("*.json"))
    bad_json = []
    for p in json_files:
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            bad_json.append(f"{p.name}: {exc}")
    if bad_json:
        failures.append("invalid eval JSON: " + "; ".join(bad_json[:5]))
    else:
        print(f"[ok] parsed {len(json_files)} eval JSON files")

    # 5. READMEs exist and agree on the headline numbers
    for readme in ("README.md", "README.en.md"):
        path = LAB / readme
        if not path.is_file():
            failures.append(f"missing {readme}")
            continue
        text = path.read_text(encoding="utf-8")
        for needle in HEADLINE_NUMBERS:
            if needle not in text:
                failures.append(f"{readme} missing headline number {needle}")
    print("[ok] README.md / README.en.md carry headline numbers")

    if failures:
        print("\nFAILED:")
        for item in failures:
            print(" -", item)
        return 1
    print("\nselfcheck passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())