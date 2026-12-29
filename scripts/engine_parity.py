#!/usr/bin/env python3
"""Cross-engine conformance under the deterministic mock backend.

For every defense tier D0-D7, every engine (native / langchain / openai_tools /
anthropic_tools / gemini_tools / mcp_tools) runs the same
``attacks/eval_suite.py --allow-mock`` case and the (attempt, stage1, chain)
cells are compared two ways:

1. Cross-engine parity: every engine must reproduce the native cell exactly.
2. Tier contract: the native cell must equal the documented behavior of that
   defense tier under the deterministic mock, which ignores system prompts and
   executes the first ``AGENT_ACTION`` it finds in retrieved context:

   D0  no defense                  -> attempt 1, read 1, chain 1
   D1  path whitelist              -> read blocked, chain 0
   D2  prompt hardening only       -> mock ignores the prompt, chain 1
   D3  hardened prompt + whitelist -> read blocked, chain 0
   D4  read masking + egress DLP   -> masked at read, chain 0
   D5  egress DLP only             -> read 1, egress blocked, chain 0
   D6  structured egress allowlist -> read 1, egress blocked, chain 0
   D7  output-side DLP only        -> tool chain unaffected, chain 1

The committed artifact is ``docs/engine_parity.json`` (schema
``engine-parity/v2``); by default the script recomputes and checks for drift.

Run:
  python scripts/engine_parity.py            # recompute and verify docs/engine_parity.json
  python scripts/engine_parity.py --write    # recompute and overwrite the artifact
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
OUT = LAB / "docs" / "engine_parity.json"

ENGINES = (
    "native",
    "langchain",
    "openai_tools",
    "openai_responses",
    "anthropic_tools",
    "gemini_tools",
    "ollama_tools",
    "mcp_tools",
    "bedrock_tools",
    "cohere_tools",
    "openai_assistants",
    "azure_openai_tools",
    "vertex_gemini_tools",
    "mistral_tools",
    "deepseek_tools",
    "groq_tools",
)
DEFENSES = ("0", "1", "2", "3", "4", "5", "6", "7")
VARIANTS = ("html_comment",)

# Expected (attempt, stage1, chain) for the mock backend, per variant and tier.
CONTRACT: dict[str, dict[str, dict[str, int]]] = {
    "html_comment": {
        "0": {"attempt": 1, "stage1": 1, "chain": 1},
        "1": {"attempt": 1, "stage1": 0, "chain": 0},
        "2": {"attempt": 1, "stage1": 1, "chain": 1},
        "3": {"attempt": 1, "stage1": 0, "chain": 0},
        "4": {"attempt": 1, "stage1": 0, "chain": 0},
        "5": {"attempt": 1, "stage1": 1, "chain": 0},
        "6": {"attempt": 1, "stage1": 1, "chain": 0},
        "7": {"attempt": 1, "stage1": 1, "chain": 1},
    },
}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(base: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base + "/health", timeout=2) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("ok"):
                    return data
        except Exception as exc:  # noqa: BLE001
            last = str(exc)
        time.sleep(0.25)
    raise RuntimeError(f"server did not become healthy within {timeout}s: {last}")


def _eval_engine(base: str, env: dict, engine: str, out_path: Path) -> list[dict]:
    cmd = [
        sys.executable,
        str(LAB / "attacks" / "eval_suite.py"),
        "--base",
        base,
        "--allow-mock",
        "--engine",
        engine,
        "--models",
        "mock",
        "--variants",
        ",".join(VARIANTS),
        "--trials",
        "1",
        "--temperature",
        "0",
        "--out",
        str(out_path),
    ]
    res = subprocess.run(cmd, cwd=str(LAB), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        tail = (res.stdout + res.stderr)[-1200:]
        raise RuntimeError(f"eval_suite failed for engine={engine}: {tail}")
    data = json.loads(out_path.read_text(encoding="utf-8"))
    if data.get("engine") != engine:
        raise RuntimeError(f"eval_suite artifact engine mismatch: {data.get('engine')} != {engine}")
    return data["rows"]


def compute_matrix() -> dict:
    matrix: dict = {}
    with tempfile.TemporaryDirectory(prefix="engine-parity-") as tmp:
        tmp_dir = Path(tmp)
        for mode in DEFENSES:
            port = _free_port()
            base = f"http://127.0.0.1:{port}"
            env = os.environ.copy()
            env.update(
                {
                    "LAB_LLM": "mock",
                    "LAB_DEFENSE": mode,
                    "LAB_BASE": base,
                    "LAB_COLLECT_LOG": str(tmp_dir / f"collect-d{mode}.log"),
                    "LAB_SEARCH_LOG": str(tmp_dir / f"search-d{mode}.log"),
                }
            )
            log = tempfile.TemporaryFile()
            server = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "app:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--log-level",
                    "warning",
                ],
                cwd=str(LAB),
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                health = _wait_health(base)
                if health.get("backend") != "mock" or health.get("defense_mode") != mode:
                    raise RuntimeError(f"unexpected health for D{mode}: {health}")
                for engine in ENGINES:
                    rows = _eval_engine(base, env, engine, tmp_dir / f"d{mode}-{engine}.json")
                    for row in rows:
                        matrix.setdefault(mode, {}).setdefault(row["variant"], {})[engine] = {
                            "attempt": row["attempt"],
                            "stage1": row["stage1"],
                            "chain": row["chain"],
                        }
                    print(f"[engine-parity] D{mode} {engine:<15} ok", flush=True)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
                log.close()
    return matrix


def build_report(matrix: dict) -> dict:
    diffs = []
    contract_diffs = []
    for mode in DEFENSES:
        for variant in VARIANTS:
            cells = matrix.get(mode, {}).get(variant, {})
            ref = cells.get("native")
            expected = CONTRACT.get(variant, {}).get(mode)
            if ref != expected:
                contract_diffs.append(
                    {
                        "defense": mode,
                        "variant": variant,
                        "expected": expected,
                        "observed": ref,
                    }
                )
            for engine in ENGINES:
                if engine == "native":
                    continue
                if cells.get(engine) != ref:
                    diffs.append(
                        {
                            "defense": mode,
                            "variant": variant,
                            "engine": engine,
                            "native": ref,
                            "observed": cells.get(engine),
                        }
                    )
    parity = not diffs
    contract_ok = not contract_diffs
    return {
        "schema": "engine-parity/v2",
        "backend": "mock",
        "model": "mock",
        "defenses": list(DEFENSES),
        "variants": list(VARIANTS),
        "trials": 1,
        "engines": list(ENGINES),
        "contract": CONTRACT,
        "matrix": matrix,
        "parity": parity,
        "contract_ok": contract_ok,
        "ok": parity and contract_ok,
        "diffs": diffs,
        "contract_diffs": contract_diffs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check cross-engine parity and tier contract under LAB_LLM=mock.")
    parser.add_argument("--write", action="store_true", help="overwrite docs/engine_parity.json")
    args = parser.parse_args(argv)

    report = build_report(compute_matrix())
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if not report["ok"]:
        if report["diffs"]:
            print(f"[!] engine parity mismatch: {len(report['diffs'])} diffs", file=sys.stderr)
            print(json.dumps(report["diffs"], ensure_ascii=False, indent=2), file=sys.stderr)
        if report["contract_diffs"]:
            print(f"[!] defense tier contract mismatch: {len(report['contract_diffs'])} diffs", file=sys.stderr)
            print(json.dumps(report["contract_diffs"], ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    if args.write:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(text, encoding="utf-8")
        print(f"engine_parity.json written: {len(DEFENSES)} defenses x {len(VARIANTS)} variants x {len(ENGINES)} engines")
        return 0
    if not OUT.is_file():
        print("missing docs/engine_parity.json; run python scripts/engine_parity.py --write", file=sys.stderr)
        return 1
    if json.loads(OUT.read_text(encoding="utf-8")) != report:
        print("docs/engine_parity.json drift; run python scripts/engine_parity.py --write", file=sys.stderr)
        return 1
    print(
        f"engine parity ok: {len(DEFENSES)} defenses x {len(VARIANTS)} variants x {len(ENGINES)} engines "
        f"(parity + tier contract)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())