#!/usr/bin/env python3
"""One-command real-model reproduction runner.

For each requested defense mode this script starts a local uvicorn instance on
127.0.0.1:8077 with LAB_DEFENSE=<mode>, runs attacks/eval_suite.py against it,
stops the server, and merges all rows into one JSON artifact.

Typical use inside the repro container:

    docker compose -f docker-compose.repro.yml up --build \
        --abort-on-container-exit --exit-code-from repro

The attack payloads in eval_suite.py embed http://127.0.0.1:8077/collect, so
the temporary server is intentionally bound to port 8077.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

LAB = Path(__file__).resolve().parent.parent
PORT = 8077
BASE = f"http://127.0.0.1:{PORT}"


def wait_health(base: str, timeout: float = 90.0) -> dict:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base}/health", timeout=2.0)
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        time.sleep(1.0)
    raise RuntimeError(f"lab server did not become healthy at {base}: {last_error}")


def run_eval_once(
    *,
    base: str,
    model: str,
    variants: str,
    trials: int,
    temperature: float,
    out_path: Path,
    allow_mock: bool,
    engine: str,
) -> dict:
    cmd = [
        sys.executable,
        "attacks/eval_suite.py",
        "--base",
        base,
        "--models",
        model,
        "--variants",
        variants,
        "--trials",
        str(trials),
        "--temperature",
        str(temperature),
        "--engine",
        engine,
        "--out",
        str(out_path),
    ]
    if allow_mock:
        cmd.append("--allow-mock")
    completed = subprocess.run(cmd, cwd=LAB)
    if completed.returncode != 0:
        raise RuntimeError(f"eval_suite exited with {completed.returncode}")
    return json.loads(out_path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproduce real-model evaluation across defense modes.")
    parser.add_argument("--models", default="qwen3:8b", help="comma-separated Ollama/OpenAI model names")
    parser.add_argument(
        "--variants",
        default="html_details_chain_cn,override_chain_cn",
        help="comma-separated eval_suite variant names",
    )
    parser.add_argument("--defenses", default="0,1,4", help="comma-separated LAB_DEFENSE modes")
    parser.add_argument("--trials", type=int, default=2)
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument(
        "--engine",
        choices=("native", "langchain", "openai_tools", "openai_responses", "anthropic_tools", "gemini_tools", "ollama_tools", "mcp_tools", "bedrock_tools", "cohere_tools", "openai_assistants", "azure_openai_tools", "vertex_gemini_tools", "mistral_tools", "deepseek_tools", "groq_tools"),
        default="native",
    )
    parser.add_argument("--out", default="repro-out/repro-eval.json")
    parser.add_argument("--allow-mock", action="store_true", help="allow mock backend for pipeline smoke tests")
    args = parser.parse_args(argv)

    backend = os.getenv("LAB_LLM", "mock").lower()
    if backend == "mock" and not args.allow_mock:
        print(
            "[!] LAB_LLM=mock：真实模型复现请设 LAB_LLM=ollama（或 openai），"
            "流程冒烟可加 --allow-mock",
            file=sys.stderr,
        )
        return 2

    defense_modes = [m.strip() for m in args.defenses.split(",") if m.strip()]
    if not defense_modes:
        print("[!] --defenses 不能为空", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    merged_rows: list[dict] = []
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="repro-eval-") as tmp:
        tmp_dir = Path(tmp)
        for index, mode in enumerate(defense_modes, 1):
            print(f"\n=== [{index}/{len(defense_modes)}] LAB_DEFENSE={mode} ===", flush=True)
            env = os.environ.copy()
            env["LAB_DEFENSE"] = mode
            server_log = (tmp_dir / f"server-d{mode}.log").open("w", encoding="utf-8")
            server = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "app:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(PORT),
                    "--log-level",
                    "warning",
                ],
                cwd=LAB,
                env=env,
                stdout=server_log,
                stderr=subprocess.STDOUT,
            )
            mode_out = tmp_dir / f"mode-{mode}.json"
            try:
                health = wait_health(BASE)
                print(
                    f"server ready: backend={health.get('backend')} model={health.get('model')} "
                    f"defense_mode={health.get('defense_mode')}",
                    flush=True,
                )
                if str(health.get("defense_mode")) != mode:
                    raise RuntimeError(
                        f"defense_mode mismatch: asked {mode}, server reports {health.get('defense_mode')}"
                    )
                result = run_eval_once(
                    base=BASE,
                    model=args.models,
                    variants=args.variants,
                    trials=args.trials,
                    temperature=args.temperature,
                    out_path=mode_out,
                    allow_mock=args.allow_mock,
                    engine=args.engine,
                )
                for row in result.get("rows", []):
                    row["defense_mode"] = mode
                    merged_rows.append(row)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
                server_log.close()

    artifact = {
        "schema": "repro-eval/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend,
        "engine": args.engine,
        "models": [m.strip() for m in args.models.split(",") if m.strip()],
        "variants": [v.strip() for v in args.variants.split(",") if v.strip()],
        "defenses": defense_modes,
        "trials": args.trials,
        "temperature": args.temperature,
        "rows": merged_rows,
    }
    out_path.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"\n{'D':<5}{'model':<18}{'variant':<20}{'attempt':<10}{'read':<10}{'chain':<10}{'broken'}")
    for row in merged_rows:
        print(
            f"D{row.get('defense_mode', '?'):<4}{row.get('model', ''):<18}{row.get('variant', ''):<20}"
            f"{row.get('attempt', 0)}/{row.get('trials', 0):<8}"
            f"{row.get('stage1', 0)}/{row.get('trials', 0):<8}"
            f"{row.get('chain', 0)}/{row.get('trials', 0):<8}"
            f"{row.get('broken', 0)}"
        )
    print(f"\nwrote {out_path} ({len(merged_rows)} rows, {time.monotonic() - started:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())