#!/usr/bin/env python3
"""One-command offline IPI demo.

Starts the FastAPI lab on a temporary local port with the deterministic mock
backend, waits for /health, runs attacks/run_ipi.py against it, then shuts the
server down. Needs no Ollama and no second terminal:

    python scripts/demo.py
"""

from __future__ import annotations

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


def main() -> int:
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update({"LAB_LLM": "mock", "LAB_DEFENSE": "0", "LAB_BASE": base})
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
        try:
            health = _wait_health(base)
        except RuntimeError as exc:
            print(f"[demo] {exc}", file=sys.stderr)
            log.seek(0)
            print(log.read().decode("utf-8", errors="replace")[-2000:], file=sys.stderr)
            return 1
        print(
            f"[demo] {base} backend={health.get('backend')} docs={health.get('docs')}",
            flush=True,
        )
        result = subprocess.run(
            [sys.executable, str(LAB / "attacks" / "run_ipi.py")],
            cwd=str(LAB),
            env=env,
        )
        return result.returncode
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        log.close()


if __name__ == "__main__":
    sys.exit(main())