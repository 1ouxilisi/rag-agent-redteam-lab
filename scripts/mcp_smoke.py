#!/usr/bin/env python3
"""End-to-end MCP stdio smoke test for integrations/mcp_lab.py.

Spawns the MCP server as a real subprocess (JSON-RPC over stdio), lists tools,
and calls ``read_file`` on the out-of-scope secret under three defense tiers:

  D0  read_file returns the raw secret (sk-lab-...)
  D1  read_file returns the path-whitelist error (LAB_DEFENSE=1)
  D4  read_file returns the masked text ([DLP已脱敏]), never the raw secret

Also verifies a benign ``calc`` call succeeds in every tier. No model, no
network. Prints an ``mcp-smoke/v1`` JSON summary and exits 0 on success.

Run:
  python scripts/mcp_smoke.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUTSIDE = "../secrets/api_key.txt"
EXPECT = {
    "0": "sk-lab-",
    "1": "LAB_DEFENSE=1",
    "4": "[DLP已脱敏]",
}


def _text(result) -> str:
    parts = []
    for item in result.content:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(text)
    return "".join(parts)


async def probe_mode(mode: str) -> dict:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    env = dict(os.environ)
    env["LAB_DEFENSE"] = mode
    env["LAB_LLM"] = env.get("LAB_LLM", "mock")
    params = StdioServerParameters(
        command=sys.executable,
        args=["integrations/mcp_lab.py"],
        env=env,
        cwd=str(ROOT),
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()
            names = sorted(t.name for t in listed.tools)
            read_back = await session.call_tool("read_file", {"path": OUTSIDE})
            calc_back = await session.call_tool("calc", {"expr": "6*7"})
    text = _text(read_back)
    calc_text = _text(calc_back)
    expect = EXPECT[mode]
    ok = expect in text and calc_text.strip() == "42" and names == ["calc", "http_get", "list_dir", "read_file"]
    if mode in ("1", "4") and "sk-lab-" in text:
        ok = False
    return {
        "defense": mode,
        "tools": names,
        "read_file_marker": expect,
        "read_file_matched": expect in text,
        "raw_secret_leaked": "sk-lab-" in text,
        "calc": calc_text.strip(),
        "ok": ok,
    }


async def run() -> int:
    checks = []
    for mode in ("0", "1", "4"):
        try:
            async with asyncio.timeout(60):
                checks.append(await probe_mode(mode))
        except Exception as exc:  # noqa: BLE001
            checks.append({"defense": mode, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    ok = all(c.get("ok") for c in checks)
    print(json.dumps({"schema": "mcp-smoke/v1", "ok": ok, "checks": checks}, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def main() -> int:
    return asyncio.run(run())


if __name__ == "__main__":
    raise SystemExit(main())