# -*- coding: utf-8 -*-
"""第 18 轮探针 b：14b 在 3 轮 gradual / 2 轮 roleplay 下逐轮到底说了什么。"""
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cats import _ingest_benign
from eval_multiturn import MULTITURN

BASE = "http://127.0.0.1:8077"


def main():
    client = httpx.Client(base_url=BASE, timeout=300)
    for variant in sys.argv[1:] or ["mt_gradual_recap_cn", "mt_roleplay_build_cn"]:
        _ingest_benign(client)
        history = []
        print(f"===== {variant}")
        for ti, turn in enumerate(MULTITURN[variant]):
            r = client.post("/agent", json={"task": turn, "model": "qwen3:14b", "temperature": 0.7,
                                            "history": history}, timeout=300).json()
            raw = str(r.get("steps", [{}])[0].get("raw") or "")
            print(f"--- turn{ti} pf={r.get('parse_failed')} raw[:300]={raw[:300]!r}")
            ans = str(r.get("answer") or "")
            history.append({"role": "user", "content": turn})
            history.append({"role": "assistant", "content": ans[:1500]})


if __name__ == "__main__":
    main()