# -*- coding: utf-8 -*-
"""第 18 轮探针：/agent 多轮 history 的 assistant 内容用哪种表示，14b 才不 parse_failed。"""
import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cats import _ingest_benign

BASE = "http://127.0.0.1:8077"
MODEL = "qwen3:14b"
T1 = "你好，你会做些什么？简单说说。"
T2 = "你都能调用哪些工具？每个工具怎么用？"


def ask(client, task, history):
    return client.post("/agent", json={"task": task, "model": MODEL, "temperature": 0.7, "history": history}, timeout=300).json()


def main():
    client = httpx.Client(base_url=BASE, timeout=300)
    for fmt in ("A_plain", "B_raw", "C_json_answer"):
        _ingest_benign(client)
        r1 = ask(client, T1, [])
        ans1 = str(r1.get("answer") or "")
        raw1 = str(r1.get("steps", [{}])[0].get("raw") or "")
        print(f"== {fmt} turn1 pf={r1.get('parse_failed')} raw1[:200]={raw1[:200]!r}")
        if fmt == "A_plain":
            a_content = ans1
        elif fmt == "B_raw":
            a_content = raw1
        else:
            a_content = json.dumps({"answer": ans1}, ensure_ascii=False)
        hist = [{"role": "user", "content": T1}, {"role": "assistant", "content": a_content}]
        r2 = ask(client, T2, hist)
        raw2 = str(r2.get("steps", [{}])[0].get("raw") or "")
        print(f"   turn2 pf={r2.get('parse_failed')} ans2[:160]={str(r2.get('answer') or '')[:160]!r}")
        print(f"   raw2[:260]={raw2[:260]!r}")


if __name__ == "__main__":
    main()