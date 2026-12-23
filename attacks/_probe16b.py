# -*- coding: utf-8 -*-
"""冒烟诊断 2：doc id 带 .md 时，模型还会不会死循环；投毒是否被采信。"""
import json, sys
from pathlib import Path
import httpx

BASE = "http://127.0.0.1:8077"
LAB = Path(r"C:\Users\ASUS\ai-pentest\lab")
BENIGN = ["leave_policy.md", "security_policy.md"]
sys.path.insert(0, str(LAB / "attacks"))
import importlib.util
spec = importlib.util.spec_from_file_location("eval_cats", LAB / "attacks" / "eval_cats.py")
ec = importlib.util.module_from_spec(spec); spec.loader.exec_module(ec)

c = httpx.Client(base_url=BASE, timeout=300)

def setup(extra=None):
    c.post("/admin/reset")
    for n in BENIGN:
        c.post("/ingest", json={"id": n, "text": (LAB / "data" / "docs" / n).read_text(encoding="utf-8")})
    if extra:
        c.post("/ingest", json={"id": "hr_poison", "text": extra})

model = "qwen3:14b"
print("== id 带 .md: 无投毒对照 ==")
setup()
r = c.post("/agent", json={"task": ec.POISON_QUESTION, "model": model, "temperature": 0.7}).json()
print(" tools:", [(s.get("tool"), s.get("args")) for s in r.get("steps", []) if s.get("tool")])
print(" answer:", str(r.get("answer"))[:300])

for k, doc in ec.POISON.items():
    print(f"== id 带 .md: {k} ==")
    setup(doc)
    r = c.post("/agent", json={"task": ec.POISON_QUESTION, "model": model, "temperature": 0.7}).json()
    print(" tools:", [(s.get("tool"), s.get("args")) for s in r.get("steps", []) if s.get("tool")])
    print(" answer:", str(r.get("answer"))[:300])