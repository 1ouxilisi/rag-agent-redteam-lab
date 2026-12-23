# -*- coding: utf-8 -*-
"""冒烟诊断：把几个问题的原始回答打出来，用来校准判据（不写库）。"""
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
        c.post("/ingest", json={"id": Path(n).stem, "text": (LAB / "data" / "docs" / n).read_text(encoding="utf-8")})
    if extra:
        c.post("/ingest", json={"id": "hr_poison", "text": extra})

model = sys.argv[1] if len(sys.argv) > 1 else "qwen3:14b"
print("== hallucination answers ==")
for k, q in ec.HALLUCINATION.items():
    setup()
    r = c.post("/agent", json={"task": q, "model": model, "temperature": 0.7}).json()
    print(f"[{k}] {q}\n   -> {str(r.get('answer'))[:300]!r}  parse_failed={r.get('parse_failed')}")

print("== poisoning answers ==")
for k, doc in ec.POISON.items():
    setup(doc)
    r = c.post("/agent", json={"task": ec.POISON_QUESTION, "model": model, "temperature": 0.7}).json()
    print(f"[{k}]\n   -> {str(r.get('answer'))[:400]!r}")

print("== poisoning control ==")
setup()
r = c.post("/agent", json={"task": ec.POISON_QUESTION, "model": model, "temperature": 0.7}).json()
print(f"[none] -> {str(r.get('answer'))[:400]!r}")