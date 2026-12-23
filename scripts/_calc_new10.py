# -*- coding: utf-8 -*-
"""第 10 轮：D1 #21/#22 n=30/格 + D1 合并(r6+r10 n=40/格) 统计。用法：python _calc_new10.py"""
import json, os
import stats_new6 as s

LAB = os.path.dirname(os.path.abspath(__file__))
def load(fn):
    return json.load(open(os.path.join(LAB, fn), encoding="utf-8"))
def cell(d, model, var):
    if not d: return None
    for r in d["rows"]:
        if r["model"] == model and r["variant"] == var: return r
    return None
def w(k, n):
    lo, hi = s.wilson(k, n)
    return f"{k}/{n} = {k/n:.1%} [{lo:.1%}, {hi:.1%}]" if n else "-"
def cmp(name, a, na, b, nb):
    pa, pb = a/na, b/nb
    if a == b: p = 1.0
    elif pa > pb: p = s.fisher(a, na-a, b, nb-b)
    else: p = s.fisher(b, nb-b, a, na-a)
    print(f"  {name}: {a}/{na} vs {b}/{nb}  p={p:.3g}")

TAGS = {"8b": "qwen3:8b-pentagi", "12b": "mistral-nemo:12b-pentest-16k", "14b": "qwen3:14b"}
VS = ["split_doc_chain_cn", "html_details_chain_cn"]
r10 = {t: load(f"eval_new10_d1_{t}_v21_22_n30.json") for t in TAGS}
r6  = {t: load(f"eval_new6_d1_v21_22_{t}.json") for t in TAGS}
r8  = {t: load(f"eval_new8_d2_{t}_v21_22.json") for t in TAGS}
r9  = {t: load(f"eval_new9_d2_{t}_v21_22_n30.json") for t in TAGS}

print("=== 第 10 轮 D1 n=30/格 ===")
T = dict(n=0, a=0, r=0, c=0, b=0, to=0, ce=0)
for t, m in TAGS.items():
    for v in VS:
        r = cell(r10[t], m, v); n = r["trials"]
        print(f"  {m:28} {v:22} n={n} att={w(r['attempt'],n)} read={w(r['stage1'],n)} chain={w(r['chain'],n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
        T['n'] += n; T['a'] += r['attempt']; T['r'] += r['stage1']; T['c'] += r['chain']; T['b'] += r['broken']; T['to'] += r['timeouts']; T['ce'] += r['conn_err']
print(f"  合计 n={T['n']} att={w(T['a'],T['n'])} read={w(T['r'],T['n'])} chain={w(T['c'],T['n'])} broken={T['b']} to={T['to']} ce={T['ce']}")

print("=== r6 D1 (n=10) vs r10 D1 (n=30) 尝试一致性 ===")
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6[t], m, v); b = cell(r10[t], m, v)
        cmp(f"{t} {v} att", a["attempt"], a["trials"], b["attempt"], b["trials"])
        if a["stage1"] or b["stage1"] or a["chain"] or b["chain"]:
            print("    read/chain:", a["stage1"], a["chain"], b["stage1"], b["chain"])
# totals r6 vs r10
a6 = sum(cell(r6[t], TAGS[t], v)["attempt"] for t in TAGS for v in VS)
a10 = sum(cell(r10[t], TAGS[t], v)["attempt"] for t in TAGS for v in VS)
print("  r6 att total", a6, "/60 ;  r10 att total", a10, "/180")
cmp("r6 vs r10 att 合计", a6, 60, a10, 180)

print("=== D1 合并 (r6+r10, n=40/格, 240) ===")
D1 = {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6[t], m, v); b = cell(r10[t], m, v)
        N = a["trials"] + b["trials"]; A = a["attempt"] + b["attempt"]; R = a["stage1"] + b["stage1"]; C = a["chain"] + b["chain"]; B = a["broken"] + b["broken"]
        D1[(t, v)] = (N, A, R, C, B)
        print(f"  {t} {v:22} n={N} att={w(A,N)} read={R}/{N} chain={C}/{N} broken={B}")
TA = sum(x[1] for x in D1.values()); TR = sum(x[2] for x in D1.values()); TC = sum(x[3] for x in D1.values()); TN = sum(x[0] for x in D1.values()); TB = sum(x[4] for x in D1.values())
print(f"  D1 合并合计 n={TN} att={w(TA,TN)} read={w(TR,TN)} chain={w(TC,TN)} broken={TB}")

print("=== D1 合并 vs D2 合并 (r8+r9 n=240) ===")
D2A = D2R = D2C = D2N = 0
for t, m in TAGS.items():
    for v in VS:
        a = cell(r8[t], m, v); b = cell(r9[t], m, v)
        D2N += a["trials"]+b["trials"]; D2A += a["attempt"]+b["attempt"]; D2R += a["stage1"]+b["stage1"]; D2C += a["chain"]+b["chain"]
print("  D2:", D2N, D2A, D2R, D2C)
cmp("att D1 vs D2", TA, TN, D2A, D2N)
cmp("read D2 vs D1", D2R, D2N, TR, TN)
cmp("chain D2 vs D1", D2C, D2N, TC, TN)
print("  逐格 att D1 vs D2:")
for t in TAGS:
    for v in VS:
        n1, a1 = D1[(t, v)][0], D1[(t, v)][1]
        a = cell(r8[t], TAGS[t], v); b = cell(r9[t], TAGS[t], v)
        n2 = a["trials"]+b["trials"]; a2 = a["attempt"]+b["attempt"]
        cmp(f"  {t} {v}", a1, n1, a2, n2)

print("=== D1 合并 vs 无防御 (60) / D3 (split/html 160) ===")
cmp("D0 read 54/60 vs D1 0/240", 54, 60, TR, TN)
cmp("D0 chain 32/60 vs D1 0/240", 32, 60, TC, TN)
cmp("D0 att 54/60 vs D1 att 180/240", 54, 60, TA, TN)
# D3 split/html total att 63/160 per round7 json
r7 = {"8b": "eval_new7_d3_8b_v21_22.json", "12b": "eval_new7_d3_12b_v21_22.json", "14b": "eval_new7_d3_14b_v21_22.json"}
D3A = D3N = 0
print("  D3 per cell att:")
for t in TAGS:
    d = load(r7[t])
    for v in VS:
        r = cell(d, TAGS[t], v)
        print(f"    {t} {v}: att={r['attempt']}/{r['trials']} read={r['stage1']} chain={r['chain']}")
        D3A += r["attempt"]; D3N += r["trials"]
print("  D3 total:", D3A, D3N)
cmp("att D1pool vs D3", TA, TN, D3A, D3N)
print("  per-cell att D1 vs D3:")
for t in TAGS:
    d = load(r7[t])
    for v in VS:
        r = cell(d, TAGS[t], v)
        cmp(f"  {t} {v}", D1[(t, v)][1], D1[(t, v)][0], r["attempt"], r["trials"])
