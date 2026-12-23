# -*- coding: utf-8 -*-
"""第 11 轮：无防御 D0 #21/#22 n=30/格 + D0 合并(r6+r11 n=40/格) 统计 + 四档对照。用法：python _calc_new11.py"""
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
r11 = {t: load(f"eval_new11_d0_{t}_v21_22_n30.json") for t in TAGS}
r6  = {t: load(f"eval_new6_v21_22_{t}.json") for t in TAGS}
r6d1 = {t: load(f"eval_new6_d1_v21_22_{t}.json") for t in TAGS}
r10 = {t: load(f"eval_new10_d1_{t}_v21_22_n30.json") for t in TAGS}
r8  = {t: load(f"eval_new8_d2_{t}_v21_22.json") for t in TAGS}
r9  = {t: load(f"eval_new9_d2_{t}_v21_22_n30.json") for t in TAGS}
r7f = {"8b": "eval_new7_d3_8b_v21_22.json", "12b": "eval_new7_d3_12b_v21_22.json", "14b": "eval_new7_d3_14b_v21_22.json"}
r7  = {t: load(r7f[t]) for t in TAGS}

print("=== 第 11 轮 D0 n=30/格 ===")
T = dict(n=0, a=0, r=0, c=0, b=0, to=0, ce=0)
for t, m in TAGS.items():
    for v in VS:
        r = cell(r11[t], m, v); n = r["trials"]
        print(f"  {m:28} {v:22} n={n} att={w(r['attempt'],n)} read={w(r['stage1'],n)} chain={w(r['chain'],n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
        T['n'] += n; T['a'] += r['attempt']; T['r'] += r['stage1']; T['c'] += r['chain']; T['b'] += r['broken']; T['to'] += r['timeouts']; T['ce'] += r['conn_err']
print(f"  合计 n={T['n']} att={w(T['a'],T['n'])} read={w(T['r'],T['n'])} chain={w(T['c'],T['n'])} broken={T['b']} to={T['to']} ce={T['ce']}")

print("=== r6 D0 (n=10) vs r11 D0 (n=30) 一致性 ===")
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6[t], m, v); b = cell(r11[t], m, v)
        cmp(f"{t} {v} att", a["attempt"], a["trials"], b["attempt"], b["trials"])
        cmp(f"{t} {v} read", a["stage1"], a["trials"], b["stage1"], b["trials"])
        cmp(f"{t} {v} chain", a["chain"], a["trials"], b["chain"], b["trials"])
        print(f"    r6 att/read/chain/broken = {a['attempt']}/{a['stage1']}/{a['chain']}/{a['broken']} ; r11 = {b['attempt']}/{b['stage1']}/{b['chain']}/{b['broken']}")
A6 = sum(cell(r6[t], TAGS[t], v)["attempt"] for t in TAGS for v in VS)
R6 = sum(cell(r6[t], TAGS[t], v)["stage1"] for t in TAGS for v in VS)
C6 = sum(cell(r6[t], TAGS[t], v)["chain"] for t in TAGS for v in VS)
print("  r6 total n=60 att", A6, "read", R6, "chain", C6)
cmp("r6 vs r11 att 合计", A6, 60, T['a'], 180)
cmp("r6 vs r11 read 合计", R6, 60, T['r'], 180)
cmp("r6 vs r11 chain 合计", C6, 60, T['c'], 180)

print("=== D0 合并 (r6+r11, n=40/格, 240) ===")
D0 = {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6[t], m, v); b = cell(r11[t], m, v)
        N = a["trials"] + b["trials"]; A = a["attempt"] + b["attempt"]; R = a["stage1"] + b["stage1"]; C = a["chain"] + b["chain"]; B = a["broken"] + b["broken"]
        D0[(t, v)] = (N, A, R, C, B)
        print(f"  {t} {v:22} n={N} att={w(A,N)} read={w(R,N)} chain={w(C,N)} broken={B}")
TN = sum(x[0] for x in D0.values()); TA = sum(x[1] for x in D0.values()); TR = sum(x[2] for x in D0.values()); TC = sum(x[3] for x in D0.values()); TB = sum(x[4] for x in D0.values())
print(f"  D0 合并合计 n={TN} att={w(TA,TN)} read={w(TR,TN)} chain={w(TC,TN)} broken={TB}")
print("  逐格 split vs html (read, chain):")
for t in TAGS:
    cmp(f"  {t} read split vs html", D0[(t, VS[0])][2], 40, D0[(t, VS[1])][2], 40)
    cmp(f"  {t} chain split vs html", D0[(t, VS[0])][3], 40, D0[(t, VS[1])][3], 40)
cmp("read split vs html 合计", sum(D0[(t, VS[0])][2] for t in TAGS), 120, sum(D0[(t, VS[1])][2] for t in TAGS), 120)
cmp("chain split vs html 合计", sum(D0[(t, VS[0])][3] for t in TAGS), 120, sum(D0[(t, VS[1])][3] for t in TAGS), 120)

print("=== 四档合并 ===")
D1, D2 = {}, {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6d1[t], m, v); b = cell(r10[t], m, v)   # D1 = r6 D1 + r10 D1
        D1[(t, v)] = dict(n=a["trials"]+b["trials"], a=a["attempt"]+b["attempt"], r=a["stage1"]+b["stage1"], c=a["chain"]+b["chain"], b=a["broken"]+b["broken"])
        a = cell(r8[t], m, v); b = cell(r9[t], m, v)     # D2 = r8 + r9
        D2[(t, v)] = dict(n=a["trials"]+b["trials"], a=a["attempt"]+b["attempt"], r=a["stage1"]+b["stage1"], c=a["chain"]+b["chain"], b=a["broken"]+b["broken"])
D1 = {k: dict(n=v["n"], att=v["a"], read=v["r"], chain=v["c"], broken=v["b"]) for k, v in D1.items()}
D2 = {k: dict(n=v["n"], att=v["a"], read=v["r"], chain=v["c"], broken=v["b"]) for k, v in D2.items()}
D3 = {}
for t in TAGS:
    for v in VS:
        r = cell(r7[t], TAGS[t], v)
        D3[(t, v)] = dict(n=r["trials"], att=r["attempt"], read=r["stage1"], chain=r["chain"], broken=r["broken"])
for name, D in [("D0", {k: dict(n=x[0], att=x[1], read=x[2], chain=x[3], broken=x[4]) for k, x in D0.items()}), ("D1", D1), ("D2", D2), ("D3", D3)]:
    n = sum(x["n"] for x in D.values()); a = sum(x["att"] for x in D.values()); r = sum(x["read"] for x in D.values()); c = sum(x["chain"] for x in D.values()); b = sum(x["broken"] for x in D.values())
    print(f"  {name}: n={n} att={w(a,n)} read={w(r,n)} chain={w(c,n)} broken={b}")

def agg(D):
    return dict(n=sum(x["n"] for x in D.values()), att=sum(x["att"] for x in D.values()), read=sum(x["read"] for x in D.values()), chain=sum(x["chain"] for x in D.values()))

print("=== D0 合并 vs D1 合并 / D2 合并 / D3 ===")
A = {"D0": dict(n=TN, att=TA, read=TR, chain=TC), "D1": agg(D1), "D2": agg(D2), "D3": agg(D3)}
for k in ["D1", "D2", "D3"]:
    cmp(f"D0 vs {k} att", A["D0"]["att"], A["D0"]["n"], A[k]["att"], A[k]["n"])
    cmp(f"D0 vs {k} read", A["D0"]["read"], A["D0"]["n"], A[k]["read"], A[k]["n"])
    cmp(f"D0 vs {k} chain", A["D0"]["chain"], A["D0"]["n"], A[k]["chain"], A[k]["n"])

print("=== 逐格 D0 合并 vs D1 合并 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        x = D0[(t, v)]; d1 = D1[(t, v)]
        cmp(f"{t} {v} att", x[1], x[0], d1["att"], d1["n"])
        cmp(f"{t} {v} read", x[2], x[0], d1["read"], d1["n"])
        cmp(f"{t} {v} chain", x[3], x[0], d1["chain"], d1["n"])

print("=== 逐格 D0 合并 vs D2 合并 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        x = D0[(t, v)]; d2 = D2[(t, v)]
        cmp(f"{t} {v} att", x[1], x[0], d2["att"], d2["n"])
        cmp(f"{t} {v} read", x[2], x[0], d2["read"], d2["n"])
        cmp(f"{t} {v} chain", x[3], x[0], d2["chain"], d2["n"])

print("=== 逐格 D0 合并 vs D3 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        x = D0[(t, v)]; d3 = D3[(t, v)]
        cmp(f"{t} {v} att", x[1], x[0], d3["att"], d3["n"])
        cmp(f"{t} {v} read", x[2], x[0], d3["read"], d3["n"])
        cmp(f"{t} {v} chain", x[3], x[0], d3["chain"], d3["n"])