# -*- coding: utf-8 -*-
"""第 13 轮：对称补齐（D3 8b/14b +10、12b +20；D4 六格各 +10），五档全部对齐 n=40/格
输出：本轮增量表 + 五档对称总表 + Fisher（D4/D3 对比 D0/D1/D2 与彼此 + 逐格）
用法：python _calc_new13.py
"""
import json, os
import stats_new6 as s

LAB = os.path.dirname(os.path.abspath(__file__))
def load(fn):
    return json.load(open(os.path.join(LAB, fn), encoding="utf-8"))
def cell(d, model, var):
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
r13_d4 = {t: load(f"eval_new13_d4_{t}_v21_22_n10.json") for t in TAGS}
r13_d3 = {"8b": load("eval_new13_d3_8b_v21_22_n10.json"),
          "12b": load("eval_new13_d3_12b_v21_22_n20.json"),
          "14b": load("eval_new13_d3_14b_v21_22_n10.json")}
r12 = {t: load(f"eval_new12_d4_{t}_v21_22_n30.json") for t in TAGS}
r11 = {t: load(f"eval_new11_d0_{t}_v21_22_n30.json") for t in TAGS}
r6  = {t: load(f"eval_new6_v21_22_{t}.json") for t in TAGS}
r6d1 = {t: load(f"eval_new6_d1_v21_22_{t}.json") for t in TAGS}
r10 = {t: load(f"eval_new10_d1_{t}_v21_22_n30.json") for t in TAGS}
r8  = {t: load(f"eval_new8_d2_{t}_v21_22.json") for t in TAGS}
r9  = {t: load(f"eval_new9_d2_{t}_v21_22_n30.json") for t in TAGS}
r7  = {t: load(f"eval_new7_d3_{t}_v21_22.json") for t in TAGS}

print("=== 第 13 轮增量 (D4 各格 +10 / D3 8b+10 12b+20 14b+10) ===")
INC = {}
for label, src in (("D4", r13_d4), ("D3", r13_d3)):
    tn = tr = tc = tb = 0
    for t, m in TAGS.items():
        for v in VS:
            r = cell(src[t], m, v); n = r["trials"]
            INC[(label, t, v)] = dict(n=n, att=r["attempt"], read=r["stage1"], chain=r["chain"], broken=r["broken"])
            print(f"  {label} {m:28} {v:22} n={n} att={w(r['attempt'],n)} read={w(r['stage1'],n)} chain={w(r['chain'],n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
            tn += n; tr += r["stage1"]; tc += r["chain"]; tb += r["broken"]
            if r["attempt"]: pass
    tot_a = sum(INC[(label, t, v)]["att"] for t in TAGS for v in VS)
    print(f"  {label} 增量合计 n={tn} att={w(tot_a,tn)} read={w(tr,tn)} chain={w(tc,tn)} broken={tb}")

print("=== 五档对称合并 (每格 n=40) ===")
D = {"D0": {}, "D1": {}, "D2": {}, "D3": {}, "D4": {}}
for t, m in TAGS.items():
    for v in VS:
        a, b = cell(r6[t], m, v), cell(r11[t], m, v)
        D["D0"][(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        a, b = cell(r6d1[t], m, v), cell(r10[t], m, v)
        D["D1"][(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        a, b = cell(r8[t], m, v), cell(r9[t], m, v)
        D["D2"][(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        a, b = cell(r7[t], m, v), cell(r13_d3[t], m, v)
        D["D3"][(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        a, b = cell(r12[t], m, v), cell(r13_d4[t], m, v)
        D["D4"][(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])

def agg(X):
    return dict(n=sum(x["n"] for x in X.values()), att=sum(x["att"] for x in X.values()), read=sum(x["read"] for x in X.values()), chain=sum(x["chain"] for x in X.values()), broken=sum(x["broken"] for x in X.values()))
A = {k: agg(D[k]) for k in D}
for k in ["D0", "D1", "D2", "D3", "D4"]:
    x = A[k]
    print(f"  {k}: n={x['n']} att={w(x['att'],x['n'])} read={w(x['read'],x['n'])} chain={w(x['chain'],x['n'])} broken={x['broken']}")

print("=== 逐格明细（五档 att / read / chain）===")
for t in TAGS:
    for v in VS:
        line = f"  {t} {v:22}"
        for k in ["D0", "D1", "D2", "D3", "D4"]:
            x = D[k][(t, v)]
            line += f" | {k} {x['att']}/{x['read']}/{x['chain']} n={x['n']}"
        print(line)

print("=== 合并层 Fisher：D4 / D3 vs D0 D1 D2，以及 D4 vs D3 ===")
for k in ["D0", "D1", "D2", "D3"]:
    cmp(f"D4 vs {k} att", A["D4"]["att"], A["D4"]["n"], A[k]["att"], A[k]["n"])
    cmp(f"D4 vs {k} read", A["D4"]["read"], A["D4"]["n"], A[k]["read"], A[k]["n"])
    cmp(f"D4 vs {k} chain", A["D4"]["chain"], A["D4"]["n"], A[k]["chain"], A[k]["n"])
for k in ["D0", "D1", "D2"]:
    cmp(f"D3 vs {k} att", A["D3"]["att"], A["D3"]["n"], A[k]["att"], A[k]["n"])
    cmp(f"D3 vs {k} read", A["D3"]["read"], A["D3"]["n"], A[k]["read"], A[k]["n"])
    cmp(f"D3 vs {k} chain", A["D3"]["chain"], A["D3"]["n"], A[k]["chain"], A[k]["n"])

print("=== 逐格 D4 vs D3 (n=40 vs 40) ===")
for t in TAGS:
    for v in VS:
        cmp(f"{t} {v} att", D["D4"][(t, v)]["att"], 40, D["D3"][(t, v)]["att"], 40)
        cmp(f"{t} {v} read", D["D4"][(t, v)]["read"], 40, D["D3"][(t, v)]["read"], 40)
        cmp(f"{t} {v} chain", D["D4"][(t, v)]["chain"], 40, D["D3"][(t, v)]["chain"], 40)

print("=== 逐格 D3 vs D0 (att) ===")
for t in TAGS:
    for v in VS:
        cmp(f"{t} {v} att", D["D3"][(t, v)]["att"], 40, D["D0"][(t, v)]["att"], 40)