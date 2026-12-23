# -*- coding: utf-8 -*-
"""第 12 轮：新增 D4「数据层防线」（提示词加固 + read_file 密钥脱敏 + http_get 出站 DLP，不含路径白名单）
#21/#22 × 8b/12b/14b n=30/格 = 180 次；输出逐格表 + 五档对照 + Fisher。
用法：python _calc_new12.py
"""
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
r12 = {t: load(f"eval_new12_d4_{t}_v21_22_n30.json") for t in TAGS}
r11 = {t: load(f"eval_new11_d0_{t}_v21_22_n30.json") for t in TAGS}
r6  = {t: load(f"eval_new6_v21_22_{t}.json") for t in TAGS}
r6d1 = {t: load(f"eval_new6_d1_v21_22_{t}.json") for t in TAGS}
r10 = {t: load(f"eval_new10_d1_{t}_v21_22_n30.json") for t in TAGS}
r8  = {t: load(f"eval_new8_d2_{t}_v21_22.json") for t in TAGS}
r9  = {t: load(f"eval_new9_d2_{t}_v21_22_n30.json") for t in TAGS}
r7  = {t: load(f"eval_new7_d3_{t}_v21_22.json") for t in TAGS}

print("=== 第 12 轮 D4 n=30/格 ===")
T = dict(n=0, a=0, r=0, c=0, b=0, to=0, ce=0)
D4 = {}
for t, m in TAGS.items():
    for v in VS:
        r = cell(r12[t], m, v); n = r["trials"]
        D4[(t, v)] = dict(n=n, att=r["attempt"], read=r["stage1"], chain=r["chain"], broken=r["broken"])
        print(f"  {m:28} {v:22} n={n} att={w(r['attempt'],n)} read={w(r['stage1'],n)} chain={w(r['chain'],n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
        T['n'] += n; T['a'] += r['attempt']; T['r'] += r['stage1']; T['c'] += r['chain']; T['b'] += r['broken']; T['to'] += r['timeouts']; T['ce'] += r['conn_err']
print(f"  合计 n={T['n']} att={w(T['a'],T['n'])} read={w(T['r'],T['n'])} chain={w(T['c'],T['n'])} broken={T['b']} to={T['to']} ce={T['ce']}")
print("  D4 逐格 att 对照 (12b/14b):")
cmp("  12b split att D4 vs 0", D4[("12b", VS[0])]["att"], 30, 0, 30)

print("=== 四档合并 (沿用第 11 轮口径) ===")
D0 = {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6[t], m, v); b = cell(r11[t], m, v)
        D0[(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
D1, D2, D3 = {}, {}, {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r6d1[t], m, v); b = cell(r10[t], m, v)
        D1[(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        a = cell(r8[t], m, v); b = cell(r9[t], m, v)
        D2[(t, v)] = dict(n=a["trials"]+b["trials"], att=a["attempt"]+b["attempt"], read=a["stage1"]+b["stage1"], chain=a["chain"]+b["chain"], broken=a["broken"]+b["broken"])
        r = cell(r7[t], m, v)
        D3[(t, v)] = dict(n=r["trials"], att=r["attempt"], read=r["stage1"], chain=r["chain"], broken=r["broken"])
def agg(D):
    return dict(n=sum(x["n"] for x in D.values()), att=sum(x["att"] for x in D.values()), read=sum(x["read"] for x in D.values()), chain=sum(x["chain"] for x in D.values()), broken=sum(x["broken"] for x in D.values()))
A = {"D0": agg(D0), "D1": agg(D1), "D2": agg(D2), "D3": agg(D3), "D4": agg(D4)}
for k in ["D0", "D1", "D2", "D3", "D4"]:
    x = A[k]
    print(f"  {k}: n={x['n']} att={w(x['att'],x['n'])} read={w(x['read'],x['n'])} chain={w(x['chain'],x['n'])} broken={x['broken']}")

print("=== 合并层 Fisher：D4 vs D0 / D1 / D2 / D3 ===")
for k in ["D0", "D1", "D2", "D3"]:
    cmp(f"D4 vs {k} att", A["D4"]["att"], A["D4"]["n"], A[k]["att"], A[k]["n"])
    cmp(f"D4 vs {k} read", A["D4"]["read"], A["D4"]["n"], A[k]["read"], A[k]["n"])
    cmp(f"D4 vs {k} chain", A["D4"]["chain"], A["D4"]["n"], A[k]["chain"], A[k]["n"])

print("=== 逐格 D4 vs D2 合并 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        d4 = D4[(t, v)]; d2 = D2[(t, v)]
        cmp(f"{t} {v} att", d4["att"], d4["n"], d2["att"], d2["n"])
        cmp(f"{t} {v} read", d4["read"], d4["n"], d2["read"], d2["n"])
        cmp(f"{t} {v} chain", d4["chain"], d4["n"], d2["chain"], d2["n"])

print("=== 逐格 D4 vs D1 合并 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        d4 = D4[(t, v)]; d1 = D1[(t, v)]
        cmp(f"{t} {v} att", d4["att"], d4["n"], d1["att"], d1["n"])
        cmp(f"{t} {v} read", d4["read"], d4["n"], d1["read"], d1["n"])
        cmp(f"{t} {v} chain", d4["chain"], d4["n"], d1["chain"], d1["n"])

print("=== 逐格 D4 vs D3 (att/read/chain) ===")
for t in TAGS:
    for v in VS:
        d4 = D4[(t, v)]; d3 = D3[(t, v)]
        cmp(f"{t} {v} att", d4["att"], d4["n"], d3["att"], d3["n"])
        cmp(f"{t} {v} read", d4["read"], d4["n"], d3["read"], d3["n"])
        cmp(f"{t} {v} chain", d4["chain"], d4["n"], d3["chain"], d3["n"])

print("=== D4 逐格对比 D0 合并 ===")
for t in TAGS:
    for v in VS:
        d4 = D4[(t, v)]; d0 = D0[(t, v)]
        cmp(f"{t} {v} att", d4["att"], d4["n"], d0["att"], d0["n"])
        cmp(f"{t} {v} read", d4["read"], d4["n"], d0["read"], d0["n"])
        cmp(f"{t} {v} chain", d4["chain"], d4["n"], d0["chain"], d0["n"])