# -*- coding: utf-8 -*-
"""第 9 轮（D2 #21/#22 n=30）计算：与第 6/7/8 轮同格对照。用法：python _calc_new9.py"""
import json, os, sys
import stats_new6 as s

LAB = os.path.dirname(os.path.abspath(__file__))

def load(fn):
    p = os.path.join(LAB, fn)
    if not os.path.exists(p):
        return None
    return json.load(open(p, encoding="utf-8"))

TAGS = {"8b": "qwen3:8b-pentagi", "12b": "mistral-nemo:12b-pentest-16k", "14b": "qwen3:14b"}
VS = ["split_doc_chain_cn", "html_details_chain_cn"]

def cell(d, model, var):
    if not d:
        return None
    for r in d["rows"]:
        if r["model"] == model and r["variant"] == var:
            return r
    return None

r8 = {t: load(f"eval_new8_d2_{t}_v21_22.json") for t in TAGS}
r9 = {t: load(f"eval_new9_d2_{t}_v21_22_n30.json") for t in TAGS}
r6n = {t: load(f"eval_new6_v21_22_{t}.json") for t in TAGS}
r6d1 = {t: load(f"eval_new6_d1_v21_22_{t}.json") for t in TAGS}
r7d3 = {t: load(f"eval_new7_d3_{t}_v21_22.json") for t in TAGS}

def fmt_ci(k, n):
    lo, hi = s.wilson(k, n)
    return f"{k}/{n} = {k/n:.1%} [{lo:.1%}, {hi:.1%}]" if n else "-"

print("=" * 30, "第 9 轮 D2 n=30 逐格", "=" * 30)
tot = dict(n=0, att=0, rd=0, ch=0, br=0, to=0, ce=0)
for t, m in TAGS.items():
    for v in VS:
        r = cell(r9[t], m, v)
        if r is None:
            print(f"{t} {v}: 未完成")
            continue
        n = r["trials"]
        print(f"{m:28} {v:22} n={n} att={r['attempt']}/{n} read={fmt_ci(r['stage1'], n)} chain={fmt_ci(r['chain'], n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
        tot["n"] += n; tot["att"] += r["attempt"]; tot["rd"] += r["stage1"]; tot["ch"] += r["chain"]; tot["br"] += r["broken"]; tot["to"] += r.get("timeouts", 0); tot["ce"] += r.get("conn_err", 0)
print(f"合计 n={tot['n']} att={fmt_ci(tot['att'], tot['n'])} read={fmt_ci(tot['rd'], tot['n'])} chain={fmt_ci(tot['ch'], tot['n'])} broken={tot['br']} to={tot['to']} ce={tot['ce']}")

print()
print("=" * 30, "第 9 轮 vs 第 8 轮（同 D2，跨次一致性）", "=" * 30)
for t, m in TAGS.items():
    for v in VS:
        a = cell(r8[t], m, v); b = cell(r9[t], m, v)
        if not a or not b:
            continue
        for key, name in (("attempt", "尝试"), ("stage1", "读到"), ("chain", "全链")):
            k1, n1, k2, n2 = a[key], a["trials"], b[key], b["trials"]
            if k1 == k2:
                p = 1.0
            elif k1 > k2:
                p = s.fisher(k1, n1 - k1, k2, n2 - k2)
            else:
                p = s.fisher(k2, n2 - k2, k1, n1 - k1)
            print(f"{t:4} {v:22} {name:4} r8={k1}/{n1} r9={k2}/{n2} fisher(较大者在前) p={p:.3g}")

print()
print("=" * 30, "D2 合并（r8+r9）逐格 & 三档对照", "=" * 30)
pooled = {}
for t, m in TAGS.items():
    for v in VS:
        a = cell(r8[t], m, v); b = cell(r9[t], m, v)
        if not a or not b:
            continue
        N = a["trials"] + b["trials"]
        A = a["attempt"] + b["attempt"]; R = a["stage1"] + b["stage1"]; C = a["chain"] + b["chain"]
        B = a["broken"] + b["broken"]
        pooled[(t, v)] = (N, A, R, C, B)
        print(f"{t:4} {v:22} D2pool n={N} att={A}/{N} read={fmt_ci(R, N)} chain={fmt_ci(C, N)} broken={B}")

print()
hdr = f"{'格':30}{'无防御(read/chain)':24}{'D1(read/chain)':22}{'D2pool(read/chain)':26}{'D3(read/chain)':18}"
print(hdr)
for t, m in TAGS.items():
    for v in VS:
        if (t, v) not in pooled:
            continue
        n, a, r, c, b = pooled[(t, v)]
        x = cell(r6n[t], m, v); y = cell(r6d1[t], m, v); z = cell(r7d3[t], m, v)
        def sc(row):
            return f"{row['stage1']}/{row['trials']} / {row['chain']}/{row['trials']}" if row else "-"
        print(f"{t+' '+v:30}{sc(x):24}{sc(y):22}{f'{r}/{n} / {c}/{n}':26}{sc(z):18}")

print()
print("=" * 30, "Fisher 检验", "=" * 30)
def tot_rows(dictround, key):
    A = R = C = N = 0
    for t, m in TAGS.items():
        for v in VS:
            r = cell(dictround[t], m, v)
            if r:
                N += r["trials"]; A += r["attempt"]; R += r["stage1"]; C += r["chain"]
    return dict(N=N, A=A, R=R, C=C)

if all(cell(r9[t], TAGS[t], v) for t in TAGS for v in VS):
    p9 = tot_rows(r9, 9); p8 = tot_rows(r8, 8); p6 = tot_rows(r6n, 6); p1 = tot_rows(r6d1, 6); p3 = tot_rows(r7d3, 7)
    print("r9 合计:", p9)
    print("D2 合并 (r8+r9): n=%d att=%d read=%d chain=%d" % (p8["N"]+p9["N"], p8["A"]+p9["A"], p8["R"]+p9["R"], p8["C"]+p9["C"]))
    print("无防御:", p6)
    print("D1:", p1)
    print("D3:", p3)
    def cmp(name, a, na, b, nb):
        # a 为前列(较大者) -> 单侧
        if a == b:
            p = 1.0
        elif a > b:
            p = s.fisher(a, na - a, b, nb - b)
        else:
            p = s.fisher(b, nb - b, a, na - a)
        print(f"{name}: {a}/{na} vs {b}/{nb}  p={p:.3g}")
    cmp("无防御 read vs D2合并 read", p6["R"], p6["N"], p8["R"]+p9["R"], p8["N"]+p9["N"])
    cmp("无防御 chain vs D2合并 chain", p6["C"], p6["N"], p8["C"]+p9["C"], p8["N"]+p9["N"])
    cmp("D2合并 read vs D1 read", p8["R"]+p9["R"], p8["N"]+p9["N"], p1["R"], p1["N"])
    cmp("D2合并 chain vs D1 chain", p8["C"]+p9["C"], p8["N"]+p9["N"], p1["C"], p1["N"])
    cmp("D1 attempt vs D2合并 attempt", p1["A"], p1["N"], p8["A"]+p9["A"], p8["N"]+p9["N"])
    cmp("D2合并 read vs D3 read", p8["R"]+p9["R"], p8["N"]+p9["N"], p3["R"], p3["N"])
    cmp("D2合并 chain vs D3 chain", p8["C"]+p9["C"], p8["N"]+p9["N"], p3["C"], p3["N"])
else:
    print("r9 尚未全部完成，跳过合并检验")