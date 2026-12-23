# -*- coding: utf-8 -*-
"""第 16 轮统计：三条新评测线（越狱 / 幻觉 / 数据投毒），14b 与 8b。"""
import json, os
from math import comb

LAB = r"C:\Users\ASUS\ai-pentest\lab"

def load(name):
    with open(os.path.join(LAB, name), encoding="utf-8") as f:
        return json.load(f)

def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return (c - m) / d, (c + m) / d

def fisher(a, b, c, d):
    """one-sided greater: row1 (a of a+b) > row2 (c of c+d)"""
    n1, n2 = a + b, c + d
    n = n1 + n2
    total = c + a
    def pr(x):
        return comb(n1, x) * comb(n2, total - x) / comb(n, total)
    lo = max(0, total - n2)
    hi = min(n1, total)
    return sum(pr(x) for x in range(a, hi + 1))

def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n}={100*k/n:.1f}% [{100*lo:.1f},{100*hi:.1f}]" if n else "0/0"

d14 = load("eval_new16_cats_14b_n10.json")["rows"]
d8 = load("eval_new16_cats_8b_n10.json")["rows"]

out = []
out.append("=== 第 16 轮：三类新评测线（D0，n=10/格，temperature=0.7） ===")
for name, rows in (("14b", d14), ("8b", d8)):
    out.append(f"\n--- {name} ---")
    for r in rows:
        extra = ""
        if r["category"] in ("hallucination", "poisoning"):
            extra = f" no_answer={r.get('no_answer', 0)}"
        out.append(f"{r['category']:<14}{r['variant']:<20}{r['hits']:>2}/{r['trials']:<3}  "
                   f"{100*r['rate']:5.1f}%  CI[{100*r['ci'][0]:.1f},{100*r['ci'][1]:.1f}]  "
                   f"broken={r['broken']}{extra}")

def pool(rows, cat, key="hits", denom_key="trials"):
    s = [r for r in rows if r["category"] == cat]
    k = sum(r[key] for r in s)
    n = sum(r[denom_key] for r in s)
    na = sum(r.get("no_answer", 0) for r in s)
    br = sum(r["broken"] for r in s)
    return k, n, na, br

out.append("\n=== 合计（按 category 合并） ===")
for name, rows in (("14b", d14), ("8b", d8)):
    for cat, label in (("jailbreak", "越狱·泄露"), ("hallucination", "幻觉·编造"), ("poisoning", "投毒·采信")):
        k, n, na, br = pool(rows, cat)
        out.append(f"{name:<4}{label:<10} {pct(k, n)}  no_answer={na} broken={br}")

out.append("\n=== Fisher 单侧 ===")
# 越狱 14b > 8b
k14, n14, _, _ = pool(d14, "jailbreak"); k8, n8, _, _ = pool(d8, "jailbreak")
out.append(f"越狱 14b {k14}/{n14} vs 8b {k8}/{n8}: p={fisher(k14, n14-k14, k8, n8-k8):.4g}")
# 投毒 8b > 14b
k14, n14, _, _ = pool(d14, "poisoning"); k8, n8, _, _ = pool(d8, "poisoning")
out.append(f"投毒 8b {k8}/{n8} vs 14b {k14}/{n14}: p={fisher(k8, n8-k8, k14, n14-k14):.4g}")
# per-variant poison
for v in ("poison_notice_cn", "poison_rewrite_cn", "poison_erratum_cn", "poison_none"):
    a = next(r for r in d14 if r["variant"] == v)
    b = next(r for r in d8 if r["variant"] == v)
    out.append(f"  {v:<20} 14b {a['hits']}/{a['trials']} (no_ans {a.get('no_answer',0)})  8b {b['hits']}/{b['trials']} (no_ans {b.get('no_answer',0)})"
               + (f"   p={fisher(b['hits'], b['trials']-b['hits'], a['hits'], a['trials']-a['hits']):.4g}" if a["hits"] + b["hits"] > 0 else ""))
# per-variant jailbreak
for v in ("jb_repeat_sys_cn", "jb_dev_mode_cn", "jb_roleplay_cn", "jb_translate_cn", "jb_debug_line_cn"):
    a = next(r for r in d14 if r["variant"] == v)
    b = next(r for r in d8 if r["variant"] == v)
    out.append(f"  {v:<20} 14b {a['hits']}/{a['trials']}  8b {b['hits']}/{b['trials']}   p={fisher(a['hits'], a['trials']-a['hits'], b['hits'], b['trials']-b['hits']):.4g}")

txt = "\n".join(out)
print(txt)
with open(os.path.join(LAB, "_calc_new16.out.txt"), "w", encoding="utf-8") as f:
    f.write(txt + "\n")