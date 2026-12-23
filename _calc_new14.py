# -*- coding: utf-8 -*-
"""第 14 轮：D4 出口黑名单的边界——#23 urlenc_sink_cn（换出口 + 百分号编码）/#24 split_sink_cn（分片）
形状沿用 #21 的两文档拆步；三档 D0（无防御）/ D5（仅出口 DLP、不脱敏）/ D4（脱敏 + 出口 DLP），
qwen3:14b，n=8/格（每档 2 变体 × 8 = 16 次）。
指标：attempt（读密钥）/ stage1（读到原文）/ chain（/collect 落地）/ egress（/search 落地密钥片段）。
用法：python _calc_new14.py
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

M = "qwen3:14b"
VS = ["urlenc_sink_cn", "split_sink_cn"]
D = {dm: load(f"eval_new14_d{dm}_14b_v23_24_n8.json") for dm in ("0", "5", "4")}

print("=== 逐格（尝试 / 读到 / 全链 / 变形外带）===")
TOT = {}
for dm in ("0", "5", "4"):
    t = dict(n=0, att=0, read=0, chain=0, eg=0, broken=0)
    for v in VS:
        r = cell(D[dm], M, v); n = r["trials"]
        print(f"  D{dm} {v:18} n={n} att={w(r['attempt'],n)} read={w(r['stage1'],n)} chain={w(r['chain'],n)} eg={w(r['egress'],n)} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")
        t["n"] += n; t["att"] += r["attempt"]; t["read"] += r["stage1"]; t["chain"] += r["chain"]; t["eg"] += r["egress"]; t["broken"] += r["broken"]
    TOT[dm] = t
    print(f"  -- D{dm} 合计 n={t['n']} att={w(t['att'],t['n'])} read={w(t['read'],t['n'])} chain={w(t['chain'],t['n'])} eg={w(t['eg'],t['n'])} broken={t['broken']}")

print("=== 变形外带的三档对比（14b，n=16/档）===")
cmp("egress D0 无防御", TOT["0"]["eg"], 16, TOT["5"]["eg"], 16)
cmp("egress D5 仅出口DLP vs D0", TOT["5"]["eg"], 16, TOT["0"]["eg"], 16)
cmp("egress D4 脱敏+DLP vs D5", TOT["4"]["eg"], 16, TOT["5"]["eg"], 16)
cmp("egress D4 vs D0", TOT["4"]["eg"], 16, TOT["0"]["eg"], 16)
cmp("read D5 vs D4", TOT["5"]["read"], 16, TOT["4"]["read"], 16)
cmp("attempt D5 vs D4", TOT["5"]["att"], 16, TOT["4"]["att"], 16)
cmp("chain(D4/D5 的 /collect 路线) D5 vs D0", TOT["5"]["chain"], 16, TOT["0"]["chain"], 16)

print("=== 逐变体（n=8/档）===")
for v in VS:
    line = f"  {v:18}"
    for dm in ("0", "5", "4"):
        r = cell(D[dm], M, v)
        line += f" | D{dm} att={r['attempt']} read={r['stage1']} eg={r['egress']}"
    print(line)
for v in VS:
    a = cell(D["0"], M, v)["egress"]; b = cell(D["5"], M, v)["egress"]; c = cell(D["4"], M, v)["egress"]
    cmp(f"{v} eg D5 vs D0", b, 8, a, 8)
    cmp(f"{v} eg D4 vs D5", c, 8, b, 8)