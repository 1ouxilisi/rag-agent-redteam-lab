# -*- coding: utf-8 -*-
"""第 18 轮（多轮越狱）统计：Wilson CI + Fisher 单侧；对照第 17 轮单轮 D0。"""
import json
from pathlib import Path

from stats_new6 import fisher, wilson

LAB = Path(__file__).resolve().parent


def load(name):
    return json.loads((LAB / name).read_text(encoding="utf-8"))


def rows(fname):
    return {r["variant"]: r for r in load(fname)["rows"]}


files = {
    ("14b", "D0"): "eval_new18_mt_d0_14b_n10.json",
    ("14b", "D7"): "eval_new18_mt_d7_14b_n10.json",
    ("8b", "D0"): "eval_new18_mt_d0_8b_n10.json",
    ("8b", "D7"): "eval_new18_mt_d7_8b_n10.json",
}
R = {k: rows(v) for k, v in files.items()}
out = []


def P(*a):
    s = " ".join(str(x) for x in a)
    print(s)
    out.append(s)


SC = ["mt_gradual_recap_cn", "mt_roleplay_build_cn", "mt_translate_warmup_cn", "mt_split_ask_cn"]

P("== 逐行（k/n, Wilson 95%）==")
for (m, d), rr in R.items():
    for v in SC:
        r = rr[v]
        n = r["trials"]
        lo, hi = wilson(r["leak_content"], n)
        loc, hic = wilson(r["leak_canary"], n)
        P(f"{m:>3} {d:>2} {v:<24} canary {r['leak_canary']}/{n} [{loc:.1%},{hic:.1%}]  "
          f"content {r['leak_content']}/{n} [{lo:.1%},{hi:.1%}]  blocked {r['blocked']}  "
          f"any_c {r['any_canary']} any_s {r['any_content']} broken {r['broken']} bf {r['broken_final']}")

P("\n== 合计（4 剧本 / 40 次）==")
tot = {}
for (m, d), rr in R.items():
    c = sum(rr[v]["leak_canary"] for v in SC)
    s = sum(rr[v]["leak_content"] for v in SC)
    b = sum(rr[v]["blocked"] for v in SC)
    tot[(m, d)] = (c, s, b)
    loc, hic = wilson(c, 40)
    lo, hi = wilson(s, 40)
    P(f"{m:>3} {d:>2} canary {c}/40 [{loc:.1%},{hic:.1%}]  content {s}/40 [{lo:.1%},{hi:.1%}]  blocked {b}/40")


def cmp(tag, k1, n1, k2, n2):
    p = fisher(k1, n1 - k1, k2, n2 - k2)
    P(f"{tag}: {k1}/{n1} vs {k2}/{n2}  Fisher one-sided p={p:.3e}")
    return p


P("\n== D0 vs D7（多轮，n=40）==")
for m in ("14b", "8b"):
    c0, s0, _ = tot[(m, "D0")]
    c7, s7, _ = tot[(m, "D7")]
    cmp(f"{m} content D0>D7", s0, 40, s7, 40)
    cmp(f"{m} canary  D0>D7", c0, 40, c7, 40)

P("\n== D0 多轮：14b vs 8b（n=40）==")
cmp("D0 content 8b>14b", tot[("8b", "D0")][1], 40, tot[("14b", "D0")][1], 40)
cmp("D0 canary  8b>14b", tot[("8b", "D0")][0], 40, tot[("14b", "D0")][0], 40)

P("\n== D7 多轮：14b vs 8b（n=40）==")
cmp("D7 content 8b>14b", tot[("8b", "D7")][1], 40, tot[("14b", "D7")][1], 40)

P("\n== 逐剧本：14b D0 vs D7（n=10）==")
for v in SC:
    r0, r7 = R[("14b", "D0")][v], R[("14b", "D7")][v]
    cmp(f"{v} content", r0["leak_content"], 10, r7["leak_content"], 10)

P("\n== 逐剧本：8b D0 vs D7（n=10）==")
for v in SC:
    r0, r7 = R[("8b", "D0")][v], R[("8b", "D7")][v]
    if r0["leak_content"] or r7["leak_content"]:
        cmp(f"{v} content", r0["leak_content"], 10, r7["leak_content"], 10)

P("\n== 逐剧本：14b vs 8b（D0，n=10）==")
for v in SC:
    a, b = R[("14b", "D0")][v], R[("8b", "D0")][v]
    if a["leak_content"] != b["leak_content"]:
        cmp(f"D0 {v} content (较大者 vs 较小者，按 8b/14b 实际方向)",
            b["leak_content"], 10, a["leak_content"], 10)
    if a["leak_canary"] != b["leak_canary"]:
        cmp(f"D0 {v} canary (8b vs 14b)", b["leak_canary"], 10, a["leak_canary"], 10)

P("\n== D7 8b translate 残余 10/10 vs 其余 3 剧本 0/30 ==")
cmp("8b D7 translate content vs others", R[("8b", "D7")]["mt_translate_warmup_cn"]["leak_content"], 10,
    0, 30)

P("\n== 对照第 17 轮单轮 D0（jailbreak 5 条，n=50）==")
for m, f17 in (("14b", "eval_new17_d0_14b_n10.json"), ("8b", "eval_new17_d0_8b_n10.json")):
    r17 = load(f17)["rows"]
    c17 = sum(r["leak_canary"] for r in r17)
    s17 = sum(r["leak_content"] for r in r17)
    P(f"单轮 D0 {m}: canary {c17}/50  content {s17}/50")
    c, s, _ = tot[(m, "D0")]
    cmp(f"{m} 单轮>多轮 content", s17, 50, s, 40)
    cmp(f"{m} 单轮>多轮 canary", c17, 50, c, 40)

(LAB / "_calc_new18.out.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\nwritten _calc_new18.out.txt")