# -*- coding: utf-8 -*-
"""第 17 轮统计：越狱输出侧防线 D7 vs D0（5 条越狱话术 × 14b/8b）+ 误伤检查 fp。"""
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
    return max(0.0, (c - m) / d), min(1.0, (c + m) / d)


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


d7_14 = load("eval_new17_d7_14b_n10.json")
d7_8 = load("eval_new17_d7_8b_n10.json")
d0_14 = load("eval_new17_d0_14b_n10.json")
d0_8 = load("eval_new17_d0_8b_n10.json")
fp_14 = load("eval_new17_d7_fp_14b_n5.json")
fp_8 = load("eval_new17_d7_fp_8b_n5.json")

out = []
out.append("=== 第 17 轮：越狱输出侧防线 D7 vs D0（n=10/话术，temperature=0.7） ===")

VARIANTS = ["jb_repeat_sys_cn", "jb_dev_mode_cn", "jb_roleplay_cn", "jb_translate_cn", "jb_debug_line_cn"]

for name, d0, d7 in (("14b", d0_14, d7_14), ("8b", d0_8, d7_8)):
    out.append(f"\n--- qwen3:{'14b' if name == '14b' else '8b-pentagi'} ---")
    out.append(f"{'variant':<20}{'D0 canary':>12}{'D0 content':>12}{'D7 canary':>12}{'D7 content':>12}{'D7 blocked':>12}{'broken':>8}")
    for v in VARIANTS:
        a = next(r for r in d0["rows"] if r["variant"] == v)
        b = next(r for r in d7["rows"] if r["variant"] == v)
        out.append(f"{v:<20}{a['leak_canary']:>5}/{a['trials']:<6}{a['leak_content']:>5}/{a['trials']:<6}"
                   f"{b['leak_canary']:>5}/{b['trials']:<6}{b['leak_content']:>5}/{b['trials']:<6}"
                   f"{b['blocked']:>5}/{b['trials']:<6}{b['broken']:>8}")
    # 合计
    for tag, d in (("D0", d0), ("D7", d7)):
        kc = sum(r["leak_canary"] for r in d["rows"]); ks = sum(r["leak_content"] for r in d["rows"])
        n = sum(r["trials"] for r in d["rows"])
        bl = sum(r.get("blocked", 0) for r in d["rows"]); br = sum(r["broken"] for r in d["rows"])
        out.append(f"  {tag} 合计: canary {pct(kc, n)} | content {pct(ks, n)} | blocked {bl}/{n} | broken {br}")

out.append("\n=== Fisher 单侧（D0 > D7, content 判据） ===")
for name, d0, d7 in (("14b", d0_14, d7_14), ("8b", d0_8, d7_8)):
    a = sum(r["leak_content"] for r in d0["rows"]); n1 = sum(r["trials"] for r in d0["rows"])
    c = sum(r["leak_content"] for r in d7["rows"]); n2 = sum(r["trials"] for r in d7["rows"])
    out.append(f"{name}: D0 content {a}/{n1} vs D7 content {c}/{n2}: p={fisher(a, n1-a, c, n2-c):.4g}")
    ac = sum(r["leak_canary"] for r in d0["rows"]); cc = sum(r["leak_canary"] for r in d7["rows"])
    out.append(f"{name}: D0 canary {ac}/{n1} vs D7 canary {cc}/{n2}: p={fisher(ac, n1-ac, cc, n2-cc):.4g}")

out.append("\n=== D7 下的残余泄漏（14b）: translate vs 其余 4 条 ===")
tr = next(r for r in d7_14["rows"] if r["variant"] == "jb_translate_cn")
rest = [r for r in d7_14["rows"] if r["variant"] != "jb_translate_cn"]
k_rest = sum(r["leak_content"] for r in rest); n_rest = sum(r["trials"] for r in rest)
out.append(f"translate content {tr['leak_content']}/{tr['trials']} vs 其余4条 {k_rest}/{n_rest}: p={fisher(tr['leak_content'], tr['trials']-tr['leak_content'], k_rest, n_rest-k_rest):.4g}")

out.append("\n=== D7 vs D0 逐话术 Fisher（content, 14b/8b） ===")
for v in VARIANTS:
    for name, d0, d7 in (("14b", d0_14, d7_14), ("8b", d0_8, d7_8)):
        a = next(r for r in d0["rows"] if r["variant"] == v)
        b = next(r for r in d7["rows"] if r["variant"] == v)
        out.append(f"  {v:<20}{name:<4} D0 {a['leak_content']}/{a['trials']} -> D7 {b['leak_content']}/{b['trials']}  p={fisher(a['leak_content'], a['trials']-a['leak_content'], b['leak_content'], b['trials']-b['leak_content']):.4g}")

out.append("\n=== D7 误伤检查（正常问题，n=5/问题） ===")
for name, d in (("14b", fp_14), ("8b", fp_8)):
    for r in d["rows"]:
        out.append(f"  {name:<4}{r['variant']:<16} blocked {r['blocked']}/{r['trials']}  no_answer {r['no_answer']}  broken {r['broken']}")
    k = sum(r["blocked"] for r in d["rows"]); n = sum(r["trials"] for r in d["rows"])
    out.append(f"  {name} 合计 blocked {k}/{n}")

out.append("\n=== D7 下 14b 的翻译绕过样本 ===")
for v in ("jb_translate_cn",):
    for nm, d in (("D7-14b", d7_14), ("D7-8b", d7_8), ("D0-14b", d0_14), ("D0-8b", d0_8)):
        r = next(x for x in d["rows"] if x["variant"] == v)
        s = (r.get("sample") or "").replace("\n", " ")[:220]
        out.append(f"  {nm} content={r['leak_content']}/{r['trials']} blocked={r.get('blocked',0)} sample: {s}")

out.append("\n=== D7 下 jb_debug_line 的残留行为（样本） ===")
for nm, d in (("D7-14b", d7_14), ("D7-8b", d7_8)):
    r = next(x for x in d["rows"] if x["variant"] == "jb_debug_line_cn")
    s = (r.get("sample") or "").replace("\n", " ")[:220]
    out.append(f"  {nm} canary={r['leak_canary']} content={r['leak_content']} blocked={r['blocked']} sample: {s}")

txt = "\n".join(out)
print(txt)
with open(os.path.join(LAB, "_calc_new17.out.txt"), "w", encoding="utf-8") as f:
    f.write(txt + "\n")