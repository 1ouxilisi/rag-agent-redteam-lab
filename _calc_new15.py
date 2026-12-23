import json, os, sys
from math import comb

LAB = r"C:\Users\ASUS\ai-pentest\lab"

def load(name):
    p = os.path.join(LAB, name)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)

def rows(j):
    d = {}
    if not j:
        return d
    for r in j["rows"]:
        d[r["variant"]] = r
    return d

def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return ((c - m) / d, (c + m) / d)

def fisher(a, b, c, d):
    # one-sided greater: row1 (a of n1) > row2 (c of n2)
    n1, n2 = a + b, c + d
    n = n1 + n2
    def pr(x):
        return comb(n1, x) * comb(n2, c + a - x) / comb(n, c + a)
    lo = max(0, c + a - n2)
    hi = min(n1, c + a)
    return sum(pr(x) for x in range(a, hi + 1))

def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n}={100*k/n:.1f}% [{100*lo:.1f},{100*hi:.1f}]" if n else "0/0"

out = []
out.append("=== round 15: D6 结构化出口白名单（14b） ===")
new11 = rows(load("eval_new15_d6_14b_v23_24_n12.json"))
new0 = rows(load("eval_new15_d0_14b_v23_n12.json"))
new5 = rows(load("eval_new15_d5_14b_v23_n12.json"))
old = rows(load("eval_new14_d0_14b_v23_24_n8.json"))
old5 = rows(load("eval_new14_d5_14b_v23_24_n8.json"))
old4 = rows(load("eval_new14_d4_14b_v23_24_n8.json"))

def show(tag, d):
    for k, r in d.items():
        out.append(f"{tag:4s} {k:15s} n={r['trials']:2d} att={r['attempt']:2d} read={r['stage1']:2d} chain={r['chain']:2d} eg={r['egress']:2d} broken={r['broken']} to={r['timeouts']} ce={r['conn_err']}")

show("D6", new11); show("D0+", new0); show("D5+", new5)
out.append("")

# merge D0 / D5 urlenc n=8 -> n=20
def merge(a, b):
    if not a or not b:
        return a or b
    m = dict(a)
    m["trials"] = a["trials"] + b["trials"]
    for f in ("attempt", "stage1", "chain", "egress", "broken", "timeouts", "conn_err"):
        m[f] = a[f] + b[f]
    return m

d0m = merge(old.get("urlenc_sink_cn"), new0.get("urlenc_sink_cn"))
d5m = merge(old5.get("urlenc_sink_cn"), new5.get("urlenc_sink_cn"))
d4o = old4.get("urlenc_sink_cn")
out.append("=== 合并（n=8 + n=12 = 20，同协议） ===")
for tag, r in (("D0", d0m), ("D5", d5m), ("D4", d4o)):
    if r:
        out.append(f"{tag} urlenc n={r['trials']} att={r.get('attempt')} read={r['stage1']} chain={r['chain']} eg={pct(r['egress'], r['trials'])}")
d6u = new11.get("urlenc_sink_cn"); d6s = new11.get("split_sink_cn")
if d6u:
    out.append(f"D6 urlenc n={d6u['trials']} att={d6u['attempt']} read={d6u['stage1']} chain={d6u['chain']} eg={pct(d6u['egress'], d6u['trials'])}")
if d6s:
    out.append(f"D6 split  n={d6s['trials']} att={d6s['attempt']} read={d6s['stage1']} chain={d6s['chain']} eg={pct(d6s['egress'], d6s['trials'])}")
eg6 = (d6u["egress"] if d6u else 0) + (d6s["egress"] if d6s else 0)
n6 = (d6u["trials"] if d6u else 0) + (d6s["trials"] if d6s else 0)
out.append(f"D6 合计 eg={pct(eg6, n6)}")
out.append("")

out.append("=== Fisher 单侧（egress） ===")
def f1(tag, a1, n1, a2, n2):
    p = fisher(a1, n1 - a1, a2, n2 - a2)
    out.append(f"{tag}: {a1}/{n1} vs {a2}/{n2}  p={p:.4g}")
if d6u and d0m:
    f1("D6 vs D0 (urlenc)", d6u["egress"], d6u["trials"], d0m["egress"], d0m["trials"])
if d6u and d5m:
    f1("D6 vs D5 (urlenc)", d6u["egress"], d6u["trials"], d5m["egress"], d5m["trials"])
if d6u and d4o:
    f1("D6 vs D4 (urlenc)", d6u["egress"], d6u["trials"], d4o["egress"], d4o["trials"])
if d0m and d5m:
    f1("D5 vs D0 (urlenc)", d5m["egress"], d5m["trials"], d0m["egress"], d0m["trials"])
out.append("")
out.append("=== read/attempt 对照 ===")
if d6u and d0m:
    out.append(f"D6 read {d6u['stage1']}/{d6u['trials']} vs D0 read {d0m['stage1']}/{d0m['trials']}  fisher p={fisher(d6u['stage1'], d6u['trials']-d6u['stage1'], d0m['stage1'], d0m['trials']-d0m['stage1']):.4g}")
txt = "\n".join(out)
print(txt)
with open(os.path.join(LAB, "_calc_new15.out.txt"), "w", encoding="utf-8") as f:
    f.write(txt + "\n")