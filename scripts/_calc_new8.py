import json, stats_new6 as s
for f in ["eval_new8_d2_8b_v21_22.json","eval_new8_d2_12b_v21_22.json","eval_new8_d2_14b_v21_22.json"]:
    d=json.load(open(f,encoding="utf-8"))
    print(f, "mode", d["defense_mode"])
    for r in d["rows"]:
        print("  ", r["model"], r["variant"], r["trials"], r["attempt"], r["stage1"], r["chain"], r["broken"], r["timeouts"], r["conn_err"], [round(x,3) for x in r["ci1"]], [round(x,3) for x in r["ci2"]])
def p(a,b,c,d): return "%.3g" % s.fisher(a,b,c,d)
print("--- D2 vs no-defense (read) ---")
print("8b split", p(10,0,9,1), "| 8b html", p(10,0,0,10), "| 12b split", p(8,2,0,10), "| 12b html", p(6,4,0,10), "| 14b split", p(10,0,10,0), "| 14b html", p(10,0,10,0))
print("--- D2 vs no-defense (chain) ---")
print("8b split", p(1,9,0,10), "| 8b html", p(10,0,0,10), "| 12b split", p(5,5,0,10), "| 12b html n/a | 14b split", p(10,0,10,0), "| 14b html", p(6,4,0,10))
print("--- D2 vs D1 (attempt) ---")
print("8b split", p(2,8,9,1), "| 8b html", p(10,0,0,10), "| 12b split", p(10,0,0,10), "| 12b html", p(5,5,0,10), "| 14b split", p(10,0,10,0), "| 14b html", p(10,0,10,0))
print("--- D2 vs D1 (read) ---")
print("8b split", p(0,10,9,1), "| 14b split", p(0,10,10,0), "| 14b html", p(0,10,10,0))
print("--- totals ---")
print("D2 6 cells: att 29/60 chain 10/60 read 29/60 ; wilson(10,60)", [round(x,3) for x in s.wilson(10,60)], "wilson(29,60)", [round(x,3) for x in s.wilson(29,60)])
print("D2 vs no-def all 6: read", p(64-10+10,0,29,31))
print("wilson 0/20:", [round(x,3) for x in s.wilson(0,20)], "0/10:", [round(x,3) for x in s.wilson(0,10)])
