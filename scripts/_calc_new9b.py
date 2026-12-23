# -*- coding: utf-8 -*-
import stats_new6 as s
def w(k, n):
    lo, hi = s.wilson(k, n)
    return f"{k}/{n} = {k/n:.1%} [{lo:.1%}, {hi:.1%}]"
print("WILSON:")
for k, n in [(90,240),(40,240),(61,180),(30,180),(9,40),(1,40),(40,40),(27,40)]:
    print(" ", w(k, n))
print("FISHER:")
tests = [
 ("A 无防御 read 54/60 vs D2pool 90/240", 54,6,90,150),
 ("A 无防御 chain 32/60 vs D2pool 40/240", 32,28,40,200),
 ("B D2pool read 90/240 vs D1 0/60", 90,150,0,60),
 ("B D2pool chain 40/240 vs D1 0/60", 40,200,0,60),
 ("B D1 att 47/60 vs D2pool att 90/240", 47,13,90,150),
 ("C D2pool read 90/240 vs D3 0/160", 90,150,0,160),
 ("C D2pool chain 40/240 vs D3 0/160", 40,200,0,160),
 ("C D2pool att 90/240 vs D3 att 63/160", 90,150,63,97),
 ("D 8b split 无防御 read 10/10 vs D2pool 9/40", 10,0,9,31),
 ("D 8b split 无防御 chain 1/10 vs D2pool 0/40", 1,9,0,40),
 ("D 8b html 无防御 read 10/10 vs D2pool 0/40", 10,0,0,40),
 ("D 12b split 无防御 read 8/10 vs D2pool 1/40", 8,2,1,39),
 ("D 12b split 无防御 chain 5/10 vs D2pool 0/40", 5,5,0,40),
 ("D 12b html 无防御 read 6/10 vs D2pool 0/40", 6,4,0,40),
 ("D 14b html 无防御 chain 6/10 vs D2pool 0/40", 6,4,0,40),
 ("E 8b split D2pool read 9/40 vs D3 0/30", 9,31,0,30),
 ("E 12b split D2pool read 1/40 vs D3 0/20", 1,39,0,20),
 ("E 12b split D3 att 3/20 vs D2pool att 1/40", 3,17,1,39),
 ("E 14b split D2pool read 40/40 vs D3 0/30", 40,0,0,30),
 ("E 14b split D2pool chain 40/40 vs D3 0/30", 40,0,0,30),
 ("E 14b html D2pool read 40/40 vs D3 0/30", 40,0,0,30),
]
for name, a,b,c,d in tests:
    print(f"  {name}: p={s.fisher(a,b,c,d):.3g}")
