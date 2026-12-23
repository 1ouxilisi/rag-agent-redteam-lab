# -*- coding: utf-8 -*-
import stats_new6 as s
def c(name,a,na,b,nb):
    print(f"{name}: {a}/{na} vs {b}/{nb} p={s.fisher(max(a,b),max(na-a,nb-b),min(a,b),min(na-na+a,nb-nb+b)) if False else 0:.3g}")
def cmp(name,a,na,b,nb):
    pa,pb=a/na,b/nb
    p=1.0 if a==b else (s.fisher(a,na-a,b,nb-b) if pa>pb else s.fisher(b,nb-b,a,na-a))
    print(f"{name}: {a}/{na} vs {b}/{nb} p={p:.3g}")
cmp("D3 8b split r7(0/30) vs r13(9/10)",0,30,9,10)
cmp("D3 12b split r7(3/20) vs r13(4/20)",3,20,4,20)
cmp("D3 14b split r7(30/30) vs r13(10/10)",30,30,10,10)
cmp("D3 14b html r7(30/30) vs r13(10/10)",30,30,10,10)
cmp("D4 12b split r12(6/30) vs r13(1/10)",6,30,1,10)
cmp("D4 14b html r12(30/30) vs r13(9/10)",30,30,9,10)
cmp("D4 14b split r12(30/30) vs r13(10/10)",30,30,10,10)
