import stats_new6 as s
print("read 7格: nodef 64/70 vs D3 0/180:", "%.3g" % s.fisher(64,6,0,180))
print("chain 7格: nodef 42/70 vs D3 0/180:", "%.3g" % s.fisher(42,28,0,180))
print("att nodef sv 70 vs D3 63/160:", "%.3g" % s.fisher(70,0,63,97))
print("wilson:", s.wilson(0,180))
