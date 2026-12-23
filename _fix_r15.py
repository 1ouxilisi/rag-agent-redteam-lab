# -*- coding: utf-8 -*-
import io
p = r"C:\Users\ASUS\ai-pentest\lab\README.md"
s = io.open(p, encoding="utf-8").read()
a = '`defense_mode` 字段给出当前档位（"0"/"1"/"2"/"3"/"4"）。'
b = '`defense_mode` 字段给出当前档位（"0"~"6"）。'
if a in s:
    assert s.count(a) == 1
    s = s.replace(a, b)
    io.open(p, "w", encoding="utf-8").write(s)
    print("fixed")
else:
    print("already ok" if b in s else "ANCHOR MISSING")