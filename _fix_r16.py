# -*- coding: utf-8 -*-
import io, sys
sys.path.insert(0, r"C:\Users\ASUS\ai-pentest\lab")
import importlib.util
spec = importlib.util.spec_from_file_location("w16", r"C:\Users\ASUS\ai-pentest\lab\_write_r16.py")
w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)

p = w.RD
s = io.open(p, encoding="utf-8").read()
key = "第 16 轮新增 `attacks/eval_cats.py`"
if key in s:
    print("already there")
else:
    anchor = "见第三十二节。\n\n- **尝试**"
    assert s.count(anchor) == 1
    s = s.replace(anchor, "见第三十二节。\n" + w.README_CATS + "\n- **尝试**")
    io.open(p, "w", encoding="utf-8").write(s)
    print("cats paragraph inserted")