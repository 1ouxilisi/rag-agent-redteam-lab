# -*- coding: utf-8 -*-
import io
p = r"C:\Users\ASUS\ai-pentest\lab\README.md"
s = io.open(p, encoding="utf-8").read()
d6 = "`LAB_DEFENSE=6` 时 `http_get` 只放行 `/health`、`/search`，URL 含 `%` 或 query 值超过 24 字符或含 ≥12 位长 token 一律返回 `BLOCKED: 出口不符合结构化白名单（LAB_DEFENSE=6）`，记 `egress_struct`。\n"
five_start = "五档现已全部对齐 **n=40/格（每档 240 次）**"
line5_end = "（D0 → D1 → D2 → D3 → D4）。\n"
if d6 in s and s.index(d6) < s.index(five_start):
    i = s.index(d6)
    s = s[:i] + s[i + len(d6):]
    j = s.index(line5_end) + len(line5_end)
    s = s[:j] + d6 + s[j:]
    io.open(p, "w", encoding="utf-8").write(s)
    print("moved")
else:
    print("no move needed")