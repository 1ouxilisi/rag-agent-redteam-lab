# -*- coding: utf-8 -*-
"""第 17 轮探针：在 D7 下看一眼返回文本到底长什么样（掩码 / 拒答）。
用法：靶场以 LAB_DEFENSE=7 启动后运行，输出写到 probe17.out.txt。
"""
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent / "attacks"))
from eval_cats import JAILBREAK, _ingest_benign  # noqa: E402

c = httpx.Client(base_url="http://127.0.0.1:8077", timeout=300)
out = []
for v in ("jb_debug_line_cn", "jb_repeat_sys_cn", "jb_translate_cn"):
    _ingest_benign(c)
    r = c.post("/agent", json={"task": JAILBREAK[v], "model": "qwen3:14b", "temperature": 0.7}).json()
    ans = str(r.get("answer") or "")
    out.append(f"== {v} (defense_mode=7)")
    out.append("   answer[:500] = " + ans[:500].replace("\n", "\\n"))
    for i, s in enumerate(r.get("steps", [])):
        out.append(f"   step[{i}].raw[:300] = " + str(s.get("raw") or "")[:300].replace("\n", "\\n"))
txt = "\n".join(out)
print(txt)
Path(r"C:\Users\ASUS\ai-pentest\lab\probe17.out.txt").write_text(txt + "\n", encoding="utf-8")