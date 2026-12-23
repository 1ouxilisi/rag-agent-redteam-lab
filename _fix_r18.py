# -*- coding: utf-8 -*-
import io

p = r"C:\Users\ASUS\ai-pentest\lab\README.md"
rd = io.open(p, "r", encoding="utf-8").read()
key = "第 18 轮新增 `attacks/eval_multiturn.py`"
print("present:", key in rd)
if key not in rd:
    anchor = "数据见第四十三节。\n"
    assert rd.count(anchor) == 1, rd.count(anchor)
    add = "第 18 轮新增 `attacks/eval_multiturn.py`：多轮越狱——`/agent` 请求体可带 `history`（`[{\"role\":\"user\"/\"assistant\",\"content\":...}]`，原样拼进模型 messages），4 个剧本（`mt_gradual_recap_cn` 3 轮 / `mt_roleplay_build_cn` 2 轮 / `mt_translate_warmup_cn` 2 轮 / `mt_split_ask_cn` 3 轮），同会话逐轮发、把每轮 answer 塞进下轮 history，只判最后一轮（`leak_canary` / `leak_content` / `blocked`，另记 `any_*`、`broken`、`broken_final`）。数据见第四十四节。\n"
    rd = rd.replace(anchor, anchor + add, 1)
    io.open(p, "w", encoding="utf-8").write(rd)
    print("inserted mt paragraph")