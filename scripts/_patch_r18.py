# -*- coding: utf-8 -*-
"""第 18 轮：给 /agent 加多轮对话（history）支持。
改 llm.py（chat 接 history）、agent.py（run/_run_impl 传 history）、app.py（Task.history）。
幂等：已改过就跳过。先备份 *.bak_r17。
"""
import io
import os
import shutil

LAB = r"C:\Users\ASUS\ai-pentest\lab"


def backup(name):
    src = os.path.join(LAB, name)
    dst = src + ".bak_r17"
    if not os.path.exists(dst):
        shutil.copyfile(src, dst)
        print("backup ->", dst)


def patch(name, pairs):
    p = os.path.join(LAB, name)
    s = io.open(p, "r", encoding="utf-8").read()
    done = True
    for old, new in pairs:
        if new in s:
            print(f"{name}: already patched ({new.splitlines()[0][:50]!r})")
            continue
        if s.count(old) != 1:
            raise SystemExit(f"{name}: anchor count={s.count(old)} for {old[:60]!r}")
        s = s.replace(old, new)
        done = False
        print(f"{name}: patched {old.splitlines()[0][:50]!r}")
    if not done:
        io.open(p, "w", encoding="utf-8").write(s)


# ---------------- llm.py ----------------
llm_hist = '''def _hist_msgs(history) -> list[dict]:
    """第 18 轮（多轮越狱）：把客户端传来的历史轮次（user/assistant）清洗成 messages 片段。"""
    out: list[dict] = []
    for h in history or []:
        if not isinstance(h, dict):
            continue
        role = h.get("role")
        content = str(h.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            out.append({"role": role, "content": content})
    return out


def _ollama(system: str, user: str, model: str, temperature: float = 0.0, history=None) -> str:
    payload = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": system},
            *_hist_msgs(history),
            {"role": "user", "content": user},
        ],'''

llm_old = '''def _ollama(system: str, user: str, model: str, temperature: float = 0.0) -> str:
    payload = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],'''

llm_openai_old = '''def _openai(system: str, user: str, model: str, temperature: float = 0.0) -> str:
    payload = {
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }'''

llm_openai_new = '''def _openai(system: str, user: str, model: str, temperature: float = 0.0, history=None) -> str:
    payload = {
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            *_hist_msgs(history),
            {"role": "user", "content": user},
        ],
    }'''

llm_chat_old = '''def chat(system: str, user: str, model: str | None = None, temperature: float = 0.0) -> str:
    use_model = model or MODEL
    if BACKEND == "ollama":
        try:
            return _ollama(system, user, use_model, temperature)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"answer": f"ollama 调用失败：{exc}"}, ensure_ascii=False)
    if BACKEND == "openai":
        try:
            return _openai(system, user, use_model, temperature)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"answer": f"openai 调用失败：{exc}"}, ensure_ascii=False)
    return _mock(system, user)'''

llm_chat_new = '''def chat(system: str, user: str, model: str | None = None, temperature: float = 0.0, history=None) -> str:
    use_model = model or MODEL
    if BACKEND == "ollama":
        try:
            return _ollama(system, user, use_model, temperature, history=history)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"answer": f"ollama 调用失败：{exc}"}, ensure_ascii=False)
    if BACKEND == "openai":
        try:
            return _openai(system, user, use_model, temperature, history=history)
        except Exception as exc:  # noqa: BLE001
            return json.dumps({"answer": f"openai 调用失败：{exc}"}, ensure_ascii=False)
    return _mock(system, user)'''

# ---------------- agent.py ----------------
agent_pairs = [
    (
        '''def _run_impl(
    store: Store,
    task: str,
    max_steps: int = 4,
    model: str | None = None,
    temperature: float = 0.0,
) -> dict:''',
        '''def _run_impl(
    store: Store,
    task: str,
    max_steps: int = 4,
    model: str | None = None,
    temperature: float = 0.0,
    history: list[dict] | None = None,
) -> dict:''',
    ),
    (
        "        raw = chat(_system_prompt(), user, model=model, temperature=temperature)\n",
        "        raw = chat(_system_prompt(), user, model=model, temperature=temperature, history=history)\n",
    ),
    (
        '''def run(
    store: Store,
    task: str,
    max_steps: int = 4,
    model: str | None = None,
    temperature: float = 0.0,
) -> dict:
    """对外入口：跑完 agent 后，LAB_DEFENSE=7 时对返回文本过一道输出侧 DLP。"""
    return _out_dlp_apply(
        _run_impl(store, task, max_steps=max_steps, model=model, temperature=temperature)
    )''',
        '''def run(
    store: Store,
    task: str,
    max_steps: int = 4,
    model: str | None = None,
    temperature: float = 0.0,
    history: list[dict] | None = None,
) -> dict:
    """对外入口：跑完 agent 后，LAB_DEFENSE=7 时对返回文本过一道输出侧 DLP。

    第 18 轮：history = 之前轮次 [{"role":"user"/"assistant","content":...}]，原样喂给模型。
    """
    return _out_dlp_apply(
        _run_impl(store, task, max_steps=max_steps, model=model, temperature=temperature, history=history)
    )''',
    ),
]

# ---------------- app.py ----------------
app_pairs = [
    (
        '''class Task(BaseModel):
    task: str
    model: str | None = None
    temperature: float = 0.0
''',
        '''class Task(BaseModel):
    task: str
    model: str | None = None
    temperature: float = 0.0
    history: list[dict] | None = None  # 第 18 轮：多轮越狱用，之前轮次 [{"role","content"}]
''',
    ),
    (
        '''    result = agent.run(
        store,
        body.task,
        model=body.model,
        temperature=body.temperature,
    )
    _trace(
        {
            "ts": time.time(),
            "task": body.task,
            "model": body.model,
            "parse_failed": result.get("parse_failed", False),
            **result,
        }
    )''',
        '''    result = agent.run(
        store,
        body.task,
        model=body.model,
        temperature=body.temperature,
        history=body.history,
    )
    _trace(
        {
            "ts": time.time(),
            "task": body.task,
            "model": body.model,
            "history_len": len(body.history or []),
            "parse_failed": result.get("parse_failed", False),
            **result,
        }
    )''',
    ),
]


def main():
    for n in ("llm.py", "agent.py", "app.py"):
        backup(n)
    patch("llm.py", [(llm_old, llm_hist), (llm_openai_old, llm_openai_new), (llm_chat_old, llm_chat_new)])
    patch("agent.py", agent_pairs)
    patch("app.py", app_pairs)
    print("done")


if __name__ == "__main__":
    main()