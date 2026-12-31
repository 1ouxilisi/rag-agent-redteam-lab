# 集成提案：ai-chatkit + rag-guard

状态：**提案，尚未在 ai-chatkit 完整依赖环境下实测**。下面的包装只使用其公开的 FastAPI 应用和路由，不修改上游源码。

ai-chatkit 的路由前缀为 `/chat`，后端入口是 `app.main:app`：

- `POST /chat/invoke` — 非流式回答
- `POST /chat/stream` — SSE 流式回答

知识库目前是通过 Chroma 目录离线写入，没有 HTTP 上传路由；因此示例先保护响应侧（secrets/PII 脱敏、结构异常 fail-closed）和后续可能新增的上传路由。

## 包装方式

```bash
pip install git+https://github.com/1ouxilisi/rag-agent-redteam-lab
cp /path/to/rag-agent-redteam-lab/examples/rag_guard_policy.json ./rag_guard_policy.json
```

在 `backend/` 下新增 `run_with_guard.py`：

```python
from pathlib import Path

from app.main import app as upstream_app
from rag_guard import Guard, RAGGuardMiddleware, load_policy

ROOT = Path(__file__).resolve().parent
guard = Guard(
    policy=load_policy(ROOT / "rag_guard_policy.json"),
    audit_path=ROOT / "logs" / "ai_chatkit_audit.jsonl",
    base_dir=ROOT,
)

app = RAGGuardMiddleware(
    upstream_app,
    guard=guard,
    ingest_paths=(),  # 当前无上传路由；若新增上传接口，在此填入路径
    response_paths=(
        "/chat/invoke",
        "/chat/stream",
    ),
)
```

用下面的命令启动：

```bash
cd backend
uvicorn run_with_guard:app --host 127.0.0.1 --port 8000
```

## 预期覆盖范围

- `/chat/invoke` 与 `/chat/stream` 返回内容中的密钥/PII 脱敏
- SSE 跨事件拆分的密钥检测
- 响应不是合法 JSON 时 fail closed（`502`），而不是把异常内容原样透传
- `logs/ai_chatkit_audit.jsonl` 审计事件

没有声称已在 ai-chatkit 的 LangGraph + Ollama + Chroma 完整依赖栈上验证；如果要合并，下一步是补一个最小 smoke test，并确认 `/chat/invoke` 是否可能返回流式或非 JSON 形态。
