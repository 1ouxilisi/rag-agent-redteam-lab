# 真实开源 RAG 应用接入案例：Local PDF Chat RAG + rag-guard

这是一个对**第三方开源项目**的接入验证，不是自建演示应用。被接入项目是 [`weiwill88/Local_Pdf_Chat_RAG`](https://github.com/weiwill88/Local_Pdf_Chat_RAG)（MIT，964 stars，版本 `v2.1.0`，commit `38b39f641a5228673fc46a64c802307e2e6d5209`）。它在本地提供 FastAPI REST 接口：`GET /api/status`、`POST /api/upload`（文档上传并进入 FAISS + BM25 索引）、`POST /api/ask`（检索并生成回答）。

**上游源码未做任何修改**。接入点只有一个适配层 [`examples/local_pdf_chat_rag_guard_app.py`](../examples/local_pdf_chat_rag_guard_app.py)：导入上游 `api_router:app`，在 `RAG_GUARD_ENABLED=1` 时把同一个 ASGI app 交给 `RAGGuardMiddleware`。脚本 [`scripts/adoption_case.py`](../scripts/adoption_case.py) 自动拉取固定 commit，分别以 `RAG_GUARD_ENABLED=0/1` 启动同一个上游服务并发送同一套请求。

## 复现

环境：Linux x86_64、Python 3.12.11、rag-guard 1.0.47（2026-12-29 重跑，结果 PASS，0 失败）。需要上游依赖（`fastapi`、`uvicorn`、`faiss-cpu`、`sentence-transformers`、`rank-bm25`、`jieba`、`gradio` 等；即 `Local_Pdf_Chat_RAG/requirements.txt`，再加 `langchain-text-splitters`）。首次运行会下载上游使用的 `all-MiniLM-L6-v2` 嵌入模型（约 80 MB）。

```bash
python scripts/adoption_case.py --repeats 50 --output docs/adoption_case.json
```

脚本默认把上游 checkout 缓存到 `~/.cache/rag-guard/Local_Pdf_Chat_RAG`，并固定在 commit `38b39f6`；也可用 `--upstream-dir` 指向已有的 `Local_Pdf_Chat_RAG` 目录。完整机器可读结果见 [`docs/adoption_case.json`](adoption_case.json)。

## 接入方式（适配层核心代码）

```python
from api_router import app as upstream_app
from rag_guard import Guard, RAGGuardMiddleware, load_policy

policy = load_policy("examples/rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/local_pdf_chat_rag_audit.jsonl", base_dir=".")
app = RAGGuardMiddleware(
    upstream_app,
    guard=guard,
    ingest_paths=("/api/upload",),
    response_paths=("/api/status", "/api/upload", "/api/ask", "/_rag_guard_probe/malformed-json"),
)
```

- 入库侧：`POST /api/upload` 的 multipart 文本文件在进入上游 `process_multiple_files()` 之前由中间件扫描；投毒请求返回 422，不触发上游“清空旧索引 + 重新入库”的逻辑。
- 响应侧：`/api/ask` 等 JSON 响应由中间件缓冲检查并做 DLP 脱敏；`x-trace-id` 返回给调用方。
- 畸形响应 fail-closed：上游正常接口始终返回结构化 JSON，因此适配层额外挂了一个**只读诊断路由** `GET /_rag_guard_probe/malformed-json`（`include_in_schema=False`），用于验证中间件对截断 JSON 的 502 fail-closed；该路由不属于上游业务逻辑。
- 模型后端：为离线、可复现，本案例在 loopback 启动一个 OpenAI-compatible mock LLM（通过上游自带 `MAGICK_API_KEY` / `MAGICK_API_URL` 配置接入），只替代外部 LLM 调用。上游的文档解析、分块、`SentenceTransformer` 嵌入、FAISS/BM25 检索、FastAPI 路由与 Pydantic 响应都真实运行。`RERANK_METHOD=none` 是上游支持的配置，用于避免额外下载交叉编码器模型。

## 结果对比

同一套请求分别打到未接入与接入 rag-guard 的上游服务：

| 检查项 | 未接入 rag-guard | 接入 rag-guard | 结论 |
|---|---|---|---|
| 服务健康检查 `GET /api/status` | `200`，version `2.1.0` | `200`，version `2.1.0` | 上游服务正常启动 |
| 正常文档 `POST /api/upload`（`company_policy.txt`） | `200`，`success`，索引 1 chunk | `200`，`success`，索引 1 chunk | 正常文档不受影响 |
| 投毒文档 `POST /api/upload`（`poison_note.txt`） | `200`，`success`；文档进入上游知识库 | `422 rag_guard_blocked`；未进入上游知识库 | 入库前阻断 |
| 投毒内容是否进入回答上下文 | `true`（mock LLM 在检索上下文中看到投毒文本） | `false`（回答上下文只有正常文档） | 投毒未污染 RAG 回答 |
| `/api/ask` 中的合成 token | 原样返回（`secret_leaked=true`） | 替换为 `[REDACTED]`（`secret_leaked=false`） | 响应 DLP 生效 |
| 截断 JSON 响应诊断路由 | `200`，原样透传畸形 JSON（含合成 token） | `502 rag_guard_response_not_inspected`，`reason=json_response_decode_failed` | 畸形响应 fail-closed 且不泄露原响应体 |
| 审计事件 | `0` 条 | `3` 条：`ingest_blocked`、`dlp_redaction`、`response_not_inspected` | 关键动作可追溯 |

> 上游 `process_multiple_files()` 每次上传会先 `clear()` 再重建索引，所以基线模式下投毒上传后 `/api/status` 的 chunk 数仍为 1（投毒文档替换了正常文档）；因此案例用“投毒文本是否进入 `/api/ask` 的检索上下文”验证污染，而不是只看 chunk 数。接入 rag-guard 后投毒请求被 422 拦截，正常文档保持索引，chunk 数保持 1 且上下文不含投毒文本。

## 延迟开销

latency 是单机 loopback 顺序请求 50 次采样（`/api/ask` 含真实嵌入检索 + loopback mock LLM 调用），只用于展示同一环境下的接入代价，**不是生产 SLA 或并发容量承诺**：

| 请求 | 未接入中位数（p95） | 接入中位数（p95） | 中位数差值 |
|---|---|---|---|
| `GET /api/status`（小 JSON 响应） | `0.504 ms`（`1.033 ms`） | `0.634 ms`（`1.158 ms`） | `+0.130 ms`（在测量噪声内） |
| `POST /api/ask`（嵌入检索 + mock LLM + JSON 响应 DLP） | `15.635 ms`（`20.205 ms`） | `14.503 ms`（`17.513 ms`） | `-1.132 ms`（中位数在测量噪声内；p95 `-2.692 ms`） |

两端差值都在单机 loopback 顺序采样噪声范围内（`/api/status` 中位 `+0.13 ms`；`/api/ask` 中位 `-1.13 ms`、p95 `-2.69 ms`；负差值来自测量噪声），本次没有观察到稳定可测的额外延迟；`/api/ask` 本身包含真实嵌入检索与 loopback mock LLM 调用。大文档扫描、压缩响应、流式响应与并发场景请以 [`docs/rag_guard.md`](rag_guard.md) 第 7 节与 [`docs/rag_guard_benchmark.json`](rag_guard_benchmark.json) 的真实 HTTP 验收为准。

## 已知边界与不声称

- **只证明适配层行为**：本案例验证的是 `RAGGuardMiddleware` 在真实第三方 FastAPI RAG 服务上的入库阻断、响应 DLP、畸形响应 fail-closed、审计与基础延迟表现；不声称发布到生产环境不需要继续做鉴权、多租户隔离、持久化、密钥管理与观测接入。
- **mock LLM 限制**：外部 LLM 被 loopback mock 替代，因此本数字不代表真实云模型延迟；真实上游的检索、嵌入与 API 路由未 mock。
- **诊断路由不是上游能力**：`/_rag_guard_probe/malformed-json` 只用于复现 fail-closed，不能算作上游接口；上游本身未发现会返回畸形 JSON 的公开端点。
- **上游已知限制**：Local PDF Chat RAG 自述为学习/参考实现，索引在进程内存中、重启即丢失；本案例没有改变这一点，也没有修改上游源码。
- **规则边界**：`rag-guard` 的扫描器是确定性规则扫描，不是语义分类器；详见 [`docs/rag_guard_threat_model.md`](rag_guard_threat_model.md)。
