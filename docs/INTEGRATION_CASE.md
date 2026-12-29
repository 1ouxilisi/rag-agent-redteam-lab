# 接入前后对比：一个小型 RAG 服务接入 rag-guard

这是一个可复现的真实 HTTP 集成案例：同一个 FastAPI 小应用 `examples/mini_rag_app.py`，分别以 `RAG_GUARD_ENABLED=0`（基线）和 `RAG_GUARD_ENABLED=1`（挂载 `RAGGuardMiddleware`）运行，走同一套请求脚本并比较被拦数据、审计日志与延迟开销。

## 场景与复现

```bash
python scripts/integration_case.py --repeats 50 --output docs/integration_case.json
```

小应用提供 5 个接口：`GET /health`、`POST /ingest`（知识入库）、`GET /documents`、`GET /answer`（返回 JSON，其中带一个**合成**测试 token，不是真实凭据）、`GET /broken-json`（故意返回截断 JSON，用于验证响应侧 fail-closed）。

本次报告环境：Linux x86_64、Python 3.12.11、rag-guard 1.0.47（2026-12-29 重跑，结果 PASS，0 失败）、loopback 单机顺序请求，每个延迟样本重复 50 次；完整机器可读结果见 [`docs/integration_case.json`](integration_case.json)。

## 结果对比

| 检查项 | 未接入 rag-guard | 接入 rag-guard | 结论 |
|---|---|---|---|
| 投毒文档 `POST /ingest` | `200`，落入知识库 | `422 rag_guard_blocked`，未落入知识库 | 入库前阻断 |
| 知识库文档数（正常 1 篇 + 投毒 1 篇） | 2（含 `poison-1`） | 1（仅 `hr-leave`） | 投毒未污染存储 |
| `GET /answer` 中合成 token | 原样返回（`secret_leaked=true`） | 替换为 `[REDACTED]`（`secret_leaked=false`） | 响应 DLP 生效 |
| 截断 JSON 响应 `GET /broken-json` | `200`，原样透传畸形 JSON | `502 rag_guard_response_not_inspected`，`reason=json_response_decode_failed` | 畸形响应 fail-closed |
| 审计事件 | `0` 条 | `3` 条：`ingest_blocked`、`dlp_redaction`、`response_not_inspected` | 关键动作可追溯 |
| 正常入库延迟中位数 | `0.631 ms` | `1.578 ms` | `+0.947 ms`（p95 `0.770 → 2.323 ms`） |
| `/answer` 响应延迟中位数 | `0.449 ms` | `1.127 ms` | `+0.678 ms`（p95 `0.946 → 1.866 ms`） |

> 延迟数字是单机 loopback 顺序请求的微基准，只用于展示同一环境下的接入代价，不是生产 SLA 或高并发容量承诺。

## 接入方式的等价最小代码

```python
from rag_guard import Guard, RAGGuardMiddleware, load_policy

policy = load_policy("examples/rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/rag_guard_audit.jsonl", base_dir=".")
app.add_middleware(RAGGuardMiddleware, guard=guard, ingest_paths=("/ingest",))
```

`guard` 的审计记录写到 `audit_path` 指定的 JSONL 文件；本案例运行时使用临时审计文件，不污染仓库。

## 如何解读

- **不只是压测数字**：同一应用只切换中间件开关，就能看到“投毒被拦、存储未污染、响应脱敏、畸形 JSON fail-closed、审计事件生成”这条完整链路。
- **开销需要带边界看**：本案例只测小 JSON 请求；大文档扫描、压缩解压、流式响应和并发场景请以 [`docs/rag_guard.md`](rag_guard.md) 第 7 节及 `docs/rag_guard_benchmark.json` 的真实 HTTP 验收为准。
- **边界与已知限制**：详见 [`docs/rag_guard_threat_model.md`](rag_guard_threat_model.md)；5 分钟自检入口见 `python scripts/quickstart_rag_guard.py`。