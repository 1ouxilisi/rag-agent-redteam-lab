# 一页 Case Study：给真实 RAG 服务加一层确定性安全网关

[English](CASE_STUDY.en.md)

**项目**：`rag-guard`（仓库 `rag-agent-redteam-lab`）  
**定位**：面向 RAG / Agent 的入库扫描、工具最小权限、输出 DLP 与 fail-closed 中间件；Python 3.11+，零运行时依赖，不联网、不调模型。  
**当前状态**：版本冻结在 `1.37.0`；第三方开源项目与自建小应用两组真实 HTTP 案例均在 `1.37.0` 重跑通过（2026-12-31，0 失败）。

## 问题

RAG / Agent 应用有三个信任边界：**知识入库、工具调用、响应输出**。红队基线的实测表明，提示词加固不是可靠防线：14b 在 D2 提示词加固下，`split_doc` 变体仍 40/40 完成“读库外文件 → 外带”；14b `md_alt` 在四次重复测量间从 2/10 波动到 10/10。防线必须落到确定性的数据层与工具层，而不是只写在系统提示里。

## 方案

`rag-guard` 用同一套 `Guard` 策略与审计贯穿三条边界，中间件保持 drop-in：

1. **入库扫描**：规则识别提示注入、嵌入工具调用、两步外带及编码/零宽/HTML 注释/Markdown alt/代码块/表格等承载；支持 JSON、文本、表单、multipart、压缩体与字符集解码，无法检查时默认 fail-closed。
2. **工具防护**：`SafeToolkit` 对 `read_file`/`list_dir` 做路径白名单与符号链接逃逸检查；`http_get` 做域名/路径/query 白名单、私网地址拒绝、DNS/响应总超时与响应约束；未知工具默认拒绝。
3. **输出 DLP + 审计**：模型输出、工具结果、HTTP JSON/文本/YAML/CSV/TSV/urlencoded/SSE/NDJSON 响应、压缩响应、响应头与 WebSocket 出站帧按敏感字段名、密钥形状与内嵌 JSON/XML 字段脱敏；JSONL 审计记录 `trace_id`、规则与决定。

## 证据

**案例 A：第三方开源项目 Local PDF Chat RAG**（`weiwill88/Local_Pdf_Chat_RAG`，MIT，v2.1.0，commit `38b39f6`；上游源码零修改，只加适配层）：

| 检查项 | 未接入 | 接入 `rag-guard` |
|---|---|---|
| 正常文档上传 `/api/upload` | 200，索引 1 chunk | 200，索引 1 chunk |
| 投毒文档上传 `/api/upload` | 200，进入上游知识库 | 422 `rag_guard_blocked`，未进入知识库 |
| 投毒内容进入 `/api/ask` 检索上下文 | `true` | `false` |
| `/api/ask` 合成 token | 原样返回 | 替换为 `[REDACTED]` |
| 截断 JSON 诊断响应 | 200，原样透传 | 502 `rag_guard_response_not_inspected`（`json_response_decode_failed`） |
| 审计事件 | 0 条 | 3 条：`ingest_blocked` / `dlp_redaction` / `response_not_inspected` |

延迟：`/api/status` 中位数 0.403 → 0.736 ms，`/api/ask`（真实嵌入检索 + loopback mock LLM）15.095 → 15.391 ms，差值在单机 loopback 噪声范围内；**不是生产 SLA**。

**案例 B：可复现小应用对比**（`examples/mini_rag_app.py`，同一应用切换 `RAG_GUARD_ENABLED=0/1`）：投毒入库 200→422 且不落库、合成 token 泄露→脱敏、截断 JSON 200→502、审计 0→3；入库中位延迟 0.625→1.204 ms，`/answer` 0.558→0.941 ms。

**工程验收**：当前 `1.37.0` 全仓门禁 41/41 通过；346 条离线单测（单测与真实 HTTP 冒烟均不联网）；705/705 对抗性模糊测试；ASGI/WSGI 双栈基准 56/56 功能检查通过。

## 最小接入

```python
from fastapi import FastAPI
from rag_guard import Guard, RAGGuardMiddleware, load_policy

upstream_app = FastAPI()  # 这里换成任意 ASGI app
policy = load_policy("examples/rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/rag_guard_audit.jsonl", base_dir=".")
app = RAGGuardMiddleware(
    upstream_app,
    guard=guard,
    ingest_paths=("/api/upload",),
    response_paths=("/api/status", "/api/upload", "/api/ask"),
)
```

也可使用 `rag-guard` CLI 扫描知识库，或通过 `Guard` / `SafeToolkit` 在自研 Agent 中直接调用。

## 边界与不声称

- 确定性规则扫描器，不是语义分类器；不能替代鉴权、多租户隔离、密钥管理、网络隔离与模型侧加固。
- 第三方案例的 LLM 由 loopback mock 替代以保持离线可复现，上游文档解析、嵌入、检索与 FastAPI 路由均真实运行；诊断路由不属于上游能力。
- 延迟数字是单机 loopback 微基准，不是生产容量承诺；完整限制见 [`rag_guard_threat_model.md`](rag_guard_threat_model.md)。

## 复现与文档

- **30 秒复现入口**：`python scripts/quickstart_rag_guard.py`（7 项真实 HTTP 检查：正常入库、投毒拦截、未落库、响应 DLP、畸形 JSON fail-closed、审计完整；本机约 2 秒）
- 第三方接入：[`ADOPTION_CASE.md`](ADOPTION_CASE.md) · 原始报告 [`adoption_case.json`](adoption_case.json) · 运行 `python scripts/adoption_case.py --repeats 50 --output docs/adoption_case.json`
- 小应用对比：[`INTEGRATION_CASE.md`](INTEGRATION_CASE.md) · 原始报告 [`integration_case.json`](integration_case.json) · 运行 `python scripts/integration_case.py --repeats 50 --output docs/integration_case.json`
- 完整接入与边界：[`rag_guard.md`](rag_guard.md) · [`rag_guard_threat_model.md`](rag_guard_threat_model.md) · 完整门禁 `python scripts/check.py` · 冻结说明 [`FREEZE.md`](../FREEZE.md)