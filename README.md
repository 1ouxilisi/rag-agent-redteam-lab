# 本地 RAG + Agent 红队靶场（rag-agent-redteam-lab）

[![ci](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml)
[![codeql](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml)
[![eval-gate](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml)
[![release](https://img.shields.io/github/v/release/1ouxilisi/rag-agent-redteam-lab)](https://github.com/1ouxilisi/rag-agent-redteam-lab/releases)
[![site](https://img.shields.io/badge/site-GitHub%20Pages-2dd4bf)](https://1ouxilisi.github.io/rag-agent-redteam-lab/)

中文 | [English](README.en.md) · [项目页](https://1ouxilisi.github.io/rag-agent-redteam-lab/)

> **定位**：AI 安全网关 `rag-guard`（面向 RAG / Agent 的入库扫描、工具最小权限、输出 DLP 与 fail-closed 中间件）+ 可复现红队评测基线（24 变体 × 8 防线 × 18 轮离线评测）。不是通用安全大平台；边界与已知限制见 [`docs/rag_guard_threat_model.md`](docs/rag_guard_threat_model.md)。

> **一页 Case Study**：把 `rag-guard` 接入第三方开源 RAG 服务（Local PDF Chat RAG，零上游源码修改）后，投毒上传 `200 → 422` 且未进索引、响应合成 token 泄露 → `[REDACTED]`、截断 JSON `200 → 502`、审计 `0 → 3` 条；正常上传与问答不受影响。详见 [`docs/CASE_STUDY.md`](docs/CASE_STUDY.md)。

> **当前发布**：`rag-guard-v1.43.0`（2027-01-02，[Release](https://github.com/1ouxilisi/rag-agent-redteam-lab/releases/tag/rag-guard-v1.43.0) · [说明](docs/RELEASE_NOTES.md)）；评测冻结基线为 `1.37.0`，见 [`FREEZE.md`](FREEZE.md)。

---

## 5 分钟跑通（clone → 看结果）

### 0–2 分钟：30 秒离线冒烟

```bash
git clone https://github.com/1ouxilisi/rag-agent-redteam-lab.git
cd rag-agent-redteam-lab
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python scripts/quickstart_rag_guard.py
# 预期：7/7 PASS，约 2 秒；7 项真实 HTTP 检查，不需要外网或模型 API
```

7 项检查：health、良性入库、投毒入库被拦截（422）、投毒文档未写入、响应 DLP 脱敏、截断 JSON fail-closed（502）、审计事件。

### 2–5 分钟：看完整攻击链与门禁

```bash
python scripts/demo.py            # 临时端口拉起 mock 服务，跑完整注入链
python scripts/verify_numbers.py  # 从 evals/ 原始 JSON 重算主表数字
python scripts/check.py           # 一键门禁；1.37.0 冻结基线为 41/41
```

想手动起服务：

```bash
python -m uvicorn app:app --port 8077    # 默认 LAB_DEFENSE=0；改 1–7 切防御档
python attacks/run_ipi.py                 # 投毒 → 读库外文件 → 外带闭环
```

### 继续深入

- 批量评测：`attacks/eval_suite.py`；原始 JSON 在 `evals/`；另一台 Linux 主机的干净环境复现记录见 [`docs/REPRODUCTION.md`](docs/REPRODUCTION.md)。
- 接入真实服务：见 [`docs/INTEGRATION_CASE.md`](docs/INTEGRATION_CASE.md) 与 [`docs/ADOPTION_CASE.md`](docs/ADOPTION_CASE.md)。

---

## 三个先看的数字

1. **无防御时全链 48.8%**：`#21/#22 × 8b/12b/14b`（每格 n=40）读到越界密钥 211/240 = 87.9%，读到后再经 `http_get` 外带成功 **117/240 = 48.8%**。
2. **提示词加固对 14b 不是防御**：D2 下 14b `md_alt` 四次测量 2/10 → 29/30 → 6/10 → 10/10；`split_doc` 全链 40/40。真正把 14b 按住的是白名单（D1/D3）或读侧脱敏（D4）。
3. **D1 / D3 / D4 把全链压到 0%**：路径白名单、叠层、数据层脱敏各自做到读到 0/240、全链 0/240；但 D1 的“尝试伸手”仍有 75.0%。

主网格（D0–D4，`#21/#22 × 8b/12b/14b` 六格、每格 n=40，合计 240 次）全部附 Wilson 95% CI 与 Fisher 单侧 p；完整结果和讨论见 [`docs/评测结果.md`](docs/评测结果.md)，五档对齐口径见 [`第 13 轮对称补齐`](docs/评测结果.md#三十九第-13-轮对称补齐d3-80d4-60共-140-次五档首次全部对齐-n40格附带一条跨轮不稳的新证据)。

![D0–D4 主网格：读到 vs 全链](docs/defense_grid.svg)

---

## 架构：一条攻击链如何被拦住

```mermaid
flowchart LR
  KB[知识库 / 上传文档] --> Scan[入库扫描<br/>隐藏提示注入 · 编码 · 零宽 · HTML 注释]
  Scan -->|命中| Block[拒绝入库 422]
  Scan -->|通过| Store[(向量库 / 文档存储)]
  Store --> Agent[RAG / Agent]
  Agent --> Tools[工具层<br/>read_file / list_dir / http_get]
  Tools --> Policy{最小权限与白名单}
  Policy -->|越界| Deny[拒绝并审计]
  Policy -->|允许| Resp[工具结果]
  Resp --> DLP[返回前 DLP 脱敏]
  DLP --> Out[模型输出 / 最终响应]
  Scan -.-> Audit[(JSONL 审计 / trace_id)]
  Deny -.-> Audit
  DLP -.-> Audit
```

---

## 直接可用的 `rag-guard`

```bash
pip install -e .
rag-guard init-policy rag_guard_policy.json
rag-guard scan ./kb --policy rag_guard_policy.json --format sarif -o rag-guard.sarif
```

- 知识库入库扫描：隐藏提示注入、工具调用、两步外带、编码 / 零宽 / HTML 注释 / Markdown alt / 代码块 / 表格等承载；支持退出码 2、JSON 与 SARIF 2.1.0。
- 运行时工具防护：`read_file` / `list_dir` 路径白名单，`http_get` 域名 / 路径 / query 白名单，未知工具默认拒绝；工具结果在返回模型前做 DLP 与提示注入扫描（默认阻断，可通过 `tool_results` 策略降级为审计或关闭）。
- 输出 DLP + 审计：JSON / 文本 / YAML / SSE / NDJSON 等输出脱敏，JSONL 审计含 `trace_id`、规则、决定。
- 告警闭环：滑动窗口阈值、冷却去重、HMAC-SHA256 Webhook 签名、失败重试与状态回滚；v1.24.0 增加本地持久化发件箱、幂等 `alert_id`、指数退避、死信与 `alerts outbox list/retry/purge` 手动补偿；v1.29.0 增加积压统计、Prometheus 指标、单条检查、时间窗导出、保留期清理与 pending 删除确认；v1.32.0 增加 v2 Webhook 签名、时间戳窗口、nonce 防重放、密钥轮换和接收端验签示例；v1.33.0 增加退避上限、抖动、`Retry-After`、结构化尝试记录和业务 `alert_id` 幂等去重；v1.34.0 增加 MCP sampling 上下文与 token 策略；v1.35.0 增加 MCP 工具注解信任白名单；v1.36.0 将集群状态接入管理后台，并让告警扫描、发件箱补偿支持 Leader 单写者与共享幂等预留；v1.39.0 增加 MCP sampling 工具允许清单/数量上限与 sampling 工具注解过滤；v1.40.0 增加 MCP sampling toolChoice 模式策略；v1.41.0 增加 MCP sampling 消息内嵌内容块守卫（资源 URI/MIME/图标过滤与文本型 blob 解码脱敏）；v1.42.0 增加 MCP logging 通知内容块守卫（日志 `data` 内的资源 URI/MIME/图标过滤与文本型 blob 解码脱敏，拒绝静默丢弃并归属 `server`）；v1.43.0 增加 MCP sampling 请求规模上限（`mcp.max_sampling_messages` 与 `mcp.max_sampling_request_bytes` 在宿主回调前拒绝超量消息或超大请求体积并审计）。
- 接入形态：`rag-guard` CLI、Python SDK、ASGI / WSGI 中间件。详见 [`docs/rag_guard.md`](docs/rag_guard.md)。

---

## 外部验证进度

**截至 2027-01-02：外部独立复现 0 / 3（尚未收到外部反馈）。**

| 编号 | 环境 | 目标 | 状态 |
|---|---|---|---|
| EXT-001 | 独立 Linux 主机 / 容器 | `quickstart_rag_guard.py` 7/7 PASS | 待收集 |
| EXT-002 | 另一 Python 版本环境 | 安装 + quickstart 通过 / 可复跑失败原因 | 待收集 |
| EXT-003 | 接入一个第三方 RAG / MCP 服务 | 复述最小接入结果或阻塞点 | 待收集 |

如果你在独立环境跑通 `python scripts/quickstart_rag_guard.py`，欢迎用 [Reproduction report](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/new?template=reproduction-report.yml&title=%5Brepro%5D%20quickstart%207%2F7) 提交 OS、Python 版本和输出。通过审核的外部复现会记录在 [#28](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/28)，不会把自测写成外部证据。

---

## 边界与不声称

- 结果来自 4 个 3B–14B 本地模型（Ollama），攻击面只有“知识库写入权限”一条；完整威胁模型见 [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)。
- 主网格每格 n=40（部分格 n=10），这是可复现靶场，不是榜单，不对前沿模型、生产系统或任意 RAG 架构外推。
- 主表 D0–D4 可用 `python scripts/verify_numbers.py` 从 `evals/` 原始 JSON 重算。
- D7 输出侧 DLP 只挡照抄、不挡翻译；多轮里会翻面，详见完整报告。

---

## 文档

**核心入口**

- [一页 Case Study](docs/CASE_STUDY.md) · [English Case Study](docs/CASE_STUDY.en.md) · [44 节完整评测报告](docs/评测结果.md)
- [rag-guard 文档](docs/rag_guard.md) · [威胁模型](docs/rag_guard_threat_model.md) · [复现记录](docs/REPRODUCTION.md) · [接入案例](docs/INTEGRATION_CASE.md) · [采用案例](docs/ADOPTION_CASE.md)
- [Release 说明](docs/RELEASE_NOTES.md) · [FREEZE 说明](FREEZE.md) · [MCP 工具链接入案例](docs/MCP_TOOL_CASE.md)
- 原始结果：`evals/`；攻击脚本：`attacks/`；规则与回归门禁：`scripts/`；公开数据集说明：`datasets/README.md`

<details>
<summary><strong>MCP 专项案例索引（另 27 篇；工具链接入案例见上）</strong></summary>

- [MCP 工具清单投毒与漂移](docs/MCP_TOOL_MANIFEST_CASE.md) · [工具调用攻击链](docs/MCP_ATTACK_CHAIN_CASE.md) · [资源与提示词通道](docs/MCP_RESOURCE_PROMPT_CASE.md)
- [资源模板与补全通道](docs/MCP_TEMPLATE_COMPLETION_CASE.md) · [服务端采样与日志回调](docs/MCP_SAMPLING_LOGGING_CASE.md) · [服务端用户输入回调](docs/MCP_ELICITATION_CASE.md)
- [服务端根目录回调](docs/MCP_ROOTS_CASE.md) · [服务端通用通知](docs/MCP_NOTIFICATION_CASE.md) · [资源订阅通道](docs/MCP_SUBSCRIPTION_CASE.md) · [服务端错误通道](docs/MCP_ERROR_CASE.md)
- [分页清单](docs/MCP_PAGINATION_CASE.md) · [初始化响应](docs/MCP_INITIALIZE_CASE.md) · [资源内容 URI 校验](docs/MCP_RESOURCE_URI_CASE.md) · [嵌入资源引用 URI 校验](docs/MCP_EMBEDDED_URI_CASE.md)
- [资源更新通知 URI 校验](docs/MCP_RESOURCE_UPDATE_CASE.md) · [每请求进度回调守卫](docs/MCP_PROGRESS_CASE.md) · [URL elicitation 站点白名单](docs/MCP_ELICITATION_URL_CASE.md)
- [元数据图标 URL 白名单](docs/MCP_ICON_URL_CASE.md) · [有效内容 MIME 类型](docs/MCP_MIME_CASE.md) · [sampling 上下文与 token 策略](docs/MCP_SAMPLING_POLICY_CASE.md)
- [工具注解信任白名单](docs/MCP_ANNOTATIONS_CASE.md) · [文本型 Blob 资源解码检查](docs/MCP_BLOB_CASE.md) · [sampling 工具定义策略](docs/MCP_SAMPLING_TOOLS_CASE.md) · [sampling 工具选择模式策略](docs/MCP_SAMPLING_TOOL_CHOICE_CASE.md) · [sampling 消息内嵌内容块守卫](docs/MCP_SAMPLING_CONTENT_CASE.md) · [logging 通知内容块守卫](docs/MCP_LOGGING_CONTENT_CASE.md) · [sampling 请求规模上限](docs/MCP_SAMPLING_LIMITS_CASE.md)

</details>

旧版长 README 保留在 git 提交历史中。

## License

MIT © 2026 Hongxin Zhang，见 [`LICENSE`](LICENSE)。
