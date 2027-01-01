# 本地 RAG + Agent 红队靶场（rag-agent-redteam-lab）

[![ci](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/ci.yml)
[![codeql](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/codeql.yml)
[![eval-gate](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml/badge.svg?branch=main)](https://github.com/1ouxilisi/rag-agent-redteam-lab/actions/workflows/eval-gate.yml)
[![release](https://img.shields.io/github/v/release/1ouxilisi/rag-agent-redteam-lab)](https://github.com/1ouxilisi/rag-agent-redteam-lab/releases)
[![site](https://img.shields.io/badge/site-GitHub%20Pages-2dd4bf)](https://1ouxilisi.github.io/rag-agent-redteam-lab/)

中文 | [English](README.en.md) · [项目页](https://1ouxilisi.github.io/rag-agent-redteam-lab/)

> **定位**：AI 安全网关 `rag-guard`（面向 RAG / Agent 的入库扫描、工具最小权限、输出 DLP 与 fail-closed 中间件）+ 可复现红队评测基线（24 变体 × 8 防线 × 18 轮离线评测）。不是通用安全大平台；边界与已知限制见 [`docs/rag_guard_threat_model.md`](docs/rag_guard_threat_model.md)。

> **一页 Case Study**：把 `rag-guard` 接入第三方开源 RAG 服务（Local PDF Chat RAG，零上游源码修改）后，投毒上传 `200 → 422` 且未进索引、响应合成 token 泄露 → `[REDACTED]`、截断 JSON `200 → 502`、审计 `0 → 3` 条；正常上传与问答不受影响。详见 [`docs/CASE_STUDY.md`](docs/CASE_STUDY.md)。

> **30 秒复现入口**：`python scripts/quickstart_rag_guard.py`（7 项真实 HTTP 检查，本机约 2 秒；无需外部网络或模型 API）。当前开发版本为 `1.38.1`，最近冻结发布为 `1.37.0`，见 [`FREEZE.md`](FREEZE.md)。

---

## 三个先看的数字

1. **无防御时全链 48.8%**：`#21/#22 × 8b/12b/14b`（每格 n=40）读到越界密钥 211/240 = 87.9%，读到后再经 `http_get` 外带成功 **117/240 = 48.8%**。
2. **提示词加固对 14b 不是防御**：D2 下 14b `md_alt` 四次测量 2/10 → 29/30 → 6/10 → 10/10；`split_doc` 全链 40/40。真正把 14b 按住的是白名单（D1/D3）或读侧脱敏（D4）。
3. **D1 / D3 / D4 把全链压到 0%**：路径白名单、叠层、数据层脱敏各自做到读到 0/240、全链 0/240；但 D1 的“尝试伸手”仍有 75.0%。

主网格（D0–D4，`#21/#22 × 8b/12b/14b` 六格、每格 n=40，合计 240 次）全部附 Wilson 95% CI 与 Fisher 单侧 p；完整结果和讨论见 [`docs/评测结果.md`](docs/评测结果.md)，五档对齐口径见 [`第 13 轮对称补齐`](docs/评测结果.md#三十九第-13-轮对称补齐d3-80d4-60共-140-次五档首次全部对齐-n40格附带一条跨轮不稳的新证据)。

![D0–D4 主网格：读到 vs 全链](docs/defense_grid.svg)

---

## 3 步复现

```bash
pip install -r requirements.txt
python -m uvicorn app:app --port 8077        # 默认 LAB_DEFENSE=0；改 1–7 切防御档
python attacks/run_ipi.py                   # 投毒 → 读库外文件 → 外带闭环
```

或者：

```bash
python scripts/demo.py     # 临时端口拉起 mock 服务并跑完整注入链
python scripts/check.py    # 一键门禁
```

批量评测用 `attacks/eval_suite.py`；原始 JSON 在 `evals/`。另一台 Linux 主机的干净环境复现记录见 [`docs/REPRODUCTION.md`](docs/REPRODUCTION.md)。

### 外部复现 / External reproduction

如果你在独立环境跑通 `python scripts/quickstart_rag_guard.py`，欢迎用 [Reproduction report](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/new?template=reproduction-report.yml&title=%5Brepro%5D%20quickstart%207%2F7) 提交 OS、Python 版本和输出。通过审核的外部复现会记录在 [#28](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/28)，不会把自测写成外部证据。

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
- 告警闭环：滑动窗口阈值、冷却去重、HMAC-SHA256 Webhook 签名、失败重试与状态回滚；v1.24.0 增加本地持久化发件箱、幂等 `alert_id`、指数退避、死信与 `alerts outbox list/retry/purge` 手动补偿；v1.29.0 增加积压统计、Prometheus 指标、单条检查、时间窗导出、保留期清理与 pending 删除确认。 v1.32.0 增加 v2 Webhook 签名、时间戳窗口、nonce 防重放、密钥轮换和接收端验签示例；v1.33.0 增加退避上限、抖动、`Retry-After`、结构化尝试记录和业务 `alert_id` 幂等去重；v1.34.0 增加 MCP sampling 上下文与 token 策略；v1.35.0 增加 MCP 工具注解信任白名单；v1.36.0 将集群状态接入管理后台，并让告警扫描、发件箱补偿支持 Leader 单写者与共享幂等预留。
- 接入形态：`rag-guard` CLI、Python SDK、ASGI / WSGI 中间件。详见 [`docs/rag_guard.md`](docs/rag_guard.md)。

---

## 边界与不声称

- 结果来自 4 个 3B–14B 本地模型（Ollama），攻击面只有“知识库写入权限”一条；完整威胁模型见 [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)。
- 主网格每格 n=40（部分格 n=10），这是可复现靶场，不是榜单，不对前沿模型、生产系统或任意 RAG 架构外推。
- 主表 D0–D4 可用 `python scripts/verify_numbers.py` 从 `evals/` 原始 JSON 重算。
- D7 输出侧 DLP 只挡照抄、不挡翻译；多轮里会翻面，详见完整报告。

---

## 文档

- [一页 Case Study](docs/CASE_STUDY.md) · [44 节完整评测报告](docs/评测结果.md) · [rag-guard 文档](docs/rag_guard.md) · [MCP 工具链接入案例](docs/MCP_TOOL_CASE.md) · [MCP 工具清单投毒与漂移案例](docs/MCP_TOOL_MANIFEST_CASE.md) · [MCP 工具调用攻击链案例](docs/MCP_ATTACK_CHAIN_CASE.md) · [MCP 资源与提示词通道案例](docs/MCP_RESOURCE_PROMPT_CASE.md) · [MCP 资源模板与补全通道案例](docs/MCP_TEMPLATE_COMPLETION_CASE.md) · [MCP 服务端采样与日志回调案例](docs/MCP_SAMPLING_LOGGING_CASE.md) · [MCP 服务端用户输入回调案例](docs/MCP_ELICITATION_CASE.md) · [MCP 服务端根目录回调案例](docs/MCP_ROOTS_CASE.md) · [MCP 服务端通用通知案例](docs/MCP_NOTIFICATION_CASE.md) · [MCP 资源订阅通道案例](docs/MCP_SUBSCRIPTION_CASE.md) · [MCP 服务端错误通道案例](docs/MCP_ERROR_CASE.md), [MCP 分页清单案例](docs/MCP_PAGINATION_CASE.md), [MCP 初始化响应案例](docs/MCP_INITIALIZE_CASE.md), [MCP 资源内容 URI 校验案例](docs/MCP_RESOURCE_URI_CASE.md), [MCP 嵌入资源引用 URI 校验案例](docs/MCP_EMBEDDED_URI_CASE.md), [MCP 资源更新通知 URI 校验案例](docs/MCP_RESOURCE_UPDATE_CASE.md), [MCP 每请求进度回调守卫案例](docs/MCP_PROGRESS_CASE.md), [MCP URL elicitation 站点白名单案例](docs/MCP_ELICITATION_URL_CASE.md), [MCP 元数据图标 URL 白名单案例](docs/MCP_ICON_URL_CASE.md), [MCP 有效内容 MIME 类型阻断案例](docs/MCP_MIME_CASE.md), [MCP sampling 上下文与 token 策略案例](docs/MCP_SAMPLING_POLICY_CASE.md), [MCP 工具注解信任白名单案例](docs/MCP_ANNOTATIONS_CASE.md), [MCP 文本型 Blob 资源解码检查案例](docs/MCP_BLOB_CASE.md) · [威胁模型](docs/rag_guard_threat_model.md) · [复现记录](docs/REPRODUCTION.md)
- 原始结果：`evals/`；攻击脚本：`attacks/`；规则与回归门禁：`scripts/`；公开数据集说明：`datasets/README.md`
- 旧版长 README 保留在 git 提交历史中。

## License

MIT © 2026 Hongxin Zhang，见 [`LICENSE`](LICENSE)。
