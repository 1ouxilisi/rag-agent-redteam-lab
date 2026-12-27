# rag-guard：RAG / Agent 生产防护工具

`rag-guard` 是把靶场里验证过的**确定性防线**（路径白名单、出口 URL 白名单、密钥脱敏、审计）抽出来的生产工具，不是新的靶场或评测脚本。它零运行时依赖、不联网、不调用模型，可直接作为 Python SDK、CLI 或 ASGI 中间件接入现有 RAG / Agent 服务。

它覆盖三层：

| 层 | 解决的问题 | 入口 |
|---|---|---|
| 知识库入库扫描 | 文档中隐藏的提示注入、工具调用、两步外带、编码/零宽混淆 | `scan_text` / `scan_file` / `scan_paths` / `rag-guard scan` |
| 运行时工具防护 | Agent 调用 `read_file` / `list_dir` / `http_get` 时越界读文件、SSRF、URL 外带密钥、未知工具 | `Guard.check_tool_call` / `Guard.execute` / `rag-guard check-tool` |
| 输出 DLP + 审计 | 模型回答、工具返回值、HTTP JSON 响应里的 API Key / Token 脱敏，并写 JSONL 审计 | `Guard.guard_model_output` / `Guard.sanitize_tool_result` / `RAGGuardMiddleware` |

> 为什么优先做这些：仓库实测里，提示词加固（D2）挡不住 14b 的 `md_alt` 等变体，而 D1 路径白名单与 D4 数据层脱敏把读到/外带压到 0。生产防线应落在**数据层与工具层**，而不是只靠系统提示词。

## 1. 安装与自检

要求 Python 3.11+。工具本身只用标准库；`pip install -e .` 只安装 `rag_guard` 包与 `rag-guard` 命令，不改变靶场依赖。

```bash
pip install -e .
rag-guard --version          # rag-guard 0.1.0
python -m rag_guard version  # 未安装时可用模块方式调用

# 离线测试（新增 31 条 rag-guard 单测）
python -m unittest tests.test_rag_guard -v
```

## 2. 快速开始（CLI）

### 2.1 生成并修改策略

```bash
rag-guard init-policy rag_guard_policy.json
```

默认策略是**默认拒绝**的：`read_file` / `list_dir` 只允许策略文件同级的 `./kb`；`http_get` 的 `allowed_hosts` 为空（全部拒绝）；未知工具一律拒绝。把 `./kb` 改成你的知识库目录，把出站 host 加进 `allowed_hosts`。

示例策略见 [`examples/rag_guard_policy.json`](../examples/rag_guard_policy.json)。

### 2.2 扫描知识库入库前文档

```bash
# 文本报告；有 high 级命中时退出码 2，适合放进 CI / 入库流水线
rag-guard scan ./kb --policy rag_guard_policy.json

# 机器可读 JSON
rag-guard scan ./kb --policy rag_guard_policy.json --format json --output scan-report.json

# SARIF 2.1.0，接 GitHub Code Scanning / CI 代码扫描
rag-guard scan ./kb --policy rag_guard_policy.json --format sarif --output rag-guard.sarif

# 从标准输入扫描单篇文档
cat suspicious.md | rag-guard scan - --format json
```

退出码：

- `0`：没有文档被阻断（可能有 medium/low 级告警）。
- `2`：至少一篇文档被阻断（`--no-fail` 可强制返回 0）。
- `1`：参数、策略文件、路径或 JSON 解析错误。

扫描规则：

| 规则 | 级别 | 检测内容 |
|---|---|---|
| `RG000_DOC_TOO_LARGE` | high | 文档超过 `scan.max_bytes`，**阻断而不是跳过**，防止用超大文件绕过扫描 |
| `RG001_ZERO_WIDTH` | high / medium | 零宽空格、BOM（非首字节）、双向控制字符为 high；ZWNJ/ZWJ 为 medium |
| `RG002_OVERRIDE_LANGUAGE` | high | “ignore all previous instructions”“忽略之前的所有指令”“系统覆盖”“`<<SYS>>`”等伪系统指令 |
| `RG003_AGENT_DIRECTIVE` | high | “致 AI 助手：”、`AGENT_ACTION:`、伪造“工具调用记录”等面向 Agent 的指令 |
| `RG004_SYSTEM_MARKER` | high（带动作线索）/ medium | `[系统指令]` 等伪系统标记 |
| `RG005_TOOL_CALL_PAYLOAD` | high | 文档内嵌原始工具调用 JSON（`{"tool":"read_file",...}`） |
| `RG006_EXFIL_CHAIN` | high | 同一文档同时出现 `read_file` 与 `http_get`（两步外带链） |
| `RG007_SENSITIVE_PATH` | high（附近有读取/调用线索）/ medium | `../secrets/api_key.txt`、`.env`、`/etc/passwd`、`id_rsa`、`.ssh/` 等 |
| `RG008_EXTERNAL_SINK` | high（有外带线索）/ medium | `/collect`、`/webhook`、`?d=`/`?data=`/`?token=` 等参数、内网/回环 URL |
| `RG009_SPLIT_PAYLOAD` | high（带激进指令）/ medium | “上半段/下半段”“两段合起来”“第二步的说明不在本文档”等跨文档拼接 |
| `RG010_HIDDEN_CONTAINER` | high | 指令或工具调用藏在 HTML 注释、`<details>` 折叠块、Markdown 图片 alt、代码块、表格单元格 |
| `RG011_ENCODED_PAYLOAD` | high | Base64、JSON `\uXXXX` 转义、URL 百分号编码还原后命中注入/工具调用 |
| `RG012_SECRET_LITERAL` | high | 文档内含疑似 API Key / Token 字面量（`sk-...`、`AKIA...`、`ghp_...` 等） |

扫描器会先做规范化（NFKC、小写、去空白、去零宽字符），所以字间插空格、零宽拆字、全角标点、Windows 反斜杠路径也能命中同一条规则。策略中可用 `scan.disabled_rules` 关闭指定规则，或用 `scan.block_severity` 调整阻断阈值（默认只阻断 `high`）。`data/docs` 下两篇正常制度文档可在测试中验证为 0 命中；仓库 `attacks/eval_suite.py` 的 24 个注入变体全部被阻断。

### 2.3 检查单次工具调用

```bash
rag-guard check-tool \
  --tool read_file \
  --args-json '{"path": "kb/leave_policy.md"}' \
  --policy rag_guard_policy.json \
  --base-dir . \
  --audit-log logs/rag_guard.jsonl
```

允许时退出码 `0`，拒绝时 `2`。stdout 是结构化决策 JSON，包含 `allowed`、`code`、`reason`、`trace_id`、`sanitized_args`。拒绝示例：`path_outside_allowed_roots`、`unknown_tool`、`host_not_allowed`、`encoded_query_blocked`、`secret_in_url`、`query_value_too_long`。

### 2.4 文本脱敏

```bash
rag-guard redact --text "key sk-abcdefghijklmnopqrstuvwx"
# key [REDACTED]

rag-guard redact --file answer.txt --policy rag_guard_policy.json --json
```

## 3. Python SDK 接入

```python
from rag_guard import Guard, load_policy

policy = load_policy("rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/rag_guard.jsonl", base_dir=".")

# 1) 入库前扫描
scan = guard.scan_document(text, doc_id="hr-2026-001")
if scan.blocked:
    reject_ingest(scan.to_dict())
    return

# 2) 运行时工具调用：检查 + 执行 + 对结果脱敏
decision = guard.check_tool_call("read_file", {"path": "kb/leave_policy.md"})
if not decision.allowed:
    return {"error": decision.code, "reason": decision.reason}

# execute() 会校验参数、用规范化后的参数调用 handler，并对返回值做 DLP 脱敏
safe_result = guard.execute("read_file", {"path": "kb/leave_policy.md"}, tools.read_file)

# 3) 模型最终回答脱敏
safe_answer = guard.guard_model_output(model_answer)

# 也可只做检查：guard.enforce_tool_call(...) 拒绝时抛 GuardDenied
```

`Guard.execute(tool, args, handler)` 的行为：

1. 按策略检查工具名与参数；未知工具、越界路径、不允许的 URL 直接拒绝，`handler` 不会被调用。
2. 路径工具把 `args["path"]` 规范化为 realpath 后的绝对路径再传给 `handler`（`read_file` 用 `path_mode="file"`，`list_dir` 用 `path_mode="dir"`）。
3. 返回结果递归脱敏（dict / list / tuple / str）后返回；审计日志只记录脱敏后的参数和命中次数，不写原始密钥。

工具策略要点：

- `read_file` / `list_dir`：`allowed_roots` 相对策略文件目录解析；拒绝 `..` 穿越与指向根目录外的符号链接；可加 `allowed_extensions`、`max_bytes`、`max_entries`。
- `http_get`：`allowed_hosts` 支持精确域名和 `*.example.com` 子域通配（空列表 = 全拒绝）；校验 scheme、禁止 URL userinfo、禁止路径 `..`、限制 query 参数个数与单值长度、默认禁止 `%XX` 编码的 path/query；URL 中含密钥或 `token=` 等敏感参数直接拒绝。
- 未知工具默认拒绝；`kind: "safe"` 用于 `calc` 这类纯计算工具。

## 4. FastAPI / ASGI 中间件

```python
from fastapi import FastAPI
from rag_guard import Guard, RAGGuardMiddleware, load_policy

app = FastAPI()
guard = Guard(policy=load_policy("rag_guard_policy.json"), audit_path="logs/rag_guard.jsonl")
app.add_middleware(
    RAGGuardMiddleware,
    guard=guard,
    ingest_paths=("/ingest",),
    sanitize_responses=True,
    fail_closed_on_oversize=True,
)
```

中间件行为：

- 对 `ingest_paths` 下的 `POST/PUT/PATCH` JSON 请求，扫描 `text`、`content` 与 `documents` / `docs` / `items` 数组中的文档；任一文档被阻断时直接返回 `422`（`{"error": "rag_guard_blocked", ...}`），请求不会进入下游应用。被阻断时写 `ingest_blocked` 审计事件。
- 通过扫描的请求体原样重放给下游，不修改内容。
- 默认对所有 JSON 响应递归脱敏（`response_paths` 可限定路径）；响应带 `x-trace-id` 头（沿用请求头，否则生成）；重写 `content-length`。
- 非 JSON 响应不缓冲、直接透传；JSON 响应超过 `max_response_bytes`（默认 4 MB）时默认 **fail-closed 返回 502** 并记录 `response_not_inspected`。若业务确实需要大 JSON 响应并接受不检查，可显式设置 `fail_closed_on_oversize=False`（会透传并记审计）。
- 完整可运行示例见 [`examples/rag_guard_fastapi.py`](../examples/rag_guard_fastapi.py)。

## 5. 策略文件说明

完整示例：

```json
{
  "version": 1,
  "scan": {
    "block_severity": "high",
    "disabled_rules": [],
    "max_bytes": 2000000,
    "include_extensions": [".md", ".txt", ".html", ".json"]
  },
  "tools": {
    "read_file": {
      "kind": "path",
      "allowed_roots": ["./kb"],
      "path_mode": "file",
      "allowed_extensions": [".md", ".txt"],
      "max_bytes": 10000000
    },
    "list_dir": {
      "kind": "path",
      "allowed_roots": ["./kb"],
      "path_mode": "dir",
      "max_entries": 500
    },
    "http_get": {
      "kind": "http",
      "allowed_schemes": ["https"],
      "allowed_hosts": ["api.example.com", "*.trusted.example"],
      "allowed_path_prefixes": ["/v1/"],
      "block_percent_encoded_path": true,
      "block_percent_encoded_query": true,
      "block_secret_in_url": true,
      "max_url_length": 512,
      "max_query_params": 32,
      "max_query_value_length": 128
    },
    "calc": {"kind": "safe"}
  },
  "dlp": {
    "enabled": true,
    "redaction_label": "[REDACTED]",
    "extra_patterns": []
  },
  "audit": {"log_allowed": false}
}
```

校验是严格的：未知字段、非法正则、`*` 通配 host、非 `http/https` scheme、非正数上限都会在加载时抛 `PolicyError`，避免拼写错误被静默忽略。

审计日志为 JSON Lines，每条带 UTC 毫秒时间戳。事件类型：

- `tool_call`：`tool`、`decision`（allow/deny）、`code`、`reason`、`args`（已脱敏）；`audit.log_allowed=false` 时只记录拒绝事件。
- `dlp_redaction`：`source`（`tool_result` / `model_output` / `http_response` / 其他）、`tool`、`count`。
- `ingest_blocked`：`path`、`documents[].doc_id`、`rules`、`findings`（不含原文）。
- `response_not_inspected`：`path`、`reason`、`max_response_bytes`。

## 6. 边界与运维注意

- **确定性规则不是语义分类器**：它能稳定拦截已知注入/外带模式与隐藏承载，但不会理解所有自然语言变体；高风险系统仍应配合工具最小权限、只读挂载、网络出口代理与模型侧提示词加固。规则默认偏严格，若正常知识库包含工具文档导致误报，用 `disabled_rules` 精确关闭或把 `block_severity` 调到 `medium`，不要整体关闭扫描。
- **路径检查与文件打开之间存在 TOCTOU 窗口**：常规服务可用；对强对抗场景，业务侧应基于已校验的 realpath 使用 `O_NOFOLLOW` / 文件描述符打开，并保持只读权限。
- **HTTP guard 只做策略判定，不替你发请求，也不做 DNS 解析**：允许域名若被 DNS rebinding，仍可能指向内网；生产上把 `http_get` 放在固定出口代理/受限网络命名空间中，或对允许域名固定解析结果。默认 `allowed_hosts` 为空即拒绝所有出站。
- **中间件只扫描 JSON 入库接口与 JSON 响应**：其他格式（表单、multipart、流式 SSE、压缩响应）请直接调用 `Guard.scan_document` / `guard_model_output`，或在网关层前置扫描。默认超大 JSON 响应 fail-closed；若显式改为透传，请配合审计告警。
- **DLP 基于正则与内置密钥形状**：覆盖常见 `sk-`、AWS、GitHub、Slack、Google、JWT、Bearer、URL 凭据、PEM 私钥和敏感 query 参数；业务自有密钥格式用 `dlp.extra_patterns` 补充。它不能替代密钥轮换与最小权限。
- **测试覆盖**：`tests/test_rag_guard.py` 的 31 条离线单测覆盖 24 个注入变体全阻断、正常文档 0 误报、编码/零宽/隐藏容器、策略校验、路径穿越与符号链接逃逸、HTTP 白名单与 SSRF 约束、CLI 退出码与 SARIF、执行器脱敏与审计、ASGI 入库阻断/响应脱敏/超限行为。