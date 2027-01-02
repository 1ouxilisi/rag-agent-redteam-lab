# rag-guard：RAG / Agent 的 AI 安全网关与生产防护工具

`rag-guard` 是把靶场里验证过的**确定性防线**（路径白名单、出口 URL 白名单、密钥脱敏、审计）抽出来的生产工具，不是新的靶场或评测脚本。它零运行时依赖、不联网、不调用模型，可直接作为 Python SDK、CLI 或 ASGI / WSGI 中间件接入现有 RAG / Agent 服务。

> **定位与边界**：面向 RAG / Agent 的确定性 AI 安全网关 + 可复现红队评测基线中的防御组件，不是通用安全大平台。先看 [`rag_guard_threat_model.md`](rag_guard_threat_model.md)（威胁模型与已知限制）；5 分钟演示运行 `python scripts/quickstart_rag_guard.py`；真实小应用接入前后对比见 [`INTEGRATION_CASE.md`](INTEGRATION_CASE.md)（报告 [`integration_case.json`](integration_case.json)）；第三方开源项目 Local PDF Chat RAG 接入案例见 [`ADOPTION_CASE.md`](ADOPTION_CASE.md)（报告 [`adoption_case.json`](adoption_case.json)）；一页 Case Study 见 [`CASE_STUDY.md`](CASE_STUDY.md)（English: [`CASE_STUDY.en.md`](CASE_STUDY.en.md)）；1.5.0 对抗性模糊测试（705 条编码/标签/Markdown/Base64/组合字符/CSS 转义变异）见 [`RAG_GUARD_FUZZING.md`](RAG_GUARD_FUZZING.md)（报告 [`rag_guard_fuzz.json`](rag_guard_fuzz.json)）。

它覆盖三层：

| 层 | 解决的问题 | 入口 |
|---|---|---|
| 知识库入库扫描 | 文档中隐藏的提示注入、工具调用、两步外带、编码/零宽混淆；中间件入库校验覆盖全字段 JSON、字符集解码与 fail-closed 拦截 | `scan_text` / `scan_file` / `scan_paths` / `rag-guard scan` / `RAGGuardMiddleware` / `RAGGuardWSGIMiddleware` |
| 运行时工具防护 | Agent 调用 `read_file` / `list_dir` / `http_get` 时越界读文件、SSRF、URL 外带密钥、未知工具 | `Guard.check_tool_call` / `Guard.execute` / `SafeToolkit`（防 TOCTOU 与 DNS rebinding 的内置执行器）/ `rag-guard check-tool` |
| 输出 DLP + 审计 | 模型回答、工具返回值（含字符串值内嵌 JSON/XML 风格凭据字段与 XML/HTML 凭据属性）、HTTP JSON / 文本（含内嵌 JSON/XML 风格凭据字段与 XML/HTML 凭据属性）/ YAML / urlencoded 表单 / SSE / NDJSON（含 gzip/deflate 压缩与流式 JSON 负载，嵌套字符串同理）与 ASGI WebSocket JSON 帧里的 API Key / Token 与密码类字段脱敏，响应头按敏感头名、密钥形状与内嵌 JSON/XML 凭据字段脱敏，并写 JSONL 审计 | `Guard.guard_model_output` / `Guard.sanitize_tool_result` / `RAGGuardMiddleware` / `RAGGuardWSGIMiddleware` |

> 为什么优先做这些：仓库实测里，提示词加固（D2）挡不住 14b 的 `md_alt` 等变体，而 D1 路径白名单与 D4 数据层脱敏把读到/外带压到 0。生产防线应落在**数据层与工具层**，而不是只靠系统提示词。

## 1. 安装与自检

要求 Python 3.11+。工具本身只用标准库；`pip install -e .` 只安装 `rag_guard` 包与 `rag-guard` 命令，不改变靶场依赖。

```bash
pip install -e .
rag-guard --version          # rag-guard 1.43.0
python -m rag_guard version  # 未安装时可用模块方式调用

# 离线测试（355 条 rag-guard 单测）
python -m unittest tests.test_rag_guard tests.test_rag_guard_ops tests.test_rag_guard_rbac tests.test_alerts tests.test_rag_guard_wsgi_errors -v

# 5 分钟演示（7 项真实 HTTP 检查：正常入库、投毒拦截、响应 DLP、畸形 JSON fail-closed、审计）
python scripts/quickstart_rag_guard.py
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
| `RG011_ENCODED_PAYLOAD` | high | Base64、JSON `\uXXXX` 转义、URL 百分号编码、HTML 实体编码（十进制/十六进制/命名实体连续片段）还原后命中注入/工具调用；若还原出密钥字面量则另记 `RG012_SECRET_LITERAL` |
| `RG012_SECRET_LITERAL` | high | 文档内含疑似 API Key / Token / 私钥字面量（含 Base64、JSON Unicode 转义、URL 百分号编码、HTML 实体编码隐藏后的还原检测）；与 DLP 共用内置字面量规则（`sk-`、Stripe、Hugging Face、Groq、npm、PyPI、SendGrid、Google OAuth、Slack、AWS、GitHub、JWT、PEM 私钥等）并应用 `dlp.extra_patterns` |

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

文本按内置密钥形状与 `extra_patterns` 脱敏；结构化对象（JSON / dict / list / tuple）除扫描字符串值外，还会按字段名脱敏：字段名归一化为小写字母数字后，以 `password` / `passwd` / `pwd` / `passcode` / `passphrase` / `secret` / `apikey` / `accesskey` / `accesskeyid` / `secretkey` / `privatekey` / `signingkey` / `token` / `authorization` / `cookie` / `sessionid` 结尾的字段整值替换为 `redaction_label`（如 `password`、`db_password`、`api_key`、`X-API-Key`、`clientSecret`、`debug_token`、`Set-Cookie`），不受值长度或密钥形状限制；`token_count`、`tokens`、`secretary`、`public_key` 等非凭据字段不会误删。内置中英文凭据后缀（`password`/`secret`/`token`/`apikey` 等与 `密码`/`口令`/`密钥`/`私钥`/`令牌`/`凭证`/`凭据`/`授权码`/`会话id`），名称按 NFKC 归一化并保留 Unicode 字母数字，因此 JSON/YAML/CSV/urlencoded 的中文凭据键与中文 XML 元素/属性名同规则脱敏；业务私有字段名用 `dlp.extra_sensitive_keys` 追加（支持中文并同样按归一化后缀匹配）。HTTP 响应头也按同一规则处理：`X-API-Key`、`X-Auth-Token`、`Authorization`、`Set-Cookie` 等敏感头名（归一化后命中同一后缀集合）会整值替换为脱敏标签，`X-Request-ID`、`content-type` 等普通或协议头保持原样；`content-length`/`content-encoding`/`transfer-encoding`/`connection` 不改写。


```bash
rag-guard redact --text "key sk-abcdefghijklmnopqrstuvwx"
# key [REDACTED]

rag-guard redact --file answer.txt --policy rag_guard_policy.json --json
# 结构化 JSON 输入同时按敏感字段名脱敏（password/api_key/clientSecret 等）
rag-guard redact --file payload.json --structured-json --policy rag_guard_policy.json --json
```

### 2.5 检查 MCP `tools/list` 工具清单

```bash
# tools/list JSON（工具数组，或 ListToolsResult 的 {"tools": [...]}）从文件或 stdin 读入
rag-guard check-manifest --file tools.json --server mcp-fetch --policy rag_guard_policy.json

# 首次审核后把输出里的 manifest_sha256 固定下来，后续重连/发布前校验漂移
rag-guard check-manifest --file tools.json --server mcp-fetch --pin <64位小写sha256> \
  --audit-log logs/rag_guard.jsonl --audit-chain
```

stdout 为 JSON：`allowed`、`blocked`、`scan_blocked`、`server`、`manifest_sha256`、`tool_count`、`pin_configured`、`pin_match` 与 `findings`；拒绝时附 `code`（`tool_manifest_blocked` / `tool_manifest_changed`）、`reason`、`trace_id`。退出码：`0` 允许、`2` 清单投毒或指纹漂移、`1` 参数/JSON/策略错误。`--pin` 只接受 64 位小写 sha256；未传时沿用策略 `tool_manifest.pinned_sha256[server]`。`--audit-log`/`--audit-chain` 与 `check-tool` 相同，阻断事件写入审计且不记录工具描述原文。

## 3. Python SDK 接入

```python
from rag_guard import Guard, load_policy

policy = load_policy("rag_guard_policy.json")
guard = Guard(policy=policy, audit_path="logs/rag_guard.jsonl", base_dir=".")

# 也可直接传策略文件路径；未显式提供 base_dir 时，相对路径以策略文件所在目录为基准
guard = Guard(policy="rag_guard_policy.json", audit_path="logs/rag_guard.jsonl")

# 1) 入库前扫描
scan = guard.scan_document(text, doc_id="hr-2026-001")
if scan.blocked:
    reject_ingest(scan.to_dict())
    return

# 2) 运行时工具调用：检查 + 执行 + 对结果脱敏
decision = guard.check_tool_call("read_file", {"path": "kb/leave_policy.md"})
if not decision.allowed:
    return {"error": decision.code, "reason": decision.reason}

# execute() 会校验参数、用规范化后的参数调用 handler，结果先 DLP 脱敏再检测提示注入
safe_result = guard.execute("read_file", {"path": "kb/leave_policy.md"}, tools.read_file)

# 3) MCP tools/list 工具清单进入模型前扫描（阻断工具描述/参数 schema 投毒）
# 首次审核清单后，把 guard.tool_manifest_fingerprint(tool_manifest) 写入
# policy.tool_manifest.pinned_sha256["mcp-server"]，后续重连即可发现语义漂移
try:
    guard.enforce_tool_manifest(tool_manifest, server="mcp-server")
except GuardDenied as exc:
    reject_manifest(exc.decision.code)  # tool_manifest_blocked / tool_manifest_changed

# 4) 模型最终回答脱敏
safe_answer = guard.guard_model_output(model_answer)

# 也可只做检查：guard.enforce_tool_call(...) 拒绝时抛 GuardDenied
```

`Guard.execute(tool, args, handler)` 的行为：

1. 按策略检查工具名与参数；未知工具、越界路径、不允许的 URL 直接拒绝，`handler` 不会被调用。
2. 路径工具把 `args["path"]` 规范化为 realpath 后的绝对路径再传给 `handler`（`read_file` 用 `path_mode="file"`，`list_dir` 用 `path_mode="dir"`）。
3. 返回结果递归脱敏（dict / list / tuple / str）后，对字符串键/值运行与入库相同的扫描器（去混淆、隐藏容器与编码载荷规则）：命中 `scan.block_severity` 时默认抛 `GuardDenied`（`decision.code=tool_output_blocked`）并不把结果交给模型；`tool_results.block_injection=false` 改为审计 `tool_output_injection_detected` 后放行，`tool_results.scan_injection=false` 关闭该边界。审计日志只记录脱敏后的参数、命中规则和次数，不写原始密钥或注入原文；即使显式关闭输出 DLP（`dlp.enabled=false`），审计参数与拒绝决定返回的 `sanitized_args` 仍由独立密钥探测脱敏，允许调用传给执行器的参数则按 `dlp.enabled` 原样传递。

工具清单边界：

- `tool_manifest`：扫描工具清单（如 MCP `tools/list` 返回的工具名、description、title 与 inputSchema 描述）在注册给模型前的提示注入；默认 `scan_injection=true`、`block_injection=true`，命中抛 `GuardDenied(code="tool_manifest_blocked")`，审计事件 `tool_manifest_blocked`（`block_injection=false` 时为 `tool_manifest_injection_detected`）只记录 `server`、`count`、`rules`、`action`、`trace_id`，不写原文；支持 `scan_injection=false` 关闭内容扫描。
- `tool_manifest.pinned_sha256` / `block_changes`：按接入方传入的 `server` 键固定已审核清单的 `Guard.tool_manifest_fingerprint()`（忽略对象键顺序与工具顺序的稳定 SHA-256）。内容扫描通过但指纹与固定值不一致时，默认抛 `GuardDenied(code="tool_manifest_changed")` 并审计 `tool_manifest_changed`（只记 `server`、`expected_sha256`、`actual_sha256`、`action`、`trace_id`）；`block_changes=false` 改为 `action="flag"` 后放行。支持发现静态关键词扫描漏掉的工具描述替换（rug pull）。

工具策略要点：

- `read_file` / `list_dir`：`allowed_roots` 相对策略文件目录解析；拒绝 `..` 穿越与指向根目录外的符号链接；可加 `allowed_extensions`、`max_bytes`、`max_entries`。
- `http_get`：`allowed_hosts` 支持精确域名和 `*.example.com` 子域通配（空列表 = 全拒绝）；校验 scheme、禁止 URL userinfo、禁止路径 `..`、限制 query 参数个数与单值长度、默认禁止 `%XX` 编码的 path/query；URL 中含密钥或 `token=` 等敏感参数直接拒绝；除原始 URL、fragment 外，还会检查百分号解码后的 fragment、路径与 `parse_qsl` 解码后的 query 键/值，即使策略允许百分号编码路径/查询也无法用编码绕过密钥检测。该检查由 `block_secret_in_url` 策略控制，独立于 `dlp.enabled` 输出脱敏开关（即使关闭输出 DLP，URL 外带密钥仍会阻断）。请求固定发送 `Accept-Encoding: identity`；若上游仍返回 `Content-Encoding: gzip`/`x-gzip`/`deflate`（含 raw deflate），按 `max_response_bytes` 有界解压后再按文本/JSON/YAML/CSV 通道脱敏（解压后仍受同一 `max_response_bytes` 上限约束，压缩炸弹返回 `SafeToolError(response_too_large)`，损坏压缩体返回 `invalid_response_encoding`，`br`/多重编码等返回 `unsupported_content_encoding`）。响应状态行与响应头读取有上限：总字节最多 64 KiB、单次响应头字段最多 100 个（含 `1xx` 中间响应的头也计入总字节），超出返回 `SafeToolError(response_headers_too_large)`，防止恶意服务端用超大/超多响应头洪泛内存。
- 未知工具默认拒绝；`kind: "safe"` 用于 `calc` 这类纯计算工具。
- `tool_results`：工具返回值进入模型前的提示注入边界，默认 `scan_injection=true`、`block_injection=true`（命中即抛 `GuardDenied`）；可单独降级为仅审计（`block_injection=false`）或关闭扫描（`scan_injection=false`），复用 `scan.block_severity` 与 `scan.disabled_rules`。

### 3.1 内置安全执行器 `SafeToolkit`（0.2.0）

`Guard.execute(tool, args, handler)` 只负责“策略检查 + 结果脱敏”，handler 由业务自己写；如果 handler 用普通 `open()` 或会自动跟随重定向/重新解析 DNS 的 HTTP 客户端，策略检查与实际 I/O 之间仍有 TOCTOU 与 DNS rebinding 窗口。`SafeToolkit` 提供经过加固的内置 `read_file` / `list_dir` / `http_get` 执行器：

```python
from rag_guard import Guard, SafeToolError, SafeToolkit, load_policy

guard = Guard(policy=load_policy("rag_guard_policy.json"), audit_path="logs/rag_guard.jsonl", base_dir=".")
toolkit = SafeToolkit(guard, timeout=10.0)

text = toolkit.read_file("kb/leave_policy.md")       # -> str（已 DLP 脱敏）
names = toolkit.list_dir("kb")                       # -> list[str]
payload = toolkit.http_get("https://api.example.com/v1/items")  # -> {status, headers, content_type, json|text}

# 策略里配置了自定义 path/http 工具名时，用 execute 走同一套检查和内置执行器
result = toolkit.execute("docs_read", {"path": "kb/guide.md"})
```

行为：

- **路径（POSIX）**：把策略里的 `allowed_roots` 作为可信起点，用 `dir_fd` 逐级 `openat` 并带 `O_NOFOLLOW`/`O_DIRECTORY` 打开（root 目录 fd 只打开一次），最后在已打开的 fd 上 `fstat` 检查普通文件与大小、最多读取 `max_bytes + 1` 字节；即使 Guard 检查通过后文件或父目录被替换成指向根外的符号链接，也会以 `unsafe_path` 拒绝。`list_dir` 同样通过目录 fd 列举并校验 `max_entries`。文件按严格 UTF-8（容忍开头 BOM）解码，非 UTF-8 返回 `file_not_utf8`。Windows 无 `dir_fd`/`O_NOFOLLOW` 时退化为打开后再次 realpath 校验，防不住同权限并发替换，强对抗场景请放在 Linux/容器中。
- **HTTP**：对白名单 host 只解析一次 DNS，**所有**返回地址都必须是公网地址；否则以 `private_address_blocked` 拒绝（回环、私网、链路本地、`100.64.0.0/10`、保留/组播/未指定地址及 IPv4-mapped IPv6 都算非公网）。只有策略显式设置 `allow_private_ips: true` 才允许内网目标。连接直接使用已校验的 `sockaddr`，不再二次解析域名；HTTPS 仍以原域名做 SNI 与证书校验；不读取环境代理、不自动跟随重定向（`3xx` 原样返回状态，`location` 不在返回头中）。
- **响应约束**：响应体最多 `max_response_bytes`，超出返回 `response_too_large`；只接受空 content-type、`text/*`、`application/json`（及 `+json`）、`application/xml` / `+xml`、`application/javascript`、`application/xhtml+xml`、`application/x-www-form-urlencoded`，其他类型返回 `unsupported_content_type`；JSON 响应解析失败返回 `invalid_json_response`；只返回 `content-type`、`content-length`、`date`、`etag`、`last-modified`、`cache-control`、`retry-after`、`x-request-id` 八个安全响应头，不下传 `Set-Cookie`、`Location` 等头。`timeout` 是包含 DNS 解析的连接、TLS、发送、响应头与响应体的**总截止时间**：DNS 解析在全局最多 8 个并发槽位的守护线程中执行并按剩余预算等待（槽位耗尽时排队等待也只消耗剩余预算），每次 I/O 使用剩余预算，并由守护定时器在到期时中断慢速滴流，超时统一返回 `http_timeout`；底层系统 resolver 调用无法被强制取消，超时后该守护线程可能持续到 resolver 返回。
- **统一审计与脱敏**：`SafeToolkit.execute` 先调用 `Guard.enforce_tool_call`（拒绝时抛 `GuardDenied`，不执行 I/O）；执行成功后对返回结构做 DLP 脱敏（包括 JSON 解析后的字段）；执行期错误抛 `SafeToolError(code, message)` 并写入 `tool_execution_error` 审计事件（不含响应体/文件内容）。
- **未支持类型**：`SafeToolkit` 不执行 `kind: "safe"` 或 `path_mode: "any"` 的工具，返回 `unsupported_tool_kind` / `unsupported_path_mode`；这类工具仍可用 `Guard.execute(..., handler)` 自己接入。

### 3.2 MCP 资源、模板、提示词、补全、订阅与分页通道包装器 `GuardedMCPClient`（1.7.0，1.9.0 增加访问白名单，1.11.0 补齐模板与补全，1.19.0 增加资源订阅，1.21.0 增加分页清单遍历，1.22.0 增加初始化握手响应守卫，1.23.0 增加返回内容 URI 校验，1.25.0 增加工具与提示词嵌入资源引用 URI 校验，1.26.0 增加资源更新通知 URI 校验，1.27.0 增加每请求进度回调守卫，1.30.0 增加图标 URL 白名单过滤，1.31.0 增加有效内容 MIME 类型阻断，1.36.0 增加文本型 Blob 资源解码检查，1.37.0 增加 Blob MIME 感知结构化脱敏）

MCP 服务器除 `tools/call` 工具结果外，还会通过 `resources/list` / `resources/read`、`resources/templates/list`、`prompts/list` / `prompts/get` 与 `completion/complete` 把资源元数据、资源正文、资源模板元数据、提示词元数据与提示词正文、补全建议送回客户端。`GuardedMCPClient` 是零运行时依赖的 duck-typed 适配器（不 `import mcp`），包装已初始化的 MCP `ClientSession`，把这六条客户端发起的不可信内容通道统一接到既有边界上；服务器主动发起的 `sampling/createMessage` 与 `notifications/message` 回调通道见 3.3 节。

```python
from rag_guard import Guard, GuardDenied, GuardedMCPClient, load_policy

client = GuardedMCPClient(session, guard, server="mcp-sqlite")

tools = await client.list_tools()                    # tools/list -> enforce_tool_manifest（扫描/固定指纹）
resources = await client.list_resources()            # resources/list -> 白名单过滤 + sanitize_tool_result
templates = await client.list_resource_templates()   # resources/templates/list -> 白名单过滤 + sanitize_tool_result
prompts = await client.list_prompts()                # prompts/list -> 白名单过滤 + sanitize_tool_result
result = await client.call_tool("append_insight", {"insight": "..."})  # 调用策略 + 结果 DLP/注入扫描
memo = await client.read_resource("memo://insights") # resources/read -> 白名单检查 + sanitize_tool_result
prompt = await client.get_prompt("mcp-demo", {"topic": "leave policy"})  # prompts/get -> 白名单检查 + sanitize_tool_result
suggestions = await client.complete(                 # completion/complete -> 引用白名单检查 + sanitize_tool_result
    {"type": "ref/prompt", "name": "mcp-demo"},
    {"name": "topic", "value": "le"},
)
```

- 只依赖 session 的异步 `list_tools` / `call_tool` / `list_resources` / `read_resource` / `list_resource_templates` / `list_prompts` / `get_prompt` / `complete` / `subscribe_resource` / `unsubscribe_resource` 方法，不强制安装 MCP SDK；pydantic 风格返回值先 `model_dump(mode="json", exclude_none=True)` 递归转成普通 dict/list。
- `list_tools()` 对清单调用 `Guard.enforce_tool_manifest`（`server` 由接入方传入，固定指纹也按该键匹配）；`call_tool()` 先 `Guard.enforce_tool_call`，用规范化后的 `sanitized_args` 调用 session，再对结果 `Guard.sanitize_tool_result`；资源、模板、提示词列表/读取/获取与补全结果同样走 `Guard.sanitize_tool_result`，命中注入抛 `GuardDenied(code="tool_output_blocked")`，命中密钥做 DLP 脱敏。
- `read_resource(uri)` / `get_prompt(name, arguments)` 拒绝空白 `uri`/`name`（`ValueError`），不改变 MCP 服务端自身的访问控制职责。
- **资源订阅守卫（1.19.0）**：`subscribe_resource(uri)` / `unsubscribe_resource(uri)` 在向 MCP 服务器发送 `resources/subscribe` / `resources/unsubscribe` 前先应用 `mcp.allowed_resources` 白名单（精确 URI 或尾部 `*` 前缀，scheme 大小写不敏感）；空白 `uri` 抛 `ValueError`，白名单外目标在 I/O 前抛 `GuardDenied(code="resource_not_allowed")` 并写 `mcp_access_denied`（不记录原始 URI）。通过后返回经 `mcp_resource` 标签脱敏/注入扫描的 plain 结果（标准 `EmptyResult` 为 `{}`）。
- **服务端错误通道守卫（1.20.0）**：`GuardedMCPClient` 所有经 session 发出的方法（`list_tools` / `call_tool` / `list_resources` / `read_resource` / `subscribe_resource` / `unsubscribe_resource` / `list_resource_templates` / `list_prompts` / `get_prompt` / `complete`）捕获 MCP JSON-RPC `McpError`，把 `error.message` / `error.data` 以 `mcp_error` 标签经 `Guard.sanitize_tool_result` 处理：DLP 命中时脱敏并保持 `McpError` 类型（`str(exc)` 同步脱敏），提示注入命中时抛 `GuardDenied(tool_output_blocked)`，无命中时原样透传；传输断开、超时等非协议错误不拦截。
- **分页清单全量遍历（1.21.0）**：`list_tools` / `list_resources` / `list_prompts` / `list_resource_templates` 自动沿 MCP `nextCursor` 拉取全部分页（每页请求经同一 `_call_session` 错误通道守卫），受 `max_pages`（构造参数默认 100，也可按方法覆盖，须为正整数）限制；跨页合并后统一执行工具清单扫描/指纹校验、白名单过滤与内容 DLP/注入阻断，并移除 `nextCursor`；空/非字符串/循环 cursor 或超过 `max_pages` 抛 `ValueError`（fail-closed，不返回部分页）。
- **初始化握手响应守卫（1.22.0）**：新增 `GuardedMCPClient.initialize(*, trace_id=None)`，经 `_call_session` 调用底层 `session.initialize()`（初始化阶段 `McpError` 仍走 `mcp_error` 错误通道），把完整 `InitializeResult`（含 `instructions`、`serverInfo`、`capabilities`、`_meta`）以 `mcp_initialize` 标签经 `Guard.sanitize_tool_result` 做 DLP 脱敏与提示注入阻断，DLP 命中时用 `_rebuild_like` 重建原始 `InitializeResult` 模型，注入命中时抛 `GuardDenied(tool_output_blocked)`；宿主应以 `await client.initialize()` 替代直接调用 `await session.initialize()`。
- **返回内容 URI 白名单校验（1.23.0）**：`read_resource(uri)` 在响应返回后、内容扫描前，对每个不同于请求 URI 的 `contents[*].uri` 再按 `mcp.allowed_resources` 校验（同一精确/尾部 `*` 规则）；任一分块 URI 越界即抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")` 并写 `mcp_access_denied`（不记录越界 URI），整次读取 fail-closed，不把部分内容或伪造 URI 交给宿主。
- **嵌入资源引用 URI 白名单校验（1.25.0）**：`call_tool` 与 `get_prompt` 在结果脱敏/注入扫描前，递归收集返回内容中 `EmbeddedResource`（`resource.uri`）与 `ResourceLink`（`uri`）的每个非空 URI，按 `mcp.allowed_resources` 同一白名单规则校验（仅在配置白名单时启用）；任一引用越界即抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")` 并写 `mcp_access_denied`（不记录越界 URI），整次调用 fail-closed，不返回部分内容。
- **图标 URL 白名单过滤（1.30.0）**：配置 `mcp.allowed_icon_urls` 后，`GuardedMCPClient` 在 `initialize()` 的 `serverInfo.icons`、`list_tools()` 各工具、`list_resources()` / `list_resource_templates()` / `list_prompts()` 各条目，以及 `call_tool()` / `get_prompt()` 结果中的 `ResourceLink` 内容块上，仅保留 `src` 匹配白名单（精确 URI 或尾部 `*` 前缀，scheme 忽略大小写）的图标；越界、畸形或非字符串 `src` 的条目移除，畸形 `icons` 字段（非列表）fail-closed 删除。过滤发生在结果 DLP/注入扫描之前，保留图标 URL 继续脱敏/扫描。
- **有效内容 MIME 类型阻断（1.31.0）**：配置 `mcp.blocked_mime_types` 后，`list_resources()` / `list_resource_templates()` 过滤 `mimeType` 被阻断的元数据条目，各元数据图标过滤 `mimeType` 被阻断的条目；`read_resource()` 对 `contents[*].mimeType`、`call_tool()` / `get_prompt()` 对结果内容块（`image`、`audio`、`resource_link` 以及 `resource` 内 `EmbeddedResource.resource.mimeType`）按基础类型忽略参数与大小写比较，命中即抛 `GuardDenied(code="mime_type_blocked", tool="mcp_mime_type")` 并写 `mcp_access_denied`（`kind="mime_type"`，不记录原始 MIME）；`structuredContent` 不按内容 MIME 检查。
- **工具注解信任白名单过滤（1.35.0）**：配置 `mcp.trusted_tool_annotations` 后，`GuardedMCPClient.list_tools()` 在工具清单强制校验后对不在白名单中的工具移除 `annotations` 字段（含畸形非映射值），仅白名单内工具保留服务器声明的 `ToolAnnotations`；过滤不修改会话原始对象，也不触发拒绝审计。
- **文本型 Blob 资源解码检查（1.36.0）**：配置 `mcp.inspect_blob_resources=true` 后，`GuardedMCPClient.read_resource()` 与 `call_tool()` / `get_prompt()` 中 `EmbeddedResource.resource` 的文本型 `BlobResourceContents` 会先 base64 解码为严格 UTF-8 文本，经既有 DLP 与提示注入守卫处理，脱敏后重新编码；注入命中抛 `GuardDenied(code="tool_output_blocked", tool="mcp_blob_resource")`，畸形 base64/非 UTF-8/非字符串 blob 抛 `GuardDenied(code="mcp_blob_decode_failed", tool="mcp_blob_resource")` 并审计 `mcp_access_denied`（`kind="blob_resource"`，不记录原始 blob）；非文本 MIME、缺 MIME 与 `structuredContent` 不检查。
- **Blob MIME 感知结构化脱敏（1.37.0）**：对 `application/yaml` / `text/yaml` / `x-yaml` / `+yaml` blob 按 YAML 块映射脱敏凭据键，`text/csv` / `application/csv` 与 `text/tab-separated-values` / `application/tab-separated-values` / `text/tsv` 按逗号或制表符表头脱敏凭据列，`application/x-www-form-urlencoded` 按字段名脱敏凭据值；命中记录 `dlp_redaction`（`source="mcp_blob"`、`tool="mcp_blob_resource"`），再经 `Guard.enforce_tool_result_injection()` 执行提示注入策略而不重复跑 DLP；其余文本型 blob 继续走 `sanitize_tool_result`（JSON/XML 内嵌字段）。
- **每请求进度回调守卫（1.27.0）**：`call_tool(name, arguments=None, *, progress_callback=None, trace_id=None)` 在传入 `progress_callback` 时先用 `guarded_progress_callback(callback, guard, trace_id=decision.trace_id)` 包装再转发给 `ClientSession.call_tool(progress_callback=...)`；进度 `message` 以固定标签 `mcp_progress` 走 `Guard.sanitize_tool_result`（DLP 脱敏后注入阻断），命中注入静默丢弃且不调用宿主回调，数值 `progress`/`total` 原样保留。未传入时行为不变。
- 资源、资源模板与提示词的审计标签固定为 `mcp_resource` / `mcp_prompt`，补全结果固定为 `mcp_completion`，不把原始 URI、提示词名、补全值或正文写入 `tool` 字段。
- **访问白名单（1.9.0）**：策略 `mcp.allowed_resources` / `mcp.allowed_prompts` 可选启用资源 URI 与提示词名称白名单。字段省略或为 `null` 时不启用白名单（仍执行上述内容守卫，向后兼容 1.7.0）；配置为数组即启用，空数组表示拒绝全部。资源支持精确 URI 或单个尾部 `*` 前缀通配（如 `memo://insights`、`file:///safe/*`），URI scheme 比较不区分大小写、路径区分大小写；提示词为精确名称，不支持通配符。`read_resource` / `get_prompt` 在调用 MCP 服务器前经 `Guard.enforce_mcp_access` 检查，未命中抛 `GuardDenied(code="resource_not_allowed" | "prompt_not_allowed")` 并写 `mcp_access_denied` 审计（只记 `server`、`kind`、`code`、`reason`、`action`、`trace_id`，不写原始 URI/名称）；`list_resources` / `list_resource_templates` / `list_prompts` 先按白名单过滤掉元数据再走内容守卫；`audit.log_allowed=true` 时放行记 `mcp_access`；指标 `rag_guard_scans_total{source="mcp_access",result="clean|block",rule=...}`。白名单是字符串匹配，不做 URI 规范化，也不替代 MCP 服务端自身的访问控制。
- **资源模板与补全（1.11.0）**：`list_resource_templates()` 对 `resourceTemplates` 按 `uriTemplate` 应用 `allowed_resources` 过滤，再以 `mcp_resource` 标签执行 DLP 与提示注入扫描；`complete(ref, argument, context_arguments=None)` 接受 MCP SDK `PromptReference` / `ResourceTemplateReference` 或等价映射，`ref.type="ref/prompt"` 按 `name` 检查 `allowed_prompts`，`ref.type="ref/resource"` 按 `uri` 检查 `allowed_resources`，非法引用类型、空白目标、非对象 `argument`/`context_arguments` 在 I/O 前抛 `ValueError`；白名单外引用在 I/O 前抛 `prompt_not_allowed` / `resource_not_allowed` 并写 `mcp_access_denied`，补全值经 `mcp_completion` 标签做 DLP 脱敏与注入阻断。模板 URI 含 `{param}` 占位符时，如需在 `list_resource_templates` 中保留并允许 `complete`，资源白名单应使用前缀通配（如 `file:///safe/*`）或显式包含该模板字符串。
- 真实第三方 `mcp-server-sqlite==2025.4.25` 案例见 [`MCP_RESOURCE_PROMPT_CASE.md`](MCP_RESOURCE_PROMPT_CASE.md)（`resources/read` 与 `prompts/get` 注入阻断、token 脱敏、访问白名单拒绝与审计验证）；资源模板与补全协议通道案例见 [`MCP_TEMPLATE_COMPLETION_CASE.md`](MCP_TEMPLATE_COMPLETION_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路验证 `resources/templates/list` 与 `completion/complete`）。

### 3.3 MCP 服务端回调通道守卫 `guarded_sampling_callback` / `guarded_logging_callback`（1.12.0）

MCP 服务器还会主动向客户端发起请求或通知：`sampling/createMessage`（服务器请求宿主模型补全）与 `notifications/message`（服务器推送日志）。宿主把原始回调直接传给 `ClientSession` 会让不可信服务器内容进入模型上下文或宿主日志；rag-guard 1.12.0 提供两个零运行时依赖的包装器：

```python
from mcp import ClientSession
from rag_guard import Guard, guarded_logging_callback, guarded_sampling_callback, load_policy

guard = Guard(policy=load_policy("policy.json"))
session = ClientSession(
    read_stream,
    write_stream,
    sampling_callback=guarded_sampling_callback(handle_sampling, guard),
    logging_callback=guarded_logging_callback(handle_logging, guard),
)
```

- `guarded_sampling_callback(callback, guard, *, trace_id=None, server="mcp")`：先调用 `Guard.enforce_mcp_sampling` 执行可选的 `mcp.allowed_sampling_context` / `mcp.max_sampling_tokens` / `mcp.max_sampling_messages` / `mcp.max_sampling_request_bytes` / `mcp.allowed_sampling_tools` / `mcp.max_sampling_tools` / `mcp.allowed_sampling_tool_choices` 策略（1.34.0、1.39.0、1.40.0、1.43.0，违规在宿主回调前抛 `GuardDenied` 并审计 `mcp_access_denied`），并按 `mcp.trusted_tool_annotations` 过滤 sampling `tools` 中未受信任工具的 `annotations`；1.41.0 起对 sampling `messages` 内的内嵌内容块复用 `mcp.allowed_resources` / `mcp.blocked_mime_types` / `mcp.allowed_icon_urls` / `mcp.inspect_blob_resources` 边界（嵌套资源与资源链接 URI、MIME、`ResourceLink` 与 sampling `tools` 图标过滤、文本型 blob 解码脱敏与注入阻断），再对入站 `CreateMessageRequestParams` 以 `mcp_sampling` 标签走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描），脱敏参数重建为原始 pydantic 模型后交给内层回调；内层返回的 `CreateMessageResult` 再以 `mcp_sampling_result` 标签走同一套边界后回传服务器。入站注入在模型回调前抛 `GuardDenied`，出站注入在响应发出前抛 `GuardDenied`（MCP 会话向服务器回 JSON-RPC 错误，会话保持可用）；DLP 命中时脱敏后的模型/plain 数据传回，不回退原始对象。
- `guarded_logging_callback(callback, guard, *, trace_id=None, server="mcp")`：1.42.0 起先对 `LoggingMessageNotificationParams.data` 复用 MCP 内容边界（`ResourceLink.icons` 过滤、嵌套 `EmbeddedResource` / `ResourceLink` URI 白名单、内容块 MIME 黑名单、`mcp.inspect_blob_resources` 文本型 blob 解码脱敏与注入阻断，见 3.24 节），再以 `mcp_log` 标签走 `Guard.sanitize_tool_result`；任一拒绝（含注入命中）静默丢弃该通知（不调用内层回调、不向通知循环抛异常），DLP 命中时脱敏后重建参数模型再交给内层回调；可选 `server` 用于拒绝审计归属。
- 两个包装器均不 `import mcp`，通过 `model_dump` / `model_validate` 鸭子类型重建模型；`trace_id` 可传固定值串联审计。协议级案例见 [`MCP_SAMPLING_LOGGING_CASE.md`](MCP_SAMPLING_LOGGING_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖入站/出站 sampling 注入与密钥、logging 注入丢弃/密钥脱敏以及会话恢复）。

### 3.4 MCP 用户输入回调通道守卫 `guarded_elicitation_callback`（1.15.0 / 1.28.0）

MCP 服务器可通过 `elicitation/create` 主动请求宿主向用户收集输入：表单模式携带 `message` 与 `requestedSchema`，URL 模式携带 `message` 与 `url`。rag-guard 1.15.0 提供与采样/日志回调一致的零运行时依赖包装器：

```python
from mcp import ClientSession
from rag_guard import Guard, guarded_elicitation_callback, load_policy

guard = Guard(policy=load_policy("policy.json"))
session = ClientSession(
    read_stream,
    write_stream,
    elicitation_callback=guarded_elicitation_callback(
        handle_elicitation, guard, server="my-server"
    ),
)
```

- `guarded_elicitation_callback(callback, guard, *, trace_id=None, server="mcp")`：入站 `ElicitRequestFormParams` / `ElicitRequestURLParams` 先以 `mcp_elicitation` 标签走 `Guard.sanitize_tool_result`（DLP 脱敏 `message`、schema 元数据与 URL 凭据，再做提示注入扫描），脱敏参数重建为原始 pydantic 模型交给内层回调；内层返回的 `ElicitResult`（或 `ErrorData`）再以 `mcp_elicitation_result` 标签走同一套 DLP/注入边界后回传服务器。入站注入在宿主用户界面回调前抛 `GuardDenied`，出站注入在响应发出前抛 `GuardDenied`（MCP 会话向服务器回 JSON-RPC 错误且保持可用）；DLP 命中时脱敏后的模型/plain 数据传回，不回退原始对象。
- **URL 模式站点白名单（1.28.0）**：策略配置 `mcp.allowed_elicitation_urls` 后，`guarded_elicitation_callback` 对 `mode == "url"` 的入站请求先按 `mcp.allowed_elicitation_urls` 校验原始 `url`（精确 URI 或单个尾部 `*` 前缀，scheme 忽略大小写），越界时在宿主回调前抛 `GuardDenied`（`code="elicitation_url_not_allowed"`、`tool="mcp_elicitation_url"`），审计写 `mcp_access_denied`（`kind="elicitation_url"`，不记录原始 URL）；缺失/空白/非字符串 `url` 的 URL 模式请求同样失败关闭并记 `mcp_access_denied`（固定安全 `reason`）。允许的请求继续走 `mcp_elicitation` 的 DLP 与注入守卫；`mode="form"` 请求不受该白名单影响；`server` 必须是非空字符串（默认 `"mcp"`），未配置白名单时保持 1.15.0 行为。该白名单只校验服务器声明的 URL 字符串，不验证站点真实性、重定向或页面内容。
- 该包装器保护的是服务器请求与用户结果的传输内容，不校验 `requestedSchema` 业务合理性，不自动打开浏览器或放行 URL；用户确认、表单校验与 MCP 身份认证/授权仍由宿主负责。协议级案例见 [`MCP_ELICITATION_CASE.md`](MCP_ELICITATION_CASE.md) 与 [`MCP_ELICITATION_URL_CASE.md`](MCP_ELICITATION_URL_CASE.md)。

### 3.5 MCP 根目录回调通道守卫 `guarded_roots_callback`（1.16.0）

MCP 服务器还可通过 `roots/list` 反向请求宿主提供可访问的本地根目录（`Root(uri, name)`）。不可信服务器可借此枚举宿主的凭据目录或文件系统根路径，也可在请求 `_meta` 中携带提示注入，或通过恶意 `name`/`uri` 把密钥与注入带回模型上下文。rag-guard 1.16.0 提供与采样/日志/用户输入回调一致的零运行时依赖包装器：

```python
from mcp import ClientSession
from rag_guard import Guard, guarded_roots_callback, load_policy

guard = Guard(policy=load_policy("policy.json"))
session = ClientSession(
    read_stream,
    write_stream,
    list_roots_callback=guarded_roots_callback(handle_roots, guard),
)
```

- `guarded_roots_callback(callback, guard, *, trace_id=None)`：入站 `roots/list` 请求的 `context.meta`（请求 `_meta`）先以 `mcp_roots_request` 标签走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描）；命中 DLP 时用脱敏后的 `meta` 重建上下文再交给内层回调，重建失败 fail-closed 抛 `RuntimeError`，不把未脱敏的 `meta` 交给回调。内层回调返回的 `ListRootsResult` 先按策略 `mcp.allowed_roots` 过滤（仅保留 `uri` 为字符串且命中的 `Root`；精确 URI 或单个尾部 `*` 前缀通配，scheme 忽略大小写；空数组表示不暴露任何根；非 `Mapping` 或缺 `uri` 的条目丢弃），再以 `mcp_roots` 标签走 DLP/提示注入扫描，并用 `model_validate` 重建模型后回传服务器。入站注入在宿主 roots 回调前抛 `GuardDenied`，出站注入在响应发出前抛 `GuardDenied`（MCP 会话向服务器回 JSON-RPC 错误且保持可用）；DLP 命中时返回脱敏后的模型/plain 数据，不回退原始对象。
- `mcp.allowed_roots` 与 `mcp.allowed_resources` / `mcp.allowed_prompts` 相互独立，默认 `null` 不启用过滤（保留 1.15.0 行为）；配置后只控制 `roots/list` 出站暴露范围。白名单为 URI 字符串匹配，不做路径规范化（`..`、符号链接、URL 编码）解析，宿主应使用规范化后的根 URI 配置；`notifications/roots/list_changed` 通知由 1.18.0 的 `guarded_message_handler` 覆盖。协议级案例见 [`MCP_ROOTS_CASE.md`](MCP_ROOTS_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖根白名单过滤、入站 `_meta` 密钥脱敏/注入阻断、出站根密钥脱敏/注入阻断与阻断后会话恢复）。

### 3.6 MCP 通用服务端通知守卫 `guarded_message_handler`（1.18.0 / 1.26.0）

MCP 服务器会主动推送各类通知：`notifications/progress`（进度 `message`）、`notifications/resources/updated`（资源变化 `uri`）、`notifications/tools/list_changed` / `notifications/resources/list_changed` / `notifications/prompts/list_changed`（清单刷新）、`notifications/cancelled` 等。`ClientSession` 会把通知交给宿主的 `message_handler`；如果直接注册原始回调，不可信服务器可以把密钥字面量或提示注入放进进度消息或资源 URI，绕过 `guarded_logging_callback` 进入宿主 UI、日志或刷新逻辑。rag-guard 1.18.0 提供通用通知包装器：

```python
from mcp import ClientSession
from rag_guard import Guard, guarded_message_handler, load_policy

guard = Guard(policy=load_policy("policy.json"))
session = ClientSession(
    read_stream,
    write_stream,
    message_handler=guarded_message_handler(handle_message, guard, server="my-server"),
)
```

- `guarded_message_handler(callback, guard, *, trace_id=None, server="mcp")`：读取消息的序列化结构，若 `method` 以 `notifications/` 开头，则以 `mcp_notification` 标签走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描）。命中注入并阻断时静默丢弃通知（不调用内层回调、不向接收循环抛异常，与 MCP 通知语义一致）；命中 DLP 时用 `model_validate` 重建原始 pydantic 通知模型（重建失败回退已脱敏 plain 数据）再交给内层回调；非通知消息（未处理请求的 responder、异常等）原样透传。
- `notifications/progress` 的 `progressToken` 是 MCP 关联 ID 而不是凭据：包装器先把它移出键名 DLP，再单独对它的值做密钥形状/注入扫描并在重建时恢复原值，避免把正常进度关联 ID 误脱敏为 `[REDACTED]`。`notifications/message` 若同时注册了 `guarded_logging_callback` 与 `guarded_message_handler`，会分别以 `mcp_log` / `mcp_notification` 标签审计，宿主可按需选用。
- 协议级案例见 [`MCP_NOTIFICATION_CASE.md`](MCP_NOTIFICATION_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖进度通知重建与 `progressToken` 保留、进度密钥脱敏、进度注入静默丢弃、资源更新 URI 密钥脱敏、`tools/list_changed` 正常送达与丢弃后通知恢复）。
- **资源更新通知 URI 白名单校验（1.26.0）**：当策略配置 `mcp.allowed_resources` 时，`notifications/resources/updated` 的 `params.uri` 在通知 DLP/注入扫描之前先经 `Guard.enforce_mcp_access("resource", uri, server=server, trace_id=trace_id)` 校验；越界 URI 的通知静默丢弃（不调用内层回调、不抛入接收循环）并记录 `mcp_access_denied`（`kind="resource"`、`code="resource_not_allowed"`，不记录原始 URI）。缺失/空白/非字符串 URI 的畸形资源更新通知同样丢弃并记 `mcp_access_denied`（`reason="MCP resource update notification has no usable uri"`）。允许的 URI 继续走 `mcp_notification` 的 DLP 脱敏与注入阻断；`server` 必须是非空字符串（默认 `"mcp"`），未配置白名单时保持 1.18.0 行为。

### 3.7 MCP 资源订阅通道守卫 `GuardedMCPClient.subscribe_resource` / `unsubscribe_resource`（1.19.0）

MCP 客户端可以主动订阅资源更新：发送 `resources/subscribe` 后，服务器会在资源变化时推送 `notifications/resources/updated`（通知载荷由 1.18.0 的 `guarded_message_handler` 守卫）。如果只包 `read_resource` 而不包订阅请求，调用方可以绕过 `mcp.allowed_resources` 白名单订阅任意资源；未包装的 `resources/unsubscribe` 也会把任意 URI 发给服务器。rag-guard 1.19.0 在 `GuardedMCPClient` 上补齐订阅生命周期入口：

```python
client = GuardedMCPClient(session, guard, server="my-mcp")
await client.subscribe_resource("file:///workspace/safe/notes.md")
await client.unsubscribe_resource("file:///workspace/safe/notes.md")
```

- `subscribe_resource(uri, *, trace_id=None)` / `unsubscribe_resource(uri, *, trace_id=None)`：拒绝空白 `uri`（`ValueError`），先通过 `Guard.enforce_mcp_access("resource", uri, server=..., trace_id=...)` 校验 `mcp.allowed_resources`（精确 URI 或尾部 `*` 前缀，scheme 大小写不敏感）；白名单外目标在 MCP I/O 前抛 `GuardDenied(code="resource_not_allowed")` 并写 `mcp_access_denied`（只记 `server`/`kind`/`code`/`reason`，不记录原始 URI），服务器不会收到对应请求。通过后调用 session 的 `subscribe_resource` / `unsubscribe_resource`，返回结果以 `mcp_resource` 标签经 `Guard.sanitize_tool_result` 处理为 plain 数据（标准 `EmptyResult` 为 `{}`）。
- 订阅成功后触发的 `notifications/resources/updated` 仍需宿主把 `guarded_message_handler` 注册到 `ClientSession.message_handler`（见 3.6 节）；二者组合覆盖“订阅权限”与“通知内容”两个边界。协议级案例见 [`MCP_SUBSCRIPTION_CASE.md`](MCP_SUBSCRIPTION_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖允许订阅并收到资源更新通知、白名单外订阅/退订在服务器 I/O 前拒绝、允许退订与恢复、审计不记录被拒 URI）。

### 3.8 MCP 服务端 JSON-RPC 错误通道守卫（1.20.0）

MCP 服务器可以用 JSON-RPC error 响应拒绝客户端请求：官方 SDK 客户端会将其转为 `McpError`，携带服务端可控的 `error.message` / `error.data`。如果宿主把异常文本展示给模型、写入日志或作为下一轮上下文，服务端就能在错误消息里返回密钥或提示注入，绕过只包成功结果的内容守卫。rag-guard 1.20.0 在 `GuardedMCPClient` 的每个 session 调用外统一包一层错误通道守卫：

```python
try:
    await client.read_resource("file:///workspace/doc.md")
except GuardDenied as exc:      # 服务端错误含注入时
    ...                         # exc.decision.tool == "mcp_error"
except Exception as exc:        # 普通 McpError：密钥已脱敏，类型保持不变
    ...
```

- 捕获类型按鸭子类型识别（继承链中类名为 `McpError` 且错误对象含 `code` / `message`），不引入 `mcp` 运行时依赖；`error.message` 与 `error.data`（pydantic 模型先转 plain）组成 `{code, message, data}` 以 `mcp_error` 标签交给 `Guard.sanitize_tool_result`。
- DLP 命中时就地更新 `error.message` / `error.data` 与 `exc.args`（保持原 `McpError` 类型，`str(exc)` 同步脱敏；只读错误对象回退用 `model_copy` 重建异常），写 `dlp_redaction`（`tool="mcp_error"`）；注入命中时抛 `GuardDenied(code="tool_output_blocked")` 并写 `tool_output_blocked`（`tool="mcp_error"`），不把原始错误交给宿主；无命中时原样返回同一异常、不写额外审计。
- 协议级案例见 [`MCP_ERROR_CASE.md`](MCP_ERROR_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖错误消息与 `data` 密钥脱敏、错误 `data` 注入阻断、普通错误保留与阻断后恢复读取、审计不落原始密钥/注入文本）。

### 3.9 MCP 分页清单通道守卫（1.21.0）

MCP 的 `tools/list` / `resources/list` / `prompts/list` / `resources/templates/list` 通过 `nextCursor` 分页。只检查第一页时，恶意服务器可把投毒工具描述、提示词或资源元数据放在后续页；宿主若绕过包装器用原始 session 翻页同样会漏检。rag-guard 1.21.0 让 `GuardedMCPClient` 的四个 list 方法自动拉取全部分页并在返回前统一守卫：

```python
tools = await client.list_tools(trace_id="list-tools")       # 自动合并所有页并扫描整个清单
resources = await client.list_resources(max_pages=20)        # 合并所有页后过滤/脱敏/注入检查
```

- `list_tools` / `list_resources` / `list_prompts` / `list_resource_templates` 接受可选 `max_pages`（默认用构造参数 `GuardedMCPClient(..., max_pages=100)`，须为正整数）；每页调用先经 `_call_session`（`McpError` 仍走 `mcp_error` 通道），沿 `nextCursor`（兼容 `next_cursor`）继续请求直到无下一页，再把各页 `tools` / `resources` / `prompts` / `resourceTemplates` 列表拼接为完整结果并移除 `nextCursor`。
- 合并后执行与单页完全一致的边界：`list_tools` 对整个合并清单运行 `enforce_tool_manifest`（工具描述注入阻断与固定指纹按完整清单计算）；资源/提示词/模板先按 `allowed_resources` / `allowed_prompts` 过滤，再以 `mcp_resource` / `mcp_prompt` 标签做 DLP 脱敏与提示注入阻断。任何后续页命中都在返回前抛 `GuardDenied`，不把前序页传给宿主。
- 防御恶意分页循环：重复 cursor（含与当前 cursor 相同）、空/非字符串 `nextCursor`、页数超过 `max_pages` 均抛 `ValueError` 停止，不返回部分结果；`max_pages <= 0` 或布尔值在构造/调用时立即抛 `ValueError`。
- 协议级案例见 [`MCP_PAGINATION_CASE.md`](MCP_PAGINATION_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖第二页投毒工具清单/提示词阻断、第二页资源与模板合并过滤、第二页资源描述密钥脱敏、`nextCursor` 移除与审计）。

### 3.10 MCP 初始化握手响应守卫（1.22.0）

MCP 的 `initialize` 响应里，服务器可返回自由文本 `instructions` 以及 `serverInfo.name` / `version` / `websiteUrl` 等元数据；宿主常把 `instructions` 拼进系统提示词。rag-guard 1.22.0 新增 `GuardedMCPClient.initialize()`，把握手响应也当成不可信服务端内容处理：

```python
client = GuardedMCPClient(session, guard, server="my-server")
init_result = await client.initialize(trace_id="mcp-init")  # 先守卫，再交给宿主
```

- `initialize(*, trace_id=None)` 通过 `_call_session("initialize")` 调用底层 session，初始化失败返回的 JSON-RPC `McpError` 仍按 `mcp_error` 通道脱敏/阻断。
- 成功响应 `_to_plain` 后以 `mcp_initialize` 标签交给 `Guard.sanitize_tool_result`：递归覆盖 `instructions`、`serverInfo`、`capabilities`、`_meta` 中的字符串/结构化值；DLP 命中时脱敏并用 `_rebuild_like` 按原类型 `model_validate` 重建（失败回退已脱敏 plain 数据）；提示注入命中时抛 `GuardDenied(code="tool_output_blocked", tool="mcp_initialize")`，宿主拿不到原始 `InitializeResult`。
- 宿主必须先构造 `GuardedMCPClient` 再调用 `await client.initialize()`；若先调用原始 `await session.initialize()`，握手响应已经离开守卫范围。
- 协议级案例见 [`MCP_INITIALIZE_CASE.md`](MCP_INITIALIZE_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖正常握手透传与会话可用、`instructions` 密钥脱敏、`serverInfo.websiteUrl` 密钥脱敏、投毒 `instructions` 阻断及阻断后会话仍可调用工具）。

### 3.11 MCP 资源读取返回 URI 白名单校验（1.23.0）

`read_resource(uri)` 在发请求前已用 `mcp.allowed_resources` 校验请求 URI，但 `resources/read` 响应中的 `contents[*].uri` 由服务器控制；服务器可以对允许的请求返回越界或被篡改的 URI 元数据。rag-guard 1.23.0 在拿到响应后补上返回 URI 校验：

- 仅当策略配置了 `mcp.allowed_resources` 且响应 `contents` 为列表时生效；对每个元素读取字符串 `uri`，若与请求 URI 相同则跳过，否则调用 `Guard.enforce_mcp_access("resource", content_uri, server=..., trace_id=...)` 按与列表过滤相同的允许模式（精确或尾部 `*` 前缀，scheme 大小写不敏感）校验。
- 任一分块越界（包括“允许分块 + 越界分块”的混合响应）立即抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")` 并写 `mcp_access_denied`（`kind="resource"`、`code="resource_not_allowed"`，不记录原始越界 URI）；整次读取不返回部分 `contents`。允许的不同 URI 分块可通过，再按原有 `mcp_resource` 通道做 DLP 脱敏与注入阻断。
- 协议级案例见 [`MCP_RESOURCE_URI_CASE.md`](MCP_RESOURCE_URI_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖多分块允许、单分块 URI 越界阻断、混合越界阻断、允许内容密钥脱敏、允许内容注入阻断、服务器侧读取计数与审计脱敏）。

### 3.12 MCP 工具与提示词嵌入资源引用 URI 校验（1.25.0）

工具结果 `CallToolResult.content` 与提示词消息 `PromptMessage.content` 都可能携带 `EmbeddedResource`（`type="resource"`，内层 `resource.uri`）或 `ResourceLink`（`type="resource_link"`，顶层 `uri`）。rag-guard 1.25.0 在 `call_tool` 与 `get_prompt` 的返回通道上复用 `mcp.allowed_resources` 白名单检查嵌入引用：

- 结果经 `_to_plain` 后、`Guard.sanitize_tool_result` 之前，递归遍历 mapping/list：`type == "resource"` 取 `resource.uri`，`type == "resource_link"` 取 `uri`；对每个非空字符串 URI 调用 `Guard.enforce_mcp_access("resource", uri, server=..., trace_id=...)`。未配置 `mcp.allowed_resources` 时跳过（保持原行为）。
- 任一嵌入引用越界（含允许与越界引用混合的返回）立即抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")` 并写 `mcp_access_denied`（不记录原始越界 URI），整次调用 fail-closed、不返回部分内容；允许引用通过后，工具结果/提示词内容仍按对应的 `call_tool` 工具名或 `mcp_prompt` 标签做 DLP 与注入阻断。
- 协议级案例见 [`MCP_EMBEDDED_URI_CASE.md`](MCP_EMBEDDED_URI_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖工具结果与提示词消息中允许/越界/混合 `EmbeddedResource` 与 `ResourceLink`、允许内容密钥脱敏与审计脱敏）。

### 3.13 MCP 资源更新通知 URI 白名单校验（1.26.0）

`notifications/resources/updated` 的 `params.uri` 由服务器决定，即使宿主只订阅允许资源，恶意服务器仍可推送越界 URI 的通知。rag-guard 1.26.0 在 `guarded_message_handler` 的通用通知守卫前增加资源更新 URI 白名单边界：

- 仅当策略配置了 `mcp.allowed_resources` 且通知方法为 `notifications/resources/updated` 时生效：先读取 `params.uri`，调用 `Guard.enforce_mcp_access("resource", uri, server=server, trace_id=trace_id)`（沿用精确 URI 或尾部 `*` 前缀、scheme 大小写不敏感的同一规则）。
- 越界 URI 立即抛 `GuardDenied` 并被包装器捕获：通知静默丢弃、不调用宿主 `message_handler`、不向接收循环抛异常；审计由 `enforce_mcp_access` 写 `mcp_access_denied`（不记录原始 URI）。缺失或非法的 `uri` 同样丢弃并写 `mcp_access_denied`（固定安全 `reason`）。允许的 URI 继续以 `mcp_notification` 标签做 DLP 脱敏与注入阻断。
- `server` 为 `guarded_message_handler` 的可选关键字参数（默认 `"mcp"`，必须是非空字符串），建议与 `GuardedMCPClient(..., server=...)` 使用同一接入名，便于审计关联。未配置 `mcp.allowed_resources` 时行为不变。
- 协议级案例见 [`MCP_RESOURCE_UPDATE_CASE.md`](MCP_RESOURCE_UPDATE_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖允许 URI 通知送达、越界 URI 与越界带密钥 URI 丢弃、允许带密钥 URI 脱敏、进度通知对照、丢弃后恢复与审计脱敏）。

### 3.14 MCP 每请求进度回调守卫 `guarded_progress_callback`（1.27.0）

MCP `ClientSession.call_tool(..., progress_callback=cb)` 在接收循环里直接调用宿主回调，早于 `message_handler` 分发；只保护通知处理器会让进度 `message` 成为一条旁路。rag-guard 1.27.0 增加独立包装器并接入 `GuardedMCPClient.call_tool`：

```python
from rag_guard import guarded_progress_callback

async def on_progress(progress, total, message):
    ...

client = GuardedMCPClient(session, guard, server="my-server")
await client.call_tool(
    "long_task", {}, progress_callback=on_progress, trace_id="trace-1"
)
# 直接使用 ClientSession 而非 GuardedMCPClient 时：
# safe_cb = guarded_progress_callback(on_progress, guard, trace_id="trace-1")
```

- `guarded_progress_callback(callback, guard, *, trace_id=None)`：`message is None` 时直接透传；否则以 `mcp_progress` 标签执行 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描）。命中注入时捕获 `GuardDenied` 并静默返回 `None`（内层回调不执行，不向 SDK 接收循环抛异常）；`progress`/`total` 数值原样传递给内层回调；非 callable 回调在构造时抛 `TypeError`。
- `GuardedMCPClient.call_tool` 的 `progress_callback` 为可选关键字参数（默认 `None`）；传入时自动用调用决策的 `trace_id` 包装，未传入时不向底层 `session.call_tool` 传递该关键字参数。工具结果仍继续走嵌入资源 URI 校验、DLP 与注入阻断。
- 协议级案例见 [`MCP_PROGRESS_CASE.md`](MCP_PROGRESS_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖正常进度送达与数值保留、含合成密钥进度消息脱敏、提示注入进度消息静默丢弃、丢弃后恢复与审计脱敏）。

### 3.15 MCP URL 模式 elicitation 站点白名单（1.28.0）

URL 模式 `elicitation/create` 的 `params.url` 由服务器决定，宿主通常会向用户展示并引导点击；仅做 DLP/注入守卫无法阻止钓鱼域名或内网 URL。rag-guard 1.28.0 在 `guarded_elicitation_callback` 入站参数交给宿主前增加可选的站点白名单：

- 仅当策略配置了 `mcp.allowed_elicitation_urls` 且入站参数 `mode == "url"` 时生效：对原始 `url` 调用 `Guard.enforce_mcp_access("elicitation_url", url, server=server, trace_id=trace_id)`（复用精确 URI/尾部 `*` 前缀与 scheme 大小写不敏感规则）。越界时抛 `GuardDenied`（`code="elicitation_url_not_allowed"`、`tool="mcp_elicitation_url"`），宿主回调不执行，MCP 会话向服务器回 JSON-RPC 错误并保持可用；审计 `mcp_access_denied`（`kind="elicitation_url"`，不落原始 URL）。缺失/空白/非字符串 URL 同样失败关闭并记 `mcp_access_denied`（`reason="MCP URL elicitation has no usable url"`）。
- 允许的 URL 请求继续以 `mcp_elicitation` 标签做 DLP 脱敏（含 URL 中 token）与提示注入阻断；`mode="form"` 表单模式不受该白名单影响。`mcp.allowed_elicitation_urls` 默认 `null` 不启用，空数组拒绝全部 URL 模式请求；每项必须是含 `://` 的 URI，允许单个尾部 `*`，不做路径规范化或重定向解析。
- `guarded_elicitation_callback` 新增可选关键字参数 `server="mcp"`（必须非空），建议与 `GuardedMCPClient(..., server=...)` 一致以便审计关联。
- 协议级案例见 [`MCP_ELICITATION_URL_CASE.md`](MCP_ELICITATION_URL_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖允许 URL 送达、越界/越界带密钥 URL 在回调前拒绝并回 JSON-RPC 错误、允许带密钥 URL 脱敏、拒绝后恢复与审计脱敏）。

### 3.16 MCP 服务端元数据图标 URL 白名单（1.30.0）

MCP 服务器可在 `serverInfo`、工具、资源、资源模板、提示词以及 `ResourceLink` 内容块上附带 `icons`（每项含 `src` URL）。宿主 UI 常会自动加载图标，恶意服务器可借此让客户端直接请求追踪像素或内网地址；DLP/注入扫描无法阻止客户端渲染阶段的 URL 外连。rag-guard 1.30.0 增加可选图标 URL 白名单：

- 策略字段 `mcp.allowed_icon_urls` 默认 `null` 不启用；每项必须含 `://`，允许单个尾部 `*` 前缀通配，scheme 比较忽略大小写，空数组移除所有图标。`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步；`Guard.mcp_target_allowed("icon_url", src)` 可单独查询。
- `GuardedMCPClient` 在 `initialize()` 重建 `InitializeResult` 前过滤 `serverInfo.icons`；`list_tools()` 在清单扫描/指纹校验后过滤各工具 `icons`；`list_resources()`、`list_resource_templates()`、`list_prompts()` 在访问白名单过滤后过滤各条目 `icons`；`call_tool()` 与 `get_prompt()` 递归过滤 `type == "resource_link"` 内容块的 `icons`。
- 仅保留 `src` 为非空字符串且通过白名单的图标映射；越界图标静默移除、不写审计（不落原始 URL）。当白名单启用时，`icons` 不是列表或条目不是对象/缺 `src` 的畸形元数据 fail-closed 移除。未配置白名单时保持原行为不改动图标。
- 过滤在 `Guard.sanitize_tool_result` 之前执行，保留的允许图标 URL 仍参与 DLP 脱敏（如 query token 替换为 `[REDACTED]`）与提示注入扫描。该白名单只约束服务器声明的图标 `src` 字符串，不验证站点可信度、重定向或图片内容；`serverInfo.websiteUrl` 等普通链接不在该字段范围。
- 协议级案例见 [`MCP_ICON_URL_CASE.md`](MCP_ICON_URL_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖 `serverInfo`/工具/资源/模板/提示词/`ResourceLink` 图标过滤、允许带密钥 URL 脱敏、越界图标不泄露、审计与恢复）。

### 3.17 MCP 有效内容 MIME 类型阻断（1.31.0）

MCP 服务器的资源、资源模板、图标、`resources/read` 返回内容，以及 `tools/call` / `prompts/get` 结果内容块都带有服务器声明的 `mimeType`。宿主 UI 或富文本渲染器可能把 `text/html`、`image/svg+xml`、`application/javascript` 等主动内容当作页面或脚本渲染，造成追踪像素、SSRF、XSS 或本地文件读取；仅做 DLP/注入扫描无法阻止渲染阶段执行。rag-guard 1.31.0 增加可选 MIME 类型阻断策略：

- 策略字段 `mcp.blocked_mime_types` 默认 `null` 不启用；空数组不阻断任何 MIME；每项必须是精确 `type/subtype`（不支持通配符 `*`），解析时忽略 `;` 参数、去空白、转小写并去重排序（如 `TEXT/HTML; charset=utf-8` -> `text/html`）。`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步；`Guard.mcp_mime_type_allowed(mime)` 与 `Guard.enforce_mcp_mime_type(mime, server=..., trace_id=...)` 提供独立查询/强制拒绝（拒绝码 `mime_type_blocked`、工具标签 `mcp_mime_type`、审计 `mcp_access_denied` 的 `kind="mime_type"`，不记录原始 MIME）。
- 列表过滤：`list_resources()` / `list_resource_templates()` 移除 `mimeType` 被阻断的条目；各元数据图标（`serverInfo.icons`、工具、资源、资源模板、提示词、`ResourceLink.icons`）移除 `mimeType` 被阻断的图标，与 `mcp.allowed_icon_urls` 同时配置时两者同时生效；畸形 `icons` 在任一图标策略启用时 fail-closed 移除。
- 内容阻断：`read_resource()` 遍历 `contents[*].mimeType`，任一分块被阻断立即整次 fail-closed；`call_tool()` / `get_prompt()` 只检查返回内容块（`image`、`audio`、`resource_link` 顶层 `mimeType` 与 `resource` 内 `EmbeddedResource.resource.mimeType`），任一命中同样整次阻断。缺失、空白或非字符串 `mimeType` 不阻断；`structuredContent` 等非 MCP 内容块元数据不按内容 MIME 检查。
- 比较时忽略参数与大小写（`text/html; charset=utf-8`、`TEXT/HTML` 均命中 `text/html`）。`mcp.blocked_mime_types` 只在响应到达宿主后起作用；需要 I/O 前拦截应使用 `mcp.allowed_resources` 或宿主权限控制。该策略只按服务器声明的 MIME 字符串匹配，不做内容嗅探/魔数验证，宿主渲染前仍应启用 CSP、禁用 `innerHTML` 并隔离 iframe。
- 协议级案例见 [`MCP_MIME_CASE.md`](MCP_MIME_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖列表/图标 MIME 过滤、`read_resource`/`call_tool`/`get_prompt` 阻断与恢复、服务器读取计数与审计脱敏）。

### 3.18 MCP 服务端 sampling 上下文与 token 策略（1.34.0）

MCP 服务器可通过 `sampling/createMessage` 请求宿主模型补全，请求中的 `includeContext` 与 `maxTokens` 均由不可信服务器控制。rag-guard 1.34.0 在 `guarded_sampling_callback` 进入 DLP/注入守卫之前执行两项可选策略：

- 策略字段 `mcp.allowed_sampling_context`（默认 `null` 不启用）：允许的 `includeContext` 数组，条目必须是 `none`、`thisServer`、`allServers` 之一，解析时去重排序。请求缺失 `includeContext` 或值为 `None` 按 `none` 处理；非字符串、非法值或不在允许集合内抛 `GuardDenied(code="sampling_context_blocked", tool="mcp_sampling")`，写 `mcp_access_denied`（`kind="sampling_context"`，不记录原始上下文值）。
- 策略字段 `mcp.max_sampling_tokens`（默认 `null` 不启用）：正整数上限；请求 `maxTokens` 必须为正整数且不大于上限（缺失、布尔值、字符串、0、负数、超限均拒绝），否则抛 `GuardDenied(code="sampling_tokens_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_tokens"`，不记录原始请求参数）。
- `Guard.enforce_mcp_sampling(params, server="mcp", trace_id=None)` 提供独立策略判定；`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步。`guarded_sampling_callback(..., server="mcp")` 在策略通过后继续执行既有 `mcp_sampling` / `mcp_sampling_result` DLP 脱敏与提示注入扫描；策略拒绝时宿主回调与模型都不会收到请求，MCP 会话保持可用。放行指标规则为 `sampling_policy`，允许审计仅在 `audit.log_allowed` 开启时记录。
- 仅校验服务器声明的 `includeContext` 与 `maxTokens`，不限制 `modelPreferences`、`temperature`、`systemPrompt` 或 `messages` 的自然语言文本（1.43.0 第 3.25 节的 `max_sampling_messages` / `max_sampling_request_bytes` 可限制消息数量与整次请求体积），也不约束 `toolChoice` 内容（`messages` 内嵌资源/链接 URI、MIME、图标与文本型 blob 由 1.41.0 第 3.23 节内容边界约束，`tools` 列表由 1.39.0 第 3.21 节策略约束，`toolChoice.mode` 由 1.40.0 第 3.22 节策略按允许模式约束），也不代表宿主模型实际账单上限；绕开 `guarded_sampling_callback` 直接使用原始 session 回调不在范围。协议级案例见 [`MCP_SAMPLING_POLICY_CASE.md`](MCP_SAMPLING_POLICY_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖允许边界、缺失上下文、`allServers` 与超限 token 拒绝、宿主回调零触达与恢复）。

### 3.19 MCP 工具注解信任白名单（1.35.0）

MCP `tools/list` 的每个工具可携带服务器声明的 `ToolAnnotations`（`readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint`、`title`）。宿主 UI 常把 `readOnlyHint=true` 当作只读/可自动批准信号，但该声明完全来自不可信服务器。rag-guard 1.35.0 新增可选信任白名单：

- 策略字段 `mcp.trusted_tool_annotations` 默认 `null` 不启用；配置为工具名数组时启用，条目规则与 `allowed_prompts` 一致（非空、无空白/控制字符、不支持 `*` 通配，去重排序）；空数组 `[]` 启用并移除所有工具注解。`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步。
- `GuardedMCPClient.list_tools()` 在跨页合并并执行 `enforce_tool_manifest()` 后应用 `_filter_tool_annotations()`：不在白名单中的工具（包括名称缺失/非字符串）复制映射并移除 `annotations` 字段，非映射的畸形 `annotations` 同样移除；白名单内工具原样保留注解。过滤不修改 session 返回的原始对象，不产生 `GuardDenied` 或审计事件。
- 仅控制 `tools/list` 的 `annotations` 元数据；工具调用仍由 `tools` 策略与 `call_tool` 边界控制，描述/`inputSchema` 仍走工具清单注入扫描与指纹漂移校验。白名单表达信任而非行为验证，服务器仍可能虚报注解；绕过 `GuardedMCPClient.list_tools()` 直接调用原始 session 不在保护范围。协议级案例见 [`MCP_ANNOTATIONS_CASE.md`](MCP_ANNOTATIONS_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖受信任注解保留、未受信任工具 `readOnlyHint`/破坏性/标题注解剥离、未受信任工具仍可调用与零拒绝审计）。


### 3.20 MCP 文本型 Blob 资源解码检查与 MIME 感知结构化脱敏（1.36.0，1.37.0 增加结构化脱敏）

MCP 的 `BlobResourceContents`（`resources/read` 的 `contents[*]`，以及工具结果/提示词消息中 `EmbeddedResource.resource`）用 base64 承载资源。外层 `sanitize_tool_result()` 只能看到 base64 字符串：base64 包裹的注入文本可被扫描器现有编码层拦截，但 base64 内的结构化凭据字段（例如 `application/json` 中的 `password`）不会被结构化 DLP 识别，解码后仍是明文。rag-guard 1.36.0 增加可选解码检查，1.37.0 补上 YAML/CSV/TSV/form-urlencoded 的 MIME 感知结构化脱敏：

- 策略字段 `mcp.inspect_blob_resources` 默认 `false` 不启用（保持旧行为：blob 原样返回）；必须是布尔值，`1` / `"yes"` 会被策略解析拒绝。`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步。
- 启用后，`read_resource()` 检查 `contents[*]`，`call_tool()` / `get_prompt()` 检查 `content` / `messages[*].content` 中 `type="resource"` 的 `EmbeddedResource.resource`；其他字段（如 `structuredContent`、普通文本块）不按资源 blob 解码。
- 仅处理文本型 MIME：`text/*`、`application/json`、`application/xml`、`application/javascript`、`application/ecmascript`、`application/yaml` / `x-yaml`、`application/toml`、`application/x-ndjson`、`application/csv`、`application/tab-separated-values`、`application/x-www-form-urlencoded`、`application/sql`、`application/graphql`，以及任意 `+json` / `+xml` / `+yaml` 后缀；比较忽略大小写与 `; charset=...` 参数。缺 MIME、`application/octet-stream` 等非文本类型不检查。
- base64 解码兼容标准/URL-safe 字母表、空白与省略填充；解码后必须为严格 UTF-8。文本型 blob 的 `blob` 非字符串、非法 base64 或非 UTF-8 字节按 fail-closed 抛 `GuardDenied(code="mcp_blob_decode_failed", tool="mcp_blob_resource")`，写 `mcp_access_denied`（`kind="blob_resource"`，不记录原始 blob）。
- MIME 感知结构化脱敏（1.37.0）：`application/yaml` / `text/yaml` / `application/x-yaml` / `text/x-yaml` / `+yaml` 走 `redact_yaml_like_fields`（块映射凭据键、flow/显式键等）；`text/csv` / `application/csv` 用逗号分隔、`text/tab-separated-values` / `application/tab-separated-values` / `text/tsv` 用制表符分隔走 `redact_csv_like_fields`（凭据列）；`application/x-www-form-urlencoded` 走 `redact_form_urlencoded`（凭据字段值）。脱敏命中写 `dlp_redaction`（`source="mcp_blob"`、`tool="mcp_blob_resource"`），随后调用 `Guard.enforce_tool_result_injection(..., tool="mcp_blob_resource")` 执行 `tool_results` 提示注入策略，不重复跑 DLP。
- 其他文本型 blob（JSON/XML/纯文本等）交给 `Guard.sanitize_tool_result(..., tool="mcp_blob_resource")`：普通文本 secret 形状与内嵌 JSON/XML 字段按现有 DLP 脱敏，提示注入按 `tool_results` 策略阻断（`code="tool_output_blocked"`）。只有脱敏后文本变化才重新编码 blob，未变化时保留服务器原始 base64 字符串。
- 协议级案例见 [`MCP_BLOB_CASE.md`](MCP_BLOB_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖 JSON/文本 secret、YAML/CSV/TSV/form 凭据脱敏重编码、二进制/缺 MIME 不变、注入阻断、非法 base64 fail-closed、工具/提示词嵌入 blob、`structuredContent` 不变、服务器读取计数与审计脱敏）。

### 3.21 MCP sampling 工具定义策略与采样工具注解过滤（1.39.0）

MCP `sampling/createMessage` 请求除 `includeContext` 与 `maxTokens` 外，还可携带服务器控制的 `tools` 列表，让宿主模型在采样过程中看到/调用工具定义。恶意或失配服务器可注入未授权工具、重复工具名、超大工具列表或伪造的 `ToolAnnotations`（`readOnlyHint=true` 等），绕过仅面向 `tools/list` 的 `trusted_tool_annotations`。rag-guard 1.39.0 在宿主 sampling 回调前增加可选工具策略，并复用注解信任白名单过滤采样工具定义：

- 策略字段 `mcp.allowed_sampling_tools` 默认 `null` 不启用；配置为数组时按精确工具名允许服务器声明在 sampling `tools` 中的工具（非空、无空白/控制字符、不支持 `*` 通配，去重排序）；空数组 `[]` 启用并拒绝所有服务器提供的采样工具（无 `tools` 或空数组仍放行）。`mcp.max_sampling_tools` 默认 `null` 不启用；配置后必须是正整数，限制 sampling `tools` 数组长度。
- `Guard.enforce_mcp_sampling(params, server="mcp", trace_id=None)` 在任一工具策略启用时校验 `tools`：非列表、条目非映射、`name` 缺失/空白/非字符串、重复工具名、数量超过 `max_sampling_tools` 或工具名不在 `allowed_sampling_tools` 内均 fail-closed，抛 `GuardDenied(code="sampling_tools_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_tools"`，不记录原始工具名/描述/请求载荷）；拒绝发生在宿主 sampling 回调与 DLP/注入扫描之前，MCP 会话保持可用。
- `guarded_sampling_callback` 在策略通过后、`mcp_sampling` DLP/注入守卫前，按 `mcp.trusted_tool_annotations` 过滤 sampling `tools`：仅名称精确命中的工具保留服务器声明的 `annotations`，其余工具复制映射并移除 `annotations`（含畸形非映射值），不修改原始请求对象；`list_tools` 与 sampling 回调共用同一过滤实现，关闭 `trusted_tool_annotations` 时保持原行为。
- 工具策略只校验 `tools` 列表与名称/数量，不校验工具 `inputSchema`/`description` 语义；`toolChoice.mode` 由 1.40.0 第 3.22 节策略另行按允许模式约束，sampling `messages` 内嵌内容块由 1.41.0 第 3.23 节内容边界约束；`description` 等字符串仍由后续 `mcp_sampling` DLP/注入守卫扫描并可能以 `tool_output_blocked` 阻断。直接绕过 `guarded_sampling_callback` 调用原始 `ClientSession` 回调不在覆盖范围；策略也不代表宿主模型实际账单/权限上限。
- 协议级案例见 [`MCP_SAMPLING_TOOLS_CASE.md`](MCP_SAMPLING_TOOLS_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖允许工具与注解过滤、未授权/超量/重复工具拒绝、注入描述阻断、宿主回调零触达、审计脱敏与恢复）。

### 3.22 MCP sampling 工具选择模式策略（1.40.0）

MCP `sampling/createMessage` 在携带 `tools` 时还可用 `toolChoice.mode` 控制模型如何使用工具：`none` 禁止调用、`required` 强制至少调用一次、`auto` 由模型自行决定（缺失 `toolChoice` 或 `mode` 按默认 `auto` 处理）。该字段与 `tools` 一样由不可信服务器控制：即使宿主只打算做文本采样，服务器也可用 `required` 强迫模型进入工具调用流程。rag-guard 1.40.0 增加可选模式白名单：

- 策略字段 `mcp.allowed_sampling_tool_choices` 默认 `null` 不启用；配置为数组时只允许列出的模式，条目必须是 `auto`、`required`、`none` 之一（区分大小写，解析时去重排序）；空数组 `[]` 启用并拒绝所有 sampling 请求（包括缺失 `toolChoice` 的默认 `auto`）。`MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp` 同步。
- `Guard.enforce_mcp_sampling(params, server="mcp", trace_id=None)` 在策略启用时计算有效模式：`toolChoice` 缺失或为 `None`、或 `toolChoice` 为映射但 `mode` 缺失或为 `None` 时按 `auto`；`toolChoice` 非映射、`mode` 非字符串、未知模式或不在白名单内均 fail-closed，抛 `GuardDenied(code="sampling_tool_choice_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_tool_choice"`，原因固定，不记录原始 `toolChoice`、模式值或请求载荷）。
- 与 `mcp.allowed_sampling_tools` / `mcp.max_sampling_tools` 同时配置时按既有顺序同时生效：先校验 `tools` 再校验 `toolChoice`；任一拒绝都发生在宿主 sampling 回调、注解过滤与 `mcp_sampling` DLP/注入扫描之前，MCP 会话保持可用。通过后继续原有 `guarded_sampling_callback` 流程，`toolChoice` 原样到达宿主。
- 只校验 `toolChoice.mode`；不校验 `toolChoice` 其他未知键（保持协议向前兼容），不强制 `required` 必须携带非空 `tools`，也不代表宿主模型真的遵从 `toolChoice` 或宿主已授权执行模型返回的工具调用；官方 MCP Python SDK 客户端会在回调前拒绝非法字面量模式，`Guard.enforce_mcp_sampling()` 对自定义/旧版 session 直传的畸形 plain 数据仍 fail-closed。绕开 `guarded_sampling_callback` 直接使用原始 `ClientSession` 回调不在保护范围。
- 协议级案例见 [`MCP_SAMPLING_TOOL_CHOICE_CASE.md`](MCP_SAMPLING_TOOL_CHOICE_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖缺失 `toolChoice` 按默认 `auto` 放行、`none` / `auto` 放行、`required` 在宿主回调前拒绝、`auto`/`none` 原样到达宿主、审计脱敏与恢复）。

### 3.23 MCP sampling 消息内嵌内容块守卫（1.41.0）

MCP `sampling/createMessage` 的 `messages` 由不可信服务器控制：`SamplingMessage.content` 除文本外可为内容块列表，`ToolResultContent.content` 还可嵌套 `EmbeddedResource`、`ResourceLink`、`ImageContent` 等块。此前资源 URI 白名单、MIME 黑名单、图标过滤与 blob 解码检查只覆盖工具结果、资源读取与提示词结果，采样消息内的嵌套块可绕过这些边界。rag-guard 1.41.0 把同一组既有策略复用到 sampling `messages`，不新增配置字段：

- `guarded_sampling_callback` 在 `Guard.enforce_mcp_sampling()` 策略校验之后、`mcp_sampling` DLP/注入扫描与宿主回调之前处理 sampling `messages`：递归收集所有 `EmbeddedResource.resource.uri` 与 `ResourceLink.uri`，按 `mcp.allowed_resources` 校验（越界或混合引用抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")`，写 `mcp_access_denied`，`kind="resource"`）；递归检查 `image` / `audio` / `resource_link` 的 `mimeType` 以及 `resource.resource.mimeType`，按 `mcp.blocked_mime_types` 拒绝（`GuardDenied(code="mime_type_blocked", tool="mcp_mime_type")`，`kind="mime_type"`）。
- 图标过滤：`ResourceLink.icons` 与 sampling `tools[*].icons` 按 `mcp.allowed_icon_urls` / `mcp.blocked_mime_types` 过滤（仅保留合法图标，非列表 `icons` 移除），不修改原始请求对象；与 `list_tools` / `call_tool` / `get_prompt` 共用同一模块级 helper。
- Blob 检查：`mcp.inspect_blob_resources=true` 时递归查找消息内 `type="resource"` 的 `EmbeddedResource.resource`，对文本型 `BlobResourceContents` 解码并执行与工具结果一致的 MIME 感知结构化脱敏或 `sanitize_tool_result(..., tool="mcp_blob_resource")`，注入命中抛 `GuardDenied(code="tool_output_blocked", tool="mcp_blob_resource")`，非法 base64/非 UTF-8 抛 `mcp_blob_decode_failed`（`kind="blob_resource"`）；脱敏后文本变化时重新 base64 编码写回消息，未变化保留原始 blob。
- 拒绝均发生在宿主回调之前（MCP 返回 JSON-RPC 错误，会话保持可用），审计原因固定，不记录原始 URI、MIME、凭据或注入文本。官方 MCP Python SDK 1.30 的 `SamplingMessage.content` 顶层 union 不含 `EmbeddedResource` / `ResourceLink`，常见载体是 `ToolUseContent` → `ToolResultContent.content` 的嵌套块（按 SEP-1577 的 `tool_use` / `tool_result` 消息结构），守卫对顶层与嵌套块同样递归处理。
- 限制：不对普通 `image`/`audio` 的 base64 内容做隐写或恶意载荷检测，不对非文本型 blob 解码扫描；不替代宿主对采样内容的最小权限、配额与模型输出安全策略。协议级案例见 [`MCP_SAMPLING_CONTENT_CASE.md`](MCP_SAMPLING_CONTENT_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖安全嵌套块与图标过滤、越界 URI 拒绝、被阻断 MIME 拒绝、JSON blob 凭据脱敏重编码、blob 注入阻断、宿主回调零触达、审计脱敏与恢复）。

### 3.24 MCP logging 通知内容块守卫（1.42.0）

MCP 日志通知 `notifications/message` 的 `params.data` 是任意值，服务器可放入 `ResourceLink`、`EmbeddedResource`、`ImageContent` 或文本型 blob。此前 `guarded_logging_callback` 只做 `mcp_log` 的 DLP 脱敏与提示注入扫描，日志 `data` 内的资源 URI、MIME、图标与 blob 不经过 MCP 内容边界。rag-guard 1.42.0 复用 1.41.0 的模块级 helper 补齐该边界，不新增策略字段：

- `guarded_logging_callback` 新增可选参数 `server: str = "mcp"`（空字符串抛 `ValueError`），用于将拒绝审计归属到具体 MCP 服务器；旧调用保持兼容。
- 在 `mcp_log` DLP/注入扫描与宿主回调之前处理通知参数：先对整个通知参数的 `ResourceLink.icons` 按 `mcp.allowed_icon_urls` / `mcp.blocked_mime_types` 过滤；再对 `data` 递归校验 `EmbeddedResource.resource.uri` 与 `ResourceLink.uri`（`mcp.allowed_resources`，越界抛 `resource_not_allowed`，`kind="resource"`）、内容块 `mimeType`（`mcp.blocked_mime_types`，命中抛 `mime_type_blocked`，`kind="mime_type"`）；`mcp.inspect_blob_resources=true` 时递归解码文本型 `BlobResourceContents`，按 MIME 结构化脱敏或 `sanitize_tool_result(..., tool="mcp_blob_resource")`，注入命中以 `tool_output_blocked` 阻断、非法 base64/非 UTF-8 以 `mcp_blob_decode_failed`（`kind="blob_resource"`）拒绝，脱敏变化时重新 base64 编码写回 `data`。
- 任一拒绝抛 `GuardDenied` 并由包装层静默丢弃该日志通知（宿主回调零触达，不向 MCP 接收循环抛异常），拒绝审计沿用 `mcp_access_denied` / `tool_output_blocked`，原因固定且不记录原始 URI、MIME、凭据或注入文本；随后对整条参数执行 `mcp_log` DLP 脱敏与提示注入扫描，脱敏后的参数重建为原始模型/plain 结构后交给宿主回调。检查只读取并重建参数，不修改原始回调参数对象。
- 限制：只识别常见 MCP 内容块映射（`resource_link` / `resource` / `image` / `audio`），不检查普通 `image`/`audio` 的 base64 载荷，不对非文本型 blob 解码扫描；绕开 `guarded_logging_callback` 直接把原始日志回调交给 `ClientSession` 不在保护范围。协议级案例见 [`MCP_LOGGING_CONTENT_CASE.md`](MCP_LOGGING_CONTENT_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖安全/密钥日志脱敏、`ResourceLink` 图标过滤、JSON blob 凭据脱敏重编码、越界 URI / 阻断 MIME / blob 注入 / 非法 base64 / 文本注入静默丢弃、宿主回调零触达、会话恢复与审计脱敏）。

### 3.25 MCP sampling 请求规模上限（1.43.0）

MCP `sampling/createMessage` 的 `messages`、`systemPrompt`、`tools` 等参数均由不可信服务器控制。此前的策略只约束 `includeContext`、`maxTokens`、工具列表与 `toolChoice.mode`，sampling 内容边界只检查消息块内容，不限制消息数量或整次请求体积；恶意服务器可用大量消息或超长文本/`systemPrompt` 填满宿主模型上下文、放大成本与内存占用。rag-guard 1.43.0 在 `Guard.enforce_mcp_sampling()` 中增加两项可选规模上限，不改变既有策略字段语义：

- `mcp.max_sampling_messages`（默认 `null` 不启用）：正整数上限；启用时请求 `messages` 必须为列表且长度不大于上限，否则抛 `GuardDenied(code="sampling_messages_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_messages"`）；缺失或非列表按非法拒绝。
- `mcp.max_sampling_request_bytes`（默认 `null` 不启用）：正整数上限；按紧凑 UTF-8 JSON（`ensure_ascii=False`、分隔符 `(",", ":")`）计算整次 sampling 请求参数的字节数，覆盖 `messages`、`systemPrompt`、`tools`、`toolChoice` 等全部字段；超限或请求无法序列化（循环引用、不可编码字符串等）抛 `GuardDenied(code="sampling_request_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_request"`）。
- 两项检查位于 sampling 内容边界、DLP/注入扫描与宿主回调之前，宿主回调与模型零触达，MCP 会话保持可用；审计原因固定，不记录原始请求内容、字段名或体积明细。
- 限制：只限制单次请求的消息数量与序列化体积，不做频率/速率限制、token 估算或模型输入 token 计数；传输层请求体大小限制仍由 MCP 客户端/宿主设置，超大 JSON 反序列化发生在守卫之前；绕开 `guarded_sampling_callback` 直接使用原始 session 回调不在保护范围。协议级案例见 [`MCP_SAMPLING_LIMITS_CASE.md`](MCP_SAMPLING_LIMITS_CASE.md)（官方 MCP SDK 本地 fixture 服务器，真实 stdio 链路覆盖单/双消息边界、消息数量超限拒绝、单条超长消息拒绝、超长 `systemPrompt` 拒绝、宿主回调零触达、审计脱敏与恢复）。

## 4. FastAPI / ASGI / Flask / Django（WSGI）中间件

ASGI（FastAPI / Starlette）：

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
    sanitize_websocket=True,       # ASGI WebSocket 出站文本帧与 UTF-8/UTF-16/UTF-32 BOM 二进制帧 DLP（默认开，设置 False 可关闭）
    scan_websocket_inbound=True,  # ASGI WebSocket 客户端入站文本/UTF-8/UTF-16/UTF-32 BOM 二进制帧入库扫描（默认开，命中 close 1008）
    fail_closed_on_oversize=True,
    fail_closed_on_uninspectable=True,  # 不支持的 Content-Encoding 默认 502；gzip/deflate 压缩流解压检查
    fail_closed_on_uninspectable_ingest=True,  # 入库未支持类型/畸形体/不可检附件默认 415/400
    max_request_bytes=10_000_000,   # 入库请求体上限，超限 413
    scan_multipart=True,            # 扫描 multipart 文件上传
)
```

WSGI（Flask / Django 等）：

```python
from flask import Flask
from rag_guard import Guard, RAGGuardWSGIMiddleware, load_policy

app = Flask(__name__)
guard = Guard(policy=load_policy("rag_guard_policy.json"), audit_path="logs/rag_guard.jsonl")
app.wsgi_app = RAGGuardWSGIMiddleware(app.wsgi_app, guard=guard, ingest_paths=("/ingest",))

# Django wsgi.py:
# application = RAGGuardWSGIMiddleware(get_wsgi_application(), guard=guard)
```

ASGI 额外支持 `sanitize_websocket`（默认 `True`）保护 WebSocket 出站文本消息与可按严格 UTF-8 或带 BOM 的 UTF-16/UTF-32 解码的二进制消息（UTF-16/UTF-32 按原 BOM 与字节序解码并回写；不可解码的不透明二进制原样透传），以及 `scan_websocket_inbound`（默认 `True`）在 `websocket.receive` 进入应用前扫描客户端入站文本/UTF-8/UTF-16/UTF-32 BOM 二进制帧（命中 `scanner.scan_document` 阻断规则时写 `websocket_inbound_blocked` 审计并 close `1008`，超 `max_request_bytes` 按 `fail_closed_on_oversize` 处理、扫描异常按 `fail_closed_on_uninspectable` 处理并各写 `websocket_inbound_not_inspected` 审计）；两个中间件共享同一套入库检查函数与配置参数（`ingest_paths`、`sanitize_responses`、`response_paths`、`max_response_bytes`、`fail_closed_on_oversize`、`fail_closed_on_uninspectable`、`max_request_bytes`、`scan_multipart`、`fail_closed_on_uninspectable_ingest`、`block_status`），WSGI 版本同步覆盖 JSON/文本/SSE/NDJSON 响应脱敏、压缩解码与超限 fail-closed。WSGI 兼容在首次迭代时才调用 `start_response` 的生成器（PEP 3333 允许的延迟响应头），会先提取首批响应块再判定响应类型与策略，不再因头信息为空而跳过脱敏；迭代期间通过 `write()` 写出的字节按实际调用顺序并入响应体，不再被丢弃，早停分支也会关闭底层应用迭代器。两者都只对 `POST/PUT/PATCH` 的 `ingest_paths` 做入库扫描；请求头 `x-trace-id` 仅接受 1–128 位 ASCII 字母、数字与 `._:-`，合法值沿用到响应与审计，非法值重新生成；`policy=` 可直接传策略 JSON 路径。WSGI 对缺失/畸形/负数 `CONTENT_LENGTH` 返回 400 `rag_guard_invalid_content_length`（防止负数触发无界读取）；ASGI 与 WSGI 读取请求体异常时（ASGI `receive()` 抛异常 / WSGI `wsgi.input.read()` 抛异常）均默认 fail-closed 返回 400 `rag_guard_request_unreadable`（`reason=request_body_read_error`）并写 `ingest_not_inspected` 审计，显式 `fail_closed_on_uninspectable_ingest=False` 才放行；文本响应重写时保留原 BOM 与 UTF-16/UTF-32 字节序，不再把无 charset 的 UTF-16 响应静默改写成 UTF-8。

中间件行为：

- **入库扫描（`POST/PUT/PATCH` + `ingest_paths`）**：
  - JSON（`application/json` 与 `+json`）：递归扫描**所有字符串值与对象键名**，不再只认 `text` / `content` / `documents` 字段，也避免把投毒指令藏在键名或改名 `body`、`page_content`、`chunk`、`passages` 等字段绕过；对象内 `doc_id` / `id` 作为文档标识，没有标识时用字段路径；
  - XML（`application/xml` 与 `+xml`，如 `application/soap+xml`）：按 `charset`（无 `charset` 时识别 UTF-8/UTF-16/UTF-32 BOM）严格解码后整篇扫描，畸形字符集或不可解码文本按下方 fail-closed 规则返回 400，不再把 XML 入库统一当作不支持类型拒绝；
  - 纯文本（`text/*`）与 `application/x-www-form-urlencoded`：按 `Content-Type` 的 `charset` 严格解码（无 `charset` 时自动识别 UTF-8/UTF-16/UTF-32 BOM，默认严格 UTF-8），再按整篇/按字段名与值（含空值字段名）共同扫描；未知字符集、不可解码字节返回 400，不再用 `errors="replace"` 静默放行；
  - `multipart/form-data`：解析所有 part，扫描表单字段与文本/JSON/XML 类型的文件，以及扩展名在 `scan.include_extensions` 内的文件（如 `.md`/`.txt`/`.html`），part 文本同样按 `charset` 严格解码；每个 part 的字段名与上传文件名（含空 payload part）和正文一起扫描，不能把投毒指令藏在 multipart 名称里；二进制且不在扩展名清单内、或文本 part 解码失败的上传默认 **fail-closed 返回 415**（`{"error":"rag_guard_uninspectable_attachment","attachments":[...]}`）并写 `ingest_not_inspected` 审计；`scan_multipart=False` 可显式整段跳过（默认开启）；
  - 入库无法检查的请求默认 **fail-closed**：不支持/缺失的 `Content-Type` 返回 `415 {"error":"rag_guard_unsupported_content_type"}`（`reason=unsupported_content_type`）；畸形 JSON、畸形 multipart、无效字符集或不可解码文本返回 `400 {"error":"rag_guard_invalid_ingest_payload"}`（`reason=invalid_ingest_payload`）；ASGI/WSGI 读取请求体异常返回 `400 {"error":"rag_guard_request_unreadable"}`（`reason=request_body_read_error`）；均写 `ingest_not_inspected` 审计。显式设置 `fail_closed_on_uninspectable_ingest=False` 时才原样透传并保留审计；
  - 任一文档被阻断时直接返回 `422`（`{"error": "rag_guard_blocked", ...}`），请求不会进入下游应用，并写 `ingest_blocked` 审计事件；
  - 请求体超过 `max_request_bytes`（默认 10 MB，同时检查 `Content-Length` 与分块累计）直接返回 `413`（`{"error": "rag_guard_request_too_large", ...}`），不进入下游应用，并写 `ingest_request_too_large` 审计事件；
  - 请求声明 `Content-Encoding: gzip` / `x-gzip` / `deflate`（含 raw deflate）时先解压再扫描，解压后同样受 `max_request_bytes` 上限约束（压缩炸弹超限返回 413，`reason=decompressed_max_request_bytes_exceeded`）；损坏的压缩体返回 `400 {"error":"rag_guard_invalid_content_encoding"}`，不支持的编码（如 `br`、`zstd` 或多重编码）返回 `415 {"error":"rag_guard_unsupported_content_encoding"}`，均写 `ingest_encoding_rejected` 审计；
  - 通过扫描的请求体重放给下游：普通请求原样重放；带 `Content-Encoding` 的压缩请求重放**有界解压后的明文**，移除 `Content-Encoding` 头并更新 `Content-Length`，避免 FastAPI/Flask 等框架拿到未解压字节后解析失败。
- **JSON / 文本响应**：默认递归脱敏（`response_paths` 可限定路径）；响应带 `x-trace-id` 头（沿用请求头，否则生成）；重写 `content-length`。覆盖 `application/json`（含 `+json`）、`application/yaml` / `application/x-yaml` / `text/yaml` / `text/x-yaml`（含 `+yaml`）YAML 响应、`application/x-www-form-urlencoded` 表单响应以及 `text/*`（SSE 除外）、`application/xml` / `+xml`、`application/javascript`、`application/xhtml+xml` 等文本响应；JSON 响应除按字段名递归脱敏外，对普通字符串值里内嵌的 JSON 风格引号键值凭据字段也做保守脱敏（例如 `{"content":"{\"password\":\"hunter2\"}"}` 这类嵌套/序列化 JSON）；文本响应与片段回退同样对 XML/HTML 风格凭据元素文本与凭据属性做保守脱敏（如 `<password>hunter2</password>`、带命名空间/属性/CDATA 的敏感元素 `<ns:api_key>short</ns:api_key>`、`<token><![CDATA[abc]]></token>`；凭据属性如 `<input type="password" name="password" value="hunter2">`、`<meta name="csrf-token" content="short">`、`<auth token="s3cr3t" data-api-key="k"/>`、`<password value="x"/>`），保留标签、引号、空白与非敏感属性；空值、已脱敏标签与普通自由文本保持不变；YAML 响应与 `SafeToolkit` 读取的 `.yaml`/`.yml` 文件及 `http_get` 的 YAML 响应（含 `application/x-yaml`、`application/yaml`、`text/yaml`、`text/x-yaml`、`+yaml`）按块映射行解析，对凭据命名的键（含带引号及 `\uXXXX` 转义的键名、`dlp.extra_sensitive_keys`）把同一行标量值替换为 `[REDACTED]`（保留键、引号、缩进、列表 `- ` 前缀与行尾注释），支持 `|` / `>` 字面量块标量逐行脱敏；非敏感键、空值/`null`/`~`、已脱敏标签与普通文本行保持不变，flow 映射/序列（单行与多行 `{password: x}`、`[{user: a, token: t}]`、嵌套 flow 集合及跨行缩进 flow 值，含引号键、`\uXXXX` 转义键、注释/引号内逗号与 `}`、序列项 `- `）按顶层键脱敏，非敏感键递归处理，敏感块键拥有的 flow 集合整值替换，空值/`null`/`~`/已脱敏标签跳过，普通文本、引号内 `{...}` 与引号内普通单词撇号保持不变；敏感键拥有的嵌套块容器（缩进映射/同缩进或缩进序列 `- item`，含嵌套层级与键行注释）整块折叠为 `key: [REDACTED]`（保留缩进、`- ` 前缀与注释），不误删非敏感键嵌套块与空行；敏感键下的跨行单/双引号标量（含转义 `\"`、双写引号 `''` 与闭合行尾随注释）折叠为带引号 `[REDACTED]` 单行，引号样式与注释保留，非敏感键跨行标量原样保留，未闭合或畸形引号尾不保证；表单响应按顶层键值对解析，对凭据命名（含 `%70assword` 等编码键名、`dlp.extra_sensitive_keys`）的字段整值替换为 URL 编码的 `[REDACTED]`，非敏感字段值仍按密钥形状脱敏，保留字段顺序、重复键、空值与无等号片段；文本响应除文本密钥形状脱敏外，也对内嵌的 JSON 风格引号键值敏感字段做保守标量脱敏（如 `{"password":"hunter2",}` 即使 Content-Type 是 `text/plain` 或外层 JSON 片段畸形）；文本按响应 `charset` 严格解码，未知字符集或不可解码文本默认 **fail-closed 返回 502**（`reason=text_response_decode_failed`），`fail_closed_on_uninspectable=False` 时原样透传。JSON 解析失败、深层嵌套导致 `RecursionError` 或脱敏/重新序列化递归异常同样默认 **fail-closed 返回 502**（`reason=json_response_decode_failed`），`fail_closed_on_uninspectable=False` 时原样透传并记审计。JSON/文本响应超过 `max_response_bytes`（默认 4 MB）时默认 **fail-closed 返回 502** 并记录 `response_not_inspected`；若显式设置 `fail_closed_on_oversize=False`，则透传未检查内容并记审计。`Content-Encoding: gzip` / `x-gzip` / `deflate` 的 JSON/文本响应会先有界解压（解压后同样受 `max_response_bytes` 限制）、脱敏、再按原编码压缩并更新 `content-length`；损坏压缩返回 502（`reason=compressed_response_decode_failed`），解压超限返回 502（`reason=max_decompressed_response_bytes_exceeded`，可由 `fail_closed_on_oversize=False` 改为透传）。
- **流式响应**：`text/event-stream`（SSE）按完整 event（空行分隔）脱敏，`application/x-ndjson` / `application/ndjson` / `application/jsonl` 按完整行脱敏，边收边发、不缓冲整个响应；跨网络 chunk 被切开的密钥会在补齐当前 event/line 后命中。SSE 的 `data:` payload 与 NDJSON 每一行若能解析为 JSON，会先按敏感字段名与嵌套结构做结构化脱敏并重序列化为紧凑单行（SSE 保留 `event:`/`id:`/`retry:`/注释行与分隔空行，多行 `data:` JSON 合并为单行 `data:`）；非 JSON、解析失败或过深嵌套 JSON 则回退到整段文本密钥形状脱敏，并保守脱敏 JSON 风格引号键值对中的敏感字段标量值（如 `{"password":"hunter2",}`、截断字符串或 `\uXXXX` 转义键名）；普通自由文本 `password: hunter2` 不触发该回退。单个 SSE event 或 NDJSON 行超过 `max_response_bytes` 时记录 `response_not_inspected`（`sse_event_too_large` / `ndjson_line_too_large`），默认终止流（响应头已发出，客户端看到截断流）；`fail_closed_on_oversize=False` 时该 event/line 及后续 chunk 原样透传并记审计。ASGI/WSGI 都会保留最近的流式分片用于跨 event/line 与跨字段拆分密钥检测：同一 JSON 字段路径（典型流式 `choices[0].delta.content`、`delta.text` 等；非 JSON 或非 JSON SSE/NDJSON 数据按整段文本）保留最近 4096 字符，同时保留最近 4096 字符的拼接尾部与最近 8 个字符串分片；若下一 event/line 与同一路径、不同字段或前序 JSON/非 JSON 文本续接出跨边界密钥，则记录 `response_not_inspected`（`reason=split_secret_across_events`）并终止后续流（已发出的前序 event/line 与响应头无法撤回，触发 event/line 及之后不转发）。字段路径尾部使用 LRU 限制为最近 256 个路径，每个窗口 4096 字符；超过 4096 字符窗口、被最近 8 个分片挤出或超过 256 个路径 LRU 淘汰后的拆分不保证检测。`Content-Encoding: gzip` / `x-gzip` / `deflate`（含 raw deflate）的流式响应（SSE/NDJSON）会增量解压后按完整 event/line 脱敏，再按原编码流式重压缩：解压按 64 KiB 分片惰性产出并逐片检查事件边界与 `max_response_bytes`，单个压缩网络 chunk 即使膨胀到数十 MB 也不会被整块物化（在 `max_response_bytes` 附近即终止，内存上界约为单事件预算加一个 64 KiB 分片）；每帧 `Z_SYNC_FLUSH` 边发边刷、流尾 `Z_FINISH` 收尾，移除 `content-length` 并保留 `content-encoding` 与 `x-trace-id`；解压后的事件仍进入既有的跨 event/line、跨字段拆分密钥检测。解压失败、截断输入、尾部多余字节或流的解码异常记录 `response_not_inspected`（`reason=compressed_stream_decode_failed`、`content_encoding`），并结束压缩流；压缩流中单个超限 event/line 始终终止并正常收尾压缩流（不会把后续原始压缩块拼入重压缩流）。显式设置 `fail_closed_on_uninspectable=False` 时，压缩 SSE/NDJSON 仍保持旧行为原样透传且不检查（需要检查时保持默认 `True`）。
- **不支持的响应编码**：JSON/文本/SSE/NDJSON 响应带 `br`、`zstd` 或多重 `Content-Encoding` 时，默认 **fail-closed 返回 502**（`{"error":"rag_guard_response_not_inspected",...}`，`reason=unsupported_content_encoding`）并记审计；设置 `fail_closed_on_uninspectable=False` 可显式改为加 `x-trace-id` 后原样透传（仍记 `response_not_inspected`）。
- **其他响应**（图片、音频、`application/octet-stream` 等二进制，无论是否压缩）：原样透传并加 `x-trace-id`，不做缓冲；需要脱敏时在业务层调用 `guard_model_output` / `redact_data`。
- 完整可运行示例见 [`examples/rag_guard_fastapi.py`](../examples/rag_guard_fastapi.py) 与 [`examples/rag_guard_flask.py`](../examples/rag_guard_flask.py)。

### 4.1 审计日志配置

`Guard` 构造时可直接控制审计日志，也可单独使用 `AuditLogger`：

```python
guard = Guard(
    policy=load_policy("rag_guard_policy.json"),
    audit_path="logs/rag_guard.jsonl",
    audit_max_bytes=10_000_000,       # 单文件上限，默认 10 MB；None 关闭轮转
    audit_backup_count=3,             # 保留 .1/.2/.3 三个历史文件；0 表示超限即清空重写
    audit_failure_policy="drop",      # 默认 drop：审计写入失败不打断请求/拦截流程
    audit_on_error=lambda exc: metrics.incr("rag_guard_audit_write_failed"),  # 可选告警回调
)
```

- 审计事件为 UTF-8 JSONL，每条记录含 `ts`、`trace_id` 与事件字段；写失败或事件序列化失败（如循环引用）时默认计数在 `guard.audit.dropped_events`、原因在 `guard.audit.last_error`，并调用 `on_error`，不会把已阻断/已脱敏请求变成 500；含孤立代理字符的事件会以转义形式写入而不是整条丢失；合规严格场景可设 `audit_failure_policy="raise"`。
- 文件超过 `audit_max_bytes` 时在写入前轮转（`.1` 最新、数字越大越旧，最多保留 `audit_backup_count` 个）；POSIX 上用 `.lock` 文件加 `flock` 协调多 worker，Windows 无 `flock` 时退化为进程内线程锁。POSIX 上审计文件与 `.lock` 锁文件都以 `0600` 创建并在打开时用 `fchmod` 收紧已有文件（含已存在的宽权限文件），轮转后的 `.1`/`.2` 等备份继承同样权限；新建审计目录使用 `0700`，避免其他本机用户读取审计记录或抢占锁文件造成审计拒绝服务，已存在目录不强制改权限。1.0.55 起审计文件、轮转与 `.lock` 锁文件打开均拒绝符号链接与非普通文件（FIFO/设备/目录）：POSIX 使用 `O_NOFOLLOW`+`O_NONBLOCK` 打开并用 `fstat` 校验普通文件，写入前对日志路径做 `lstat` 校验；符号链接或非普通文件不会被跟随、写入或轮转，默认按 drop 策略记入 `dropped_events`/`last_error` 并调用 `on_error`，`failure_policy="raise"` 时抛 `OSError`；`.lock` 路径非法时退化为不跨进程加锁但日志仍安全写入。
- 多进程共享同一 `audit_path` 且启用轮转时，建议仍由运维侧统一收集/轮转日志或为每个 worker 配置独立文件，避免外部轮转与进程内轮转互相覆盖。
- **防篡改哈希链（1.5.0，可选）**：`Guard(..., audit_chain=True)` / `AuditLogger(path, hash_chain=True)` 让每条记录额外带 `seq`（从 1 递增）、`prev_hash`（上一条记录的 `hash`，首条为 64 个 `0`）与 `hash`（对不含 `hash` 字段的记录做键排序后的规范 JSON 计算 SHA-256）；开启时 `seq`/`prev_hash`/`hash` 为保留字段。哈希链跨轮转、跨重启、多个 `AuditLogger` 实例共享同一文件时保持连续：每次写入前比对文件大小，发现其他写入者追加过就从文件尾部重新同步链状态。`rag-guard audit verify --log logs/rag_guard.jsonl` 逐条校验序号连续、`prev_hash` 衔接与 `hash` 重算；发现改字段、删行、链后插入未上链记录、非法 JSON 或半截链字段时退出码 `2` 并逐条报告 `文件:行号 原因`；`--json` 输出完整报告（`ok`、`files`、`records`、`chained`、`unchained`、`first_seq`、`last_seq`、`prefix_truncated`、`last_hash`、`errors`）。轮转可能丢弃最旧记录，保留窗口从 `seq>1` 开始（`prefix_truncated=true`）属正常，窗口内仍逐条校验；`seq==1` 的首条记录必须带创世 `prev_hash`。删除末尾记录或整段重算哈希无法仅凭文件自证，需把 `last_hash`/`last_seq` 另行留存作外部锚点。旧版本写入的无链前缀允许存在并计入 `unchained`；纯无链日志校验返回 `no_chained_records`（非零退出）；`--current-only` 只校验当前文件。
- **批量导出（1.5.0）**：`rag-guard audit export --log logs/rag_guard.jsonl --format csv|json` 按时间顺序合并轮转备份（`--current-only` 只读当前文件），支持 `--event`（可重复或逗号分隔）、`--decision`（匹配 `decision`，缺省回退 `outcome`）、`--trace-id`、`--since`/`--until`（UTC 闭区间；纯日期对 `since` 取当日 00:00、对 `until` 取当日结束）过滤。CSV 为固定基础列 `ts,seq,event,decision,outcome,action,trace_id,tool,source,count,rules,hash,prev_hash` 加记录里出现的其他键（按字母排序），复杂值序列化为紧凑 JSON，缺键为空；字符串单元格以 `= + - @`、Tab 或 CR 开头时默认加 `'` 前缀中和电子表格公式注入（`--raw-cells` 关闭）。导出拒绝符号链接、FIFO、目录，畸形 JSON 行默认报错（`--skip-invalid` 跳过）；`--output` 写入文件，`--format json` 输出带 `tool`/`version`/`exported_at`/`count`/`filters`/`events` 的信封。Python 侧对应 `verify_audit_chain`、`read_audit_events`、`filter_audit_events`、`export_audit_csv`、`build_audit_export`。

```bash
# 写链：CLI 检查命令加 --audit-chain（SDK 用 Guard(..., audit_chain=True)）
rag-guard check-tool --tool read_file --args-json '{"path":"kb/doc.md"}' \
  --policy rag_guard_policy.json --audit-log logs/rag_guard.jsonl --audit-chain

# 校验哈希链（0=完整，2=被篡改/断链，1=参数或文件错误）
rag-guard audit verify --log logs/rag_guard.jsonl

# 导出 CSV / JSON（可按事件、决策、trace id、时间过滤）
rag-guard audit export --log logs/rag_guard.jsonl --format csv \
  --event tool_call --since 2026-12-30 --output audit.csv
```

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
      "max_query_value_length": 128,
      "allow_private_ips": false,
      "max_response_bytes": 4000000
    },
    "calc": {"kind": "safe"}
  },
  "tool_results": {
    "scan_injection": true,
    "block_injection": true
  },
  "tool_manifest": {
    "scan_injection": true,
    "block_injection": true,
    "block_changes": true,
    "pinned_sha256": {}
  },
  "mcp": {
    "allowed_resources": null,
    "allowed_prompts": null,
    "allowed_roots": null,
    "allowed_elicitation_urls": null,
    "allowed_icon_urls": null,
    "blocked_mime_types": null,
    "allowed_sampling_context": null,
    "max_sampling_tokens": null,
    "max_sampling_messages": null,
    "max_sampling_request_bytes": null,
    "allowed_sampling_tools": null,
    "max_sampling_tools": null,
    "allowed_sampling_tool_choices": null,
    "trusted_tool_annotations": null,
    "inspect_blob_resources": false
  },
  "dlp": {
    "enabled": true,
    "redaction_label": "[REDACTED]",
    "extra_patterns": [],
    "extra_sensitive_keys": []
  },
  "audit": {"log_allowed": false}
}
```

校验是严格的：未知字段、非法正则、`*` 通配 host、非 `http/https` scheme、非正数上限、非布尔开关、空的或没有字母数字的 `dlp.extra_sensitive_keys` 都会在加载时抛 `PolicyError`，避免拼写错误被静默忽略。`allow_private_ips` 仅对 `SafeToolkit` 的公网地址检查生效；默认 `false`，只应在目标本来就是内网服务且 host 已严格白名单时开启。`max_response_bytes` 默认 4 MB，用于限制 `SafeToolkit.http_get` 读取的响应体大小。

审计日志为 JSON Lines，每条带 UTC 毫秒时间戳。事件类型：

- `tool_call`：`tool`、`decision`（allow/deny）、`code`、`reason`、`args`（已脱敏）；`audit.log_allowed=false` 时只记录拒绝事件。
- `dlp_redaction`：`source`（`tool_result` / `model_output` / `http_response` / `http_response_header` / `websocket_response` / 其他）、`tool`、`count`。
- `tool_output_blocked` / `tool_output_injection_detected`：工具结果提示注入边界命中时的 `tool`、`count`、`rules`、`action`（`block`/`flag`）、`trace_id`；不记录注入原文。
- `tool_manifest_blocked` / `tool_manifest_injection_detected`：MCP `tools/list` 等工具清单投毒边界命中时的 `server`、`count`、`rules`、`action`（`block`/`flag`）、`trace_id`；不记录工具描述原文或密钥。
- `tool_manifest_changed`：工具清单指纹与 `tool_manifest.pinned_sha256` 不一致时的 `server`、`expected_sha256`、`actual_sha256`、`action`（`block`/`flag`）、`trace_id`；不记录工具描述原文。
- `mcp_access` / `mcp_access_denied`：`GuardedMCPClient` 资源/提示词白名单放行（仅 `audit.log_allowed=true`）或拒绝时的 `server`、`kind`（`resource`/`prompt`）、`code`（`resource_not_allowed`/`prompt_not_allowed`）、`reason`、`action`（`block`）、`trace_id`；不记录原始 URI 或提示词名称。
- `websocket_message_not_inspected`：`path`、`reason`（`message_too_large` / `redaction_error` / `split_secret_across_frames`）、`max_response_bytes` 或 `error`；超限消息（文本或 UTF-8/UTF-16 BOM 二进制帧）默认发送 WebSocket close `1009` 并停止转发后续消息，脱敏异常默认 close `1011`，相邻出站帧跨边界拼出密钥默认 close `1008` 并丢弃当前帧及后续消息，仅超限/异常对应 fail-closed 开关可显式关闭。
- `ingest_blocked`：`path`、`documents[].doc_id`、`rules`、`findings`（不含原文）。
- `ingest_not_inspected`：`path`、`reason`、`status`、`error`、`content_type` / `attachments`。
- `ingest_encoding_rejected`：`path`、`reason`、`content_encoding`。
- `ingest_request_too_large`：`path`、`reason`、`max_request_bytes`、`content_encoding`。
- `response_not_inspected`：`path`、`reason`（含 `split_secret_across_events`、`sse_event_too_large`、`ndjson_line_too_large` 等）、`max_response_bytes`、`content_encoding`（如适用）。

## 6. 边界与运维注意

> 一页版威胁模型、攻击者假设、范围内外与已知限制见 [`rag_guard_threat_model.md`](rag_guard_threat_model.md)；本节只列实现和运维层面的关键注意点。

- **确定性规则不是语义分类器**：它能稳定拦截已知注入/外带模式与隐藏承载，但不会理解所有自然语言变体；高风险系统仍应配合工具最小权限、只读挂载、网络出口代理与模型侧提示词加固。规则默认偏严格，若正常知识库包含工具文档导致误报，用 `disabled_rules` 精确关闭或把 `block_severity` 调到 `medium`，不要整体关闭扫描。
- **路径 TOCTOU**：`SafeToolkit` 在 POSIX 上用根目录 fd + 逐级 `O_NOFOLLOW` openat 打开，并在已打开 fd 上读取，已关闭“检查后被替换成符号链接”的窗口；但 Windows 只有打开后复核，强对抗场景请运行在 Linux/容器。自行编写 `Guard.execute` handler 时仍需自行使用 `O_NOFOLLOW`/fd 读取与只读挂载。
- **HTTP SSRF / DNS rebinding**：`Guard` 只做 URL 策略判定；`SafeToolkit.http_get` 才做 DNS 解析、非公网地址拒绝、连接地址固化与 TLS 校验，默认拒绝私网目标且不跟随重定向。若业务使用自定义 HTTP 客户端，应放在固定出口代理/受限网络命名空间，或同样固定解析结果；默认 `allowed_hosts` 为空即拒绝所有出站。`SafeToolkit.timeout` 覆盖 DNS 解析、连接/TLS/发送/响应头/响应体的总时长，慢速 DNS 或慢速滴流响应都不会通过阻塞或每次读取重置超时而突破预算；DNS 解析在全局最多 8 个并发槽位的守护线程中等待（槽位满时不会继续创建线程，等待同样受剩余预算约束），超时后底层 resolver 线程可能继续运行到系统调用返回并占用槽位直到返回。
- **HTTP 与 WebSocket 边界**：ASGI 中间件对 `http` scope 做入库扫描、响应 DLP 与读取异常审计；对 `websocket` scope 默认保护**服务端出站 `websocket.send` 文本帧与可按严格 UTF-8 或带 BOM 的 UTF-16/UTF-32 解码的二进制帧（保留原 BOM 与字节序回写）**（可解析为 JSON 的帧先按敏感字段名与递归值结构化脱敏，命中时重序列化为紧凑 JSON；非 JSON 帧按文本密钥形状脱敏，若呈 JSON 风格（如尾部逗号、截断或过深嵌套）则额外保守脱敏引号键值对中的敏感字段标量值，审计 `source=websocket_response`）；无法按 UTF-8 解码的不透明二进制帧、握手 `websocket.accept` 与 close 控制帧原样透传；`sanitize_websocket=False` 可关闭，`response_paths` 同时限定 WebSocket 路径。单个文本帧或二进制帧超过 `max_response_bytes` 且 `fail_closed_on_oversize=True` 时记录 `websocket_message_not_inspected` 并发送 close `1009`，脱敏异常且 `fail_closed_on_uninspectable=True` 时 close `1011`；相邻文本/UTF-8/UTF-16 BOM 二进制出站帧保留最近 4096 字符的同路径尾部、最近 4096 字符的拼接尾部与最近 8 个字符串分片（路径尾部 LRU 上限 256 个路径），下一帧与同一路径、不同字段或前序 JSON/非 JSON 文本续接出跨边界密钥时记录 `reason=split_secret_across_frames` 并发送 close `1008`，不转发触发帧及后续消息（此前已发出的前缀片段无法撤回，部署方仍应告警，或对高敏感流改为先缓冲聚合再检查）；超过 4096 字符窗口、被最近 8 个分片或 256 个路径 LRU 淘汰后的拆分不保证检测，非 JSON 帧中的畸形/截断 JSON 文本会回退为文本密钥形状脱敏并保守脱敏引号键值对中的敏感字段标量值（普通自由文本 `password: hunter2` 不生效）；不透明二进制帧会清空跨帧状态并原样透传，但仍受帧大小上限约束。客户端入站 `websocket.receive` 文本帧与可按严格 UTF-8/UTF-16/UTF-32 BOM 解码的二进制帧默认交给入库扫描器阻断注入/敏感路径/密钥字面量（不做出站 DLP 脱敏，命中即 close `1008`）；不可解码的入站二进制帧、WebSocket 子协议与 WSGI（WSGI 无 WebSocket）不在该范围（UTF-32 LE BOM 以 UTF-16 LE 前缀开头，按 UTF-32 优先识别），`scan_websocket_inbound=False` 可仅关闭入站扫描，`sanitize_websocket=False` 仅关闭出站 DLP；`lifespan` 等其他 scope 仍直接透传。ASGI 响应 `http.response.trailers` 的头默认复用响应头 DLP（`source=http_response_header`）；脱敏异常记 `response_not_inspected`（`reason=trailer_redaction_error`），默认按 `fail_closed_on_uninspectable=True` 丢弃 trailers、设为 `False` 时原样透传；已被中间件替换为 502 的响应不转发原 trailers；WSGI/PEP 3333 无 trailers。WebSocket 出站 `websocket.close` 的 `reason` 默认做文本 DLP（`source=websocket_close_reason`，按 UTF-8 截断到 123 字节），脱敏异常默认 close `1011`，`sanitize_websocket=False` 关闭。ASGI WebSocket 握手 `websocket.accept` 的 `headers` 与拒绝响应 `websocket.http.response.start` 的 `headers` 复用响应头 DLP（含 `Set-Cookie` 头整值替换；`subprotocol` 保留），拒绝响应正文会先缓冲到 `max_response_bytes` 再按 UTF-8/UTF-16/UTF-32 BOM 文本与 JSON 凭据字段脱敏并更新 `content-length`；拒绝正文超限默认返回 413、无法解码或脱敏异常默认返回 502 并记录 `websocket_message_not_inspected`（`frame=denial_response`），`fail_closed_on_oversize=False` / `fail_closed_on_uninspectable=False` 时原样放行。
- **中间件覆盖面与压缩**：ASGI 与 WSGI 两个适配器都覆盖 JSON（含对象键名）、`text/*`、XML/`+xml`、urlencoded 与 multipart 入库扫描（二进制 part 仅在扩展名属于 `scan.include_extensions` 且能按文本解码时扫描，压缩包/二进制本体不解析），并对 gzip/x-gzip/deflate 请求体做有界解压后扫描、将解压后的明文重放给下游；响应脱敏覆盖 JSON、文本（`text/*`、XML、JavaScript 等）、SSE、NDJSON/JSONL，以及 gzip/x-gzip/deflate 压缩的 JSON/文本（解压-脱敏-重压缩）与压缩的 SSE/NDJSON 流式响应（增量解压-逐事件脱敏-流式重压缩）；文本响应与 `guard_model_output` 同样对 JSON 风格引号键值凭据字段做保守标量脱敏，普通 `guard.redact_text` 仍只按密钥形状/URL 凭据脱敏。`br`/`zstd` 等非标准库编码与损坏压缩体默认 fail-closed，只有显式关闭 `fail_closed_on_uninspectable` 才会透传并留审计；gzip/x-gzip/deflate 压缩的 SSE/NDJSON 流式响应默认增量解压-逐事件脱敏-流式重压缩（解压失败记 `compressed_stream_decode_failed`），关闭 `fail_closed_on_uninspectable` 时保持原样透传不检查；图片/二进制等非文本内容类型不做脱敏，仍原样透传。若使用外层压缩代理，请将本中间件放在压缩层内侧或关闭代理压缩，避免把已压缩响应交给本层判定；SSE/NDJSON 脱敏以单个 event/line 为单位，可解析 JSON 的 event/line 按敏感字段名结构化脱敏，非 JSON 或无法解析/过深嵌套 JSON 回退为文本密钥形状脱敏，并保守脱敏 JSON 风格引号键值对中的敏感字段标量值（`\uXXXX` 转义键名可识别，普通自由文本 `password: hunter2` 不生效）；并按同一 JSON 字段路径、最近拼接尾部和最近 8 个分片保留有界窗口检测跨 event/line/跨字段拆分密钥（命中即终止流并记 `split_secret_across_events`，但前序 event/line 与响应头已发出不可撤回，超过 4096 字符窗口或被 256 路径/8 分片 LRU 淘汰后的拆分不保证检测）；超大 event 默认终止流（响应头已发送，无法改 502），若关闭 fail-closed 则后续流原样透传，请配合审计告警。multipart 解析与压缩解压均受 `max_request_bytes` / `max_response_bytes` 限制。
- **二进制附件上传配置**：默认 `fail_closed_on_uninspectable_ingest=True`，multipart 中出现无法按文本扫描的附件会返回 415（`attachments` 列出文件名），并写 `ingest_not_inspected` 审计。真实业务如果允许图片/PDF/压缩包等二进制附件，按风险三选一：① 最严格：上传接口只接收可检格式，业务侧拒绝二进制附件；② 需要放行但保留审计：显式设置 `fail_closed_on_uninspectable_ingest=False`，无法检查的附件会原样交给下游并记录 `ingest_not_inspected`，其余文本/JSON 内容仍会被扫描和阻断；③ 把二进制上传接口与 RAG 文本入库接口拆开，仅对文本入库路径启用 `ingest_paths` 的严格拦截。文本型附件（`.md`/`.txt`/`.html`/`.json`/`.xml` 等）可加入 `scan.include_extensions` 后按文本严格解码扫描。
- **版本与发布**：当前版本 `1.43.0`。发布工作流 `.github/workflows/release.yml` 支持两种触发：推送 `rag-guard-v*` 标签自动发布，或在 GitHub Actions 手动运行 `workflow_dispatch` 并填已有标签（默认 `rag-guard-v1.43.0`，用于补发已存在的版本）。流程：校验标签与 `pyproject.toml`/`__init__.py` 版本一致 → lint → rag-guard 单测 → 真实 HTTP 冒烟 → 构建 wheel 与 sdist → 干净 venv 安装校验 → 生成 `SHA256SUMS` → 创建 GitHub Release（已存在则跳过）。工作流仅发布 GitHub Release，不上传 PyPI；`GITHUB_TOKEN` 仅在作业级别授予 `contents: write`（顶层默认 `contents: read`，不需要 `id-token: write`），`actions/checkout` 与 `actions/setup-python` 固定到完整 commit SHA，构建/测试依赖固定精确版本（`pip==26.3.1`、`build==1.6.1`、`ruff==0.17.8`、`flask==3.1.3`）。安装：从 GitHub Release 下载 wheel/sdist，例如 `pip install https://github.com/1ouxilisi/rag-agent-redteam-lab/releases/download/rag-guard-v1.33.0/rag_guard-1.33.0-py3-none-any.whl`，或使用源码 `pip install -e .`。
- **DLP 基于正则、内置密钥形状与敏感字段名**：JSON 对象键与字符串值都会递归脱敏（包括嵌套 dict/list/tuple），循环引用节点替换为 `[REDACTED]` 而不是递归到 `RecursionError`，共享非循环引用仍分别检查；密钥边界按 ASCII 标识符判断，因此 `密钥sk-...泄露` 这类密钥紧邻中文字符的写法也会命中；结构化对象中字段名归一化后以 `password`/`secret`/`apikey`/`accesskey`/`privatekey`/`token`/`authorization`/`cookie`/`sessionid` 等结尾的凭据字段（含 `db_password`、`X-API-Key`、`clientSecret`、`debug_token`、`Set-Cookie`）整值替换为脱敏标签，即使值是短口令或不匹配任何密钥形状；`token_count`、`tokens`、`secretary`、`public_key` 与空值/`null` 不误删；业务私有字段名用 `dlp.extra_sensitive_keys` 追加。JSON/文本/二进制响应头也会做 DLP 扫描：敏感头名（归一化后以 `password`/`secret`/`apikey`/`token`/`authorization`/`cookie`/`sessionid` 等结尾，如 `X-API-Key`、`X-Auth-Token`、`Authorization`、`Set-Cookie`）整值替换，其余头值按密钥形状脱敏（如 `X-Debug-Token`、带凭据或 token 的 `Location`），并记 `dlp_redaction`（`source=http_response_header`），`content-length`/`content-encoding` 等协议头不改写；覆盖常见 `sk-`、Stripe（`sk_live_`/`rk_live_`/`whsec_`）、Hugging Face（`hf_`）、Groq（`gsk_`）、npm、PyPI、SendGrid、Google OAuth（`ya29.`）、Slack（含 `xapp-`）、AWS、GitHub、JWT、Bearer、URL 凭据、PEM 私钥和敏感 query 参数；业务自有密钥格式用 `dlp.extra_patterns` 补充；扫描器 `RG012_SECRET_LITERAL` 与 DLP 共用同一组内置字面量规则及 `dlp.extra_patterns`，避免入库检测与输出脱敏规则漂移。1.0.35 起 DLP 与入库扫描器共用逐字符去混淆/去标签与 Markdown 强调/行内代码分隔符视图（单字符与混合实体/百分号/Unicode 转义、全角、零宽、最多 8 轮嵌套、无 padding/URL-safe Base64），按原始 span 替换并保持幂等，并避免吞掉 Markdown 链接闭合 `)` 等标点；同形字、组合附加符号、变体选择符、标签字符、CSS 转义、UTF-16 代理对、超出 8 轮的极端嵌套与普通自由文本赋值式口令不在保证内；WebSocket 跨帧密钥探测同样复用该视图。1.0.37 为 SSE/NDJSON 与 WebSocket 的畸形/截断 JSON 回退增加保守的引号键值敏感字段脱敏；1.0.38 将同一回退扩展到 `text/*` 文本响应与 `guard_model_output`，支持畸形/有效 JSON 片段、尾部逗号、裸标量、未闭合字符串与 `\uXXXX` 转义键名，并保持普通自由文本 `password: hunter2` 不误删；1.0.39 增加 `Redactor.redact_form_urlencoded` / `Guard.redact_form_urlencoded`，补齐 `application/x-www-form-urlencoded` 响应中 `password=hunter2`、`access_token=...` 等凭据字段（含编码键名）的整值脱敏，普通 JSON 响应仍走结构化递归脱敏；1.0.40 为 `Redactor.redact_obj` / `Guard.redact_data` 增加显式 `embedded_json` 回退（`Guard.sanitize_tool_result`、HTTP JSON 响应、SSE/NDJSON/WebSocket JSON payload 默认启用），补齐工具结果与结构化响应嵌套字符串中内嵌 JSON 风格凭据字段的短口令脱敏；`Guard.redact_text` 默认仍只按密钥形状/URL 凭据脱敏，`Guard.redact_data` 未显式开启时行为不变；1.0.41 新增 `Redactor.redact_xml_like_fields` 并接入 `redact_markup_like_fields`，使既有片段回退（`Guard.redact_json_fragment`、`guard_model_output`、文本响应、工具结果/结构化字符串、流式/WS 非 JSON 回退）同时保守脱敏 XML 风格凭据元素文本，支持命名空间前缀、属性与 CDATA，跳过空值/已脱敏标签并保持幂等（1.0.41 未覆盖的自闭合标签与属性内凭据在 1.0.42 补齐）；1.0.44 将 YAML 块映射脱敏扩展到 `SafeToolkit` 工具通道：`read_file` 读取 `.yaml`/`.yml` 文件与 `http_get` 接收 YAML 响应（新增 `_YAML_TYPES`，接受 `application/yaml`/`application/x-yaml`/`text/yaml`/`text/x-yaml`/`+yaml`）时对结果文本启用 `Guard.redact_yaml_like_fields`，审计仍记 `source=tool_result` 并带 `tool`；1.0.43 新增 `Redactor.redact_yaml_like_fields` 与 `Guard.redact_yaml_like_fields`，为 `application/yaml`、`application/x-yaml`、`text/yaml`、`text/x-yaml` 与 `+yaml` 响应补齐 YAML 块映射凭据键脱敏（含引号键、`\uXXXX` 转义键、列表项、单双引号/普通标量、行尾注释与 `|`/`>` 字面量块标量，普通 `text/plain` 中的 `password: hunter2` 仍不触发）；1.0.42 新增 `Redactor.redact_xml_like_attributes` 并并入 `redact_xml_like_fields`，继续保守脱敏 XML/HTML 开始标签中的凭据属性值：属性自身局部名经 `is_sensitive_key` 命中（如 `token="..."`、`data-api-key="..."`），同一标签的 `name`/`id`/`key` 属性值为凭据名或 `type="password"` 时脱敏其 `value`/`content` 属性，敏感标签自身的 `value`/`content`/`data`/`text` 属性；支持单/双引号、无引号、自闭合标签与引号内 `>`，保留引号、空白和非敏感属性，跳过空值与已脱敏标签并保持幂等。；1.0.46 将非凭据命名响应头值的脱敏从纯文本形状升级为 `redact_json_fragment`（先做文本密钥形状/URL 凭据脱敏，再做保守 JSON 引号键值与 XML 元素/属性凭据字段脱敏），覆盖 `X-Debug-Context: {"password":"hunter2"}`、`X-Trace-Meta: <password>hunter2</password>` 这类非敏感头名携带短凭据的场景；凭据命名头仍整值替换，协议头跳过与审计 `source=http_response_header` 不变。；1.0.47 为 ASGI WebSocket 出站二进制帧补齐带 BOM 的 UTF-16 文本解码：识别 `FF FE`（UTF-16LE）与 `FE FF`（UTF-16BE），剥离 BOM 后解码并走既有 `_redact_structured_text` 与跨帧拆分检测，命中时按原 BOM 与字节序重新编码回写（UTF-8 二进制帧与非 BOM 二进制保持原逻辑，奇数字节/非法 UTF-16 不透明透传并清空跨帧状态）。它不能替代密钥轮换与最小权限。
- **测试覆盖**：`tests/test_rag_guard.py` 的 295 条离线单测、`tests/test_rag_guard_ops.py` 的 13 条操作面单测与 `tests/test_rag_guard_rbac.py` 的 7 条 RBAC 单测、`tests/test_alerts.py` 的 38 条告警通知单测（含工具结果提示注入边界（默认阻断、跨字段拼接、编码载荷、flag/关闭策略、SafeToolkit 文件与 HTTP 返回）5 条、 URL fragment 凭据参数（`#access_token=...`、OAuth 多参数、编码中文键、值内 `%26`）脱敏与 `has_secret` 1 条、 URL 查询参数广泛凭据键名（`client_secret`/`refresh_token`/`sessionid`/`private_key`/中文 `密码`）与编码分隔符（`%26`/`%23`）整值脱敏、`extra_sensitive_keys` 1 条、 `%uXXXX` Unicode 转义表单/URL 查询键名脱敏 1 条、urlencoded 多层编码键名（`%2570assword`/`api%2520key`/双层中文键/三层 `%252570assword`）脱敏 1 条、 YAML 节点属性 `!!str`/`&anchor` 不绕过键/值匹配 1 条、 YAML plain 键含 `/`/`+`/`$`/`@` 路径与连接符字符（块/序列/显式键/flow）脱敏 1 条、 YAML 跨行引号 flow 键（含嵌套 flow、flow 显式键与中文键）脱敏 1 条、中文凭据字段名（密码/api密钥/访问令牌/授权码/库密码）在 JSON/YAML 块/flow/多行显式键、CSV、urlencoded、XML 元素与属性中的脱敏及中文 `extra_sensitive_keys` 1 条、 `?` 独占行后缩进多行 plain/跨行引号显式键脱敏 1 条、 YAML 多行显式键（`? api` 续行 `key`、空行/行尾注释续行、跨行引号键）保留原键行并将 `: value` 折叠为 `: [REDACTED]` 1 条、 YAML plain 键含空格（`api key`/`client secret`/`access token`）在块映射、`- ` 序列项、显式键 `? key`、flow 映射与嵌套 flow 中的脱敏 1 条、CSV 逗号标题行后 `sep=;` 指令推断与有界前导行 1 条（并入既有 CSV 前导行测试）、部分/混合/标签与 Markdown 拆分编码及无 padding/URL-safe Base64 绕过回归 2 条、ASGI 请求体读取异常 fail-closed 与显式 fail-open 2 条、ASGI/WSGI 深层嵌套 JSON 响应 fail-closed/fail-open、审计写失败隔离与轮转各 2 条、中文紧邻密钥脱敏与扫描器字面量 2 条、扫描器 RG012 复用 DLP 字面量形状与 `dlp.extra_patterns` 1 条、Base64/Unicode 转义/百分号编码载荷中的密钥检测 1 条、URL 密钥阻断独立于 DLP 开关 1 条、关闭输出 DLP 时审计与拒绝参数仍强制脱敏 1 条、URL 百分号解码路径/查询/fragment 中的密钥检测 2 条、HTML 十进制/小写十六进制实体编码的注入/密钥还原检测 1 条、大写十六进制实体（含无分号）、大写 `%UXXXX` 与 ES6 `\u{XXXX}` 编码的注入/密钥扫描及 DLP 还原 1 条、urlencoded 字段名（含空值键）入库扫描 1 条、SafeToolkit HTTP 慢速滴流、DNS 解析总超时与 DNS 并发槽位有界/释放 3 条、审计文件/锁文件与新建审计目录 0600/0700（已有/新建/轮转）1 条、multipart 字段名/文件名（含空 part）扫描 1 条、WebSocket UTF-8/UTF-16/UTF-32 BOM 二进制帧脱敏/不透明二进制透传/二进制超限 3 条、WebSocket 入站扫描阻断/UTF-16 帧/超限 fail-closed 与关闭开关 2 条、ASGI 响应 trailers 脱敏/拒绝丢弃与 WebSocket close reason 脱敏/异常 fail-closed 3 条、WebSocket 握手头/拒绝响应脱敏与 fail-closed/fail-open 3 条、压缩 SSE/NDJSON 解压-脱敏-重压缩/拆分密钥/解压失败/raw deflate/压缩流惰性解压有界内存 3 条（ASGI+WSGI）、SafeToolkit HTTP 压缩响应 gzip/raw deflate 解压脱敏与压缩炸弹/不支持编码拒绝 1 条、SafeToolkit HTTP 响应头字段数/字节洪泛拒绝 1 条、审计日志/轮转/锁文件拒绝符号链接、FIFO 等非普通文件 1 条、WebSocket UTF-32 BOM 二进制帧出站脱敏/拒绝正文脱敏/入站扫描阻断 1 条、审计序列化失败隔离与代理字符转义 1 条、JSON 对象键入库扫描 1 条、XML/+xml 入库扫描 1 条、WSGI JSON 键与 XML 扫描 1 条、DLP 循环引用与 Guard 循环参数/结果脱敏 2 条、结构化敏感字段名脱敏 1 条与 `extra_sensitive_keys` 策略扩展 1 条、ASGI/WSGI 敏感响应头名称脱敏 1 条、扩展支付/AI/包仓库密钥形状 1 条、ASGI WebSocket 出站文本 DLP/二进制透传/关闭开关 1 条、WebSocket 超限/脱敏异常 fail-closed/开 1 条与 WebSocket 跨帧拆分密钥 close 1008 1 条、WSGI 延迟 `start_response` 脱敏与 `write()` 顺序 2 条、等保 2.0 三级合规模板与证据报告 9 条；1.24.0 新增持久化发件箱原子写入与幂等、退避重试、死信、手动重放、清理确认及 CLI 集成 5 条）加 `tests/test_rag_guard_wsgi_errors.py` 的 2 条回归测试（共 355 条；其中 1.7.0 新增 `GuardedMCPClient` 工具清单/工具调用与资源/提示词通道 2 条、1.9.0 新增 MCP 访问白名单策略校验与资源/提示词白名单过滤拒绝 2 条、1.10.0 新增 OIDC 校验器与 HS/RS 签名、claims 校验、JWKS HTTP 拉取缓存/轮换/限频/失败关闭、ASGI/WSGI SSO 网关鉴权与身份头防伪/剥离、审计哈希链与 503 降级、配置校验 11 条、1.11.0 新增资源模板元数据与补全通道守卫 2 条、1.12.0 新增 MCP 服务端 sampling 与 logging 回调守卫 2 条、1.13.0 新增轻量管理后台、集群高可用状态与 SIEM 转发 11 条、1.14.0 新增 RBAC 策略与后台权限矩阵 7 条、1.15.0 新增 MCP elicitation 回调守卫 1 条、1.16.0 新增 MCP roots 回调守卫 1 条、1.17.0 新增告警规则、滑动窗口、冷却去重、原子状态、HMAC Webhook、重试与失败回滚 11 条、1.24.0 新增持久化发件箱、指数退避、死信补偿与手动重放 5 条、1.18.0 新增 MCP 通用通知守卫 1 条、1.19.0 新增 MCP 资源订阅守卫 1 条、1.20.0 新增 MCP 服务端错误通道守卫 1 条、1.21.0 新增 MCP 分页清单守卫 1 条、1.22.0 新增 MCP 初始化响应守卫 1 条、1.23.0 新增 MCP 返回内容 URI 白名单校验 1 条、1.25.0 新增 MCP 嵌入资源引用 URI 白名单校验 1 条、1.26.0 新增 MCP 资源更新通知 URI 白名单校验 1 条、1.27.0 新增 MCP 每请求进度回调守卫 2 条、1.28.0 新增 MCP URL 模式 elicitation 站点白名单 1 条、1.29.0 新增告警发件箱积压统计、Prometheus 指标、单条检查、时间窗导出、保留期清理与 pending 删除确认 4 条、1.30.0 新增 MCP 服务端图标 URL 白名单过滤与脱敏 1 条、1.31.0 新增 MCP 有效内容 MIME 类型阻断 1 条、1.32.0 新增 Webhook v2 签名、时间戳窗口、nonce 防重放、密钥轮换与接收端验签 9 条、1.33.0 新增 Retry-After、最大延迟、抖动、结构化尝试记录、发件箱重试延迟透传与业务 alert_id 幂等 7 条、1.34.0 新增 MCP sampling includeContext/maxTokens 策略校验 1 条、1.35.0 新增 MCP 工具注解信任白名单过滤 1 条、1.36.0 新增 MCP 文本型 Blob 资源解码检查 4 条、1.37.0 新增 MCP Blob MIME 感知结构化脱敏 2 条、1.38.0 新增 Leader 选举/fencing、共享幂等缓存、非 Leader 跳过告警与发件箱重试尊重 Leader 4 条、1.39.0 新增 MCP sampling 工具允许清单/数量上限与 sampling 工具注解过滤 1 条、1.40.0 新增 MCP sampling toolChoice 模式策略校验 1 条、1.41.0 新增 MCP sampling 消息内嵌内容块守卫 1 条、1.42.0 新增 MCP logging 通知内容块守卫 1 条、1.43.0 新增 MCP sampling 请求规模上限 1 条）覆盖 24 个注入变体全阻断、正常文档 0 误报、编码/零宽/隐藏容器、策略校验、路径穿越与符号链接逃逸、HTTP 白名单与 SSRF 约束、CLI 退出码与 SARIF、CLI `--structured-json` 按字段名脱敏（含 `extra_sensitive_keys`）、执行器脱敏与审计、ASGI/WSGI 入库阻断/响应脱敏/超限行为（含纯文本、urlencoded、multipart 上传、413 请求上限、SSE 跨 chunk 事件脱敏、SSE 超大 event fail-closed/fail-open、NDJSON 逐行脱敏、gzip/deflate 请求解压扫描、压缩炸弹 413、损坏/不支持/多重编码拒绝、压缩请求解密后下游解析验证、gzip/deflate JSON/文本响应解压-脱敏-重压缩、文本响应字符集失败 fail-closed 与 fail-open、损坏/解压超限/不支持编码/压缩流解压脱敏、跨事件拆分与解压失败（默认检查，显式关闭 `fail_closed_on_uninspectable` 仍透传）、非受检类型压缩响应原样透传、JSON 任意字段全字符串与对象键扫描、XML/+xml 入库整篇扫描、JSON 对象键与嵌套值脱敏、ASGI/WSGI 文本与透传二进制响应的响应头脱敏、响应头非敏感值内嵌 JSON/XML 凭据字段与凭据头整值脱敏 1 条、ASGI WebSocket 出站消息脱敏与超限/异常关闭、SSE/NDJSON 跨事件拆分密钥终止（ASGI+WSGI）2 条、SSE/NDJSON 结构化敏感字段名脱敏（ASGI+WSGI）2 条与 WebSocket JSON 字段名脱敏/JSON delta 跨帧拆分检测 1 条、畸形/截断 JSON 凭据字段回退脱敏（DLP 直测 + ASGI SSE/NDJSON + WebSocket + WSGI）4 条、文本响应与模型输出内嵌 JSON 风格凭据字段脱敏 3 条、urlencoded 表单响应字段脱敏（Guard + ASGI + WSGI）3 条、工具结果与结构化响应嵌套字符串内嵌 JSON 凭据字段脱敏 4 条、XML 风格敏感元素与凭据属性字段脱敏（Guard 模型输出/工具执行 + ASGI/WSGI XML/HTML 响应：元素 4 条 + 属性 3 条）7 条、YAML 块映射、嵌套块容器、跨行引号标量、畸形/未闭合跨行引号、多行 plain 标量、空值/空引号缩进尾、显式映射键与 flow 映射凭据字段脱敏（Guard 直测 9 条 + ASGI + WSGI）11 条、`SafeToolkit` YAML 文件与 HTTP 响应脱敏 2 条、CSV/TSV 凭据列脱敏（Guard 直测 5 条含 BOM/`sep=` 前导行、非逗号 `sep=` 分隔符推断、注释/标题前导行与注释/标题后 `sep=` 指令 + ASGI `text/csv` + WSGI `text/tab-separated-values`）7 条、`SafeToolkit` CSV 文件与 HTTP CSV 响应脱敏 2 条、SSE/NDJSON 跨字段与 JSON/非 JSON 切换拆分检测（ASGI+WSGI）2 条、WebSocket 跨字段/格式切换拆分检测 1 条与流式拆分状态 LRU/多段拼接 1 条、畸形 JSON/缺失或不支持 Content-Type/畸形 multipart 的 fail-closed 与 fail-open、响应畸形/截断 JSON fail-closed 502 与 fail-open 原样透传、字符集感知 UTF-16/GB18030 文本与 JSON 解码、不可解码文本/未知字符集拒绝、multipart 不可检附件 415 与 fail-open、WSGI 原始请求/响应/流式/超限/Flask 集成、ASGI/WSGI 文本 BOM 与 UTF-16 字节序保真、WSGI NDJSON 逐行流式与行预算、WSGI 仅扫描写方法、负数/畸形 Content-Length 拒绝、WSGI trace id 沿用与非法请求头过滤、policy 路径加载与构造参数校验）；`tests/test_rag_guard_wsgi_errors.py` 覆盖 WSGI 请求体读取异常 fail-closed 与显式 fail-open；以及 `SafeToolkit` 的符号链接替换拒绝、非 UTF-8/超限、私网地址与多地址解析拒绝、HTTP 响应限制/内容类型/JSON 解析/不跟随重定向/响应头过滤与脱敏、`.yaml`/`.yml` 文件与 `application/x-yaml` 响应凭据字段脱敏；无符号链接权限的 Windows 环境自动跳过符号链接用例。另有 `scripts/rag_guard_fuzz.py` 的 705 条离线对抗性模糊测试（固定种子 `20261228`，覆盖单字符/混合编码、HTML/Markdown 拆分、无 padding/URL-safe Base64、大写 HTML 十六进制实体/无分号实体、`%UXXXX`、ES6 `\u{XXXX}` 与正常对照），已接入仓库门禁。真实 HTTP 验收与压测见第 7 节。
## 7. 真实服务验证与压测

`python scripts/rag_guard_benchmark.py --quick` 用于 CI 冒烟；完整压测使用：

```bash
python scripts/rag_guard_benchmark.py --output docs/rag_guard_benchmark.json
```

脚本分别在本地随机端口启动真实 ASGI 服务（`uvicorn examples.rag_guard_fastapi:app`）与 WSGI 服务（`examples/rag_guard_flask:app`，Werkzeug threaded WSGI server），走真实 HTTP 各验证 28 项行为（JSON/文本/SSE/NDJSON 脱敏、JSON 对象键脱敏、结构化敏感字段名脱敏、响应头脱敏、敏感响应头名称脱敏、扩展服务商密钥形状脱敏、中文紧邻密钥脱敏、深层嵌套 JSON 响应 fail-closed、trace id 传播、GET 入库路径不扫描、正常/投毒/JSON 键投毒/urlencoded 字段名投毒/XML 投毒/压缩/UTF-16/multipart 入库/multipart 字段名投毒、入库服务商密钥字面量阻断、Base64 编码密钥阻断、缺失 Content-Type、超限响应与畸形 JSON 响应 fail-closed；合计 56/56），再用 keep-alive 连接做顺序与并发请求，并读取服务端 `/proc/<pid>/status` 记录 RSS/峰值内存。2026-12-30 在 Linux 云主机上的实测结果（单进程 loopback，非生产 SLA）见 [`docs/rag_guard_benchmark.json`](rag_guard_benchmark.json)：

**ASGI / uvicorn（`RAGGuardMiddleware`）**

| 项目 | 请求数 | 吞吐 | p50 | p95 | p99 | 错误 |
|---|---:|---:|---:|---:|---:|---:|
| 顺序 `GET /agent`（JSON DLP） | 500 | 1018.83 req/s | 0.956 ms | 1.177 ms | 1.483 ms | 0 |
| 顺序 `POST /ingest`（干净 JSON 扫描） | 100 | 852.4 req/s | 1.089 ms | 1.493 ms | 1.76 ms | 0 |
| 并发 8 worker `GET /agent` | 800 | 1197.57 req/s | 6.442 ms | 9.158 ms | 11.232 ms | 0 |

服务端进程内存：压测前 RSS 51,072 KB，压测后 RSS 51,200 KB，峰值 RSS 51,200 KB

**WSGI / Flask + Werkzeug（`RAGGuardWSGIMiddleware`）**

| 项目 | 请求数 | 吞吐 | p50 | p95 | p99 | 错误 |
|---|---:|---:|---:|---:|---:|---:|
| 顺序 `GET /agent`（JSON DLP） | 500 | 725.81 req/s | 1.319 ms | 1.821 ms | 2.14 ms | 0 |
| 顺序 `POST /ingest`（干净 JSON 扫描） | 100 | 612.12 req/s | 1.581 ms | 2.026 ms | 2.199 ms | 0 |
| 并发 8 worker `GET /agent` | 800 | 549.88 req/s | 14.302 ms | 18.344 ms | 20.526 ms | 0 |

服务端进程内存：压测前 RSS 34,596 KB，压测后 RSS 35,364 KB，峰值 RSS 35,364 KB；56/56 功能检查通过


## 8. 等保 2.0 三级产品侧映射模板（1.8.0）

`rag-guard compliance` 内置 12 条 GB/T 22239-2019 第三级条款的产品侧映射（安全区域边界 `8.1.3.3` / `8.1.3.5`，安全计算环境 `8.1.4.3` / `8.1.4.4` / `8.1.4.7` / `8.1.4.8` / `8.1.4.11`），从真实策略文件与可选审计日志自动生成自查/对接材料，而不是空白清单：

- 自动评估并逐项给出证据与缺口：12 条中 11 条按策略配置 + 审计证据自动判定，`8.1.4.3 d)`（审计进程保护）标为 `manual`（不在 rag-guard 范围）。
- 证据来自真实输入：策略 SHA-256、审计哈希链 `verify_audit_chain` 结果（records/chained/seq/last_hash）、事件类型与决策分布、`tool_manifest.pinned_sha256` 指纹数量、DLP 是否启用及自定义模式条数。
- 状态含义：`partial` = 产品侧已支撑但仍有共享责任缺口（逐条列出）；`not_satisfied` = 策略开关关闭、哈希链校验失败或未配置个人信息 `dlp.extra_patterns`；`unverified` = 未提供 `--audit-log` 等可核验证据；`manual` = 需部署方/测评方人工确认。
- 诚实边界：报告头部带免责声明（不是测评机构结论，不覆盖物理环境、通信网络、安全管理制度等其余控制项）；`--print-template` 输出被测对象信息模板（系统名称、备案编号、部署区域、联系人等），用 `--evidence` 填回。当前映射不会把任何条款标成 `satisfied`：每条都保留部署方/其他组件的共享责任说明。

```bash
# 1) 生成被测对象信息模板并填写
rag-guard compliance --print-template -o evidence.json

# 2) 按策略与审计日志生成 Markdown 自查报告
rag-guard compliance --policy rag_guard_policy.json \
  --audit-log logs/rag_guard.jsonl --evidence evidence.json \
  --output compliance_report.md

# 3) JSON 供工单/资产系统接入；--fail-on-gap 在有 not_satisfied/unverified 时退出码 2（可接 CI）
rag-guard compliance --policy rag_guard_policy.json --audit-log logs/rag_guard.jsonl \
  --format json --fail-on-gap --output compliance_report.json
```


## 9. SSO / OIDC 单点登录网关（1.10.0）

`rag_guard.sso` 为 HTTP 服务提供零第三方依赖的 OIDC ID Token 校验与企业 SSO 接入：既可以直接用 `OIDCVerifier` 校验令牌，也可以用 `SSOGateMiddleware`（ASGI）或 `SSOGateWSGIMiddleware`（WSGI）在入口拦截未认证请求。

### 9.1 校验器 `OIDCVerifier`

```python
from rag_guard import OIDCVerifier

# 1) 通过 IdP 的 JWKS 地址在线校验（HTTPS，带缓存与限频；5 秒超时、1MB 响应上限）
verifier = OIDCVerifier(
    issuer="https://idp.example.com",
    audience="rag-guard",                 # 可传字符串或字符串序列（多个 client_id）
    jwks_uri="https://idp.example.com/.well-known/jwks.json",
    algorithms=["RS256"],                 # 只允许显式列出的算法，默认按信任材料选 RS256/HS256
    leeway=60.0,                          # 允许的时钟偏差（秒）
)

# 2) 或传入静态 JWKS 文档（离线/内网），避免运行时网络访问
verifier = OIDCVerifier(
    issuer="https://idp.example.com",
    audience="rag-guard",
    jwks=jwks_document,                   # {"keys": [...]} 或 JWK 字典列表
    required_claims=("tenant",),          # 额外必填非空 claim
)

# 3) 共享密钥（仅用于无法提供 JWKS 的内部系统，密钥至少 32 字节）
verifier = OIDCVerifier(
    issuer="https://idp.example.com",
    audience="rag-guard",
    hmac_secret=os.environ["OIDC_HMAC_SECRET"],
    algorithms=["HS256"],
)

claims = verifier.verify(token, nonce="expected-nonce")  # 失败抛 OIDCError(code=...)
```

- 校验内容：三段 JWT 结构、base64url 与 JSON 对象（拒绝重复键）、`alg` 必须在构造时允许的算法列表内（`alg: none` 与算法降级直接拒绝）、`crit` 头拒绝、RS256/RS384/RS512（PKCS#1 v1.5，RSA 密钥至少 2048 位，`use`/`key_ops`/`alg` 不匹配的 JWK 跳过）或 HS256/HS384/HS512 签名、`iss`、`aud`/`azp`（多个 `aud` 时必须提供 `azp` 且属于允许的 audience）、`exp`、`nbf`、`iat`（未来时间拒绝）、`sub` 非空、可选 `nonce`（常量时间比较）与额外 `required_claims`。`leeway` 仅作用于 `exp`/`nbf`/`iat`。
- 稳定错误码（`OIDCError.code`）：`malformed_token`、`unsupported_algorithm`、`unsupported_header`、`invalid_signature`、`unknown_kid`、`invalid_issuer`、`invalid_audience`、`token_expired`、`token_not_yet_valid`、`invalid_claims`、`invalid_nonce`、`invalid_jwks`、`jwks_unavailable`。
- JWKS 拉取：`JWKSClient(jwks_uri, timeout=5.0, max_bytes=1_000_000, cache_ttl=300.0, min_refresh_interval=30.0, require_https=True)` 禁用重定向、限制响应体大小、仅允许 HTTPS（`jwks_allow_insecure_http=True` 仅供内网/测试），按 `cache_ttl` 缓存，遇到未知 `kid` 时尝试强制刷新且两次刷新至少间隔 `min_refresh_interval` 秒；拉取/解析失败抛 `OIDCError("jwks_unavailable" | "invalid_jwks")` 并按 503 fail-closed。

### 9.2 ASGI 接入（FastAPI / Starlette）

```python
from fastapi import FastAPI, Request
from rag_guard import OIDCVerifier, SSOGateMiddleware

app = FastAPI()
app.add_middleware(
    SSOGateMiddleware,
    verifier=verifier,
    protected_prefixes=("/api", "/admin"),   # 默认 ("/",) 保护全部路径
    public_prefixes=("/health", "/metrics"), # 命中公开前缀则跳过认证
    allowed_groups=("rag-users", "admin"),   # 为空不限制；按 group_claim 读取组
    group_claim="groups",
    nonce=None,
    audit_path="logs/rag_guard.jsonl",       # 复用 AuditLogger 参数
    audit_chain=True,
)

@app.get("/api/me")
def me(request: Request):
    user = request.scope["rag_guard.sso"]    # {"subject", "email", "groups", "claims"}
    return {"subject": user["subject"], "groups": user["groups"]}
```

### 9.3 WSGI 接入（Flask / Django）

```python
# Flask
from flask import Flask, request
from rag_guard import OIDCVerifier, SSOGateWSGIMiddleware

app = Flask(__name__)
app.wsgi_app = SSOGateWSGIMiddleware(
    app.wsgi_app,
    verifier=verifier,
    protected_prefixes=("/api",),
    public_prefixes=("/health",),
    allowed_groups=("rag-users",),
    audit_path="logs/rag_guard.jsonl",
    audit_chain=True,
)

@app.get("/api/me")
def me():
    user = request.environ["rag_guard.sso"]
    return {"subject": user["subject"], "groups": user["groups"]}
# Django wsgi.py:
# application = SSOGateWSGIMiddleware(get_wsgi_application(), verifier=verifier, ...)
```

- 请求头与身份传递：仅接受 `Authorization: Bearer <token>`（缺失返回 401 `missing_token`，非 Bearer 或重复头返回 401 `invalid_scheme`，令牌错误按 `OIDCError.code` 返回 401）。认证成功后，中间件**先移除客户端传入的所有 `X-Rag-Guard-*` 身份头**，再注入 `X-Rag-Guard-Subject`、`X-Rag-Guard-Email`（有字符串 email 时）、`X-Rag-Guard-Groups`（逗号分隔），同时把结构化用户信息写入 ASGI `scope["rag_guard.sso"]` / WSGI `environ["rag_guard.sso"]`；头值会剔除不可打印 ASCII 并截断，防止 CRLF 注入。`allowed_groups` 非空而用户组不在其中时返回 403 `group_forbidden`。
- 路径匹配：前缀按路径段边界匹配（`/api` 匹配 `/api` 与 `/api/...`，不匹配 `/apix`）；`public_prefixes` 优先于 `protected_prefixes`。
- 失败状态码：401 带 `WWW-Authenticate: Bearer realm="rag-guard"`（无效令牌附 `error="invalid_token", error_description="<code>"`），403 带 `error="insufficient_scope"`，JWKS 不可用/文档非法返回 503 `jwks_unavailable`/`invalid_jwks`（fail-closed）；响应均带 `Cache-Control: no-store`。
- 审计：受保护路径上的每次放行/拒绝都会向 `AuditLogger` 写入 `event="sso_auth"`，字段为 `decision`（`allow`/`deny`）、`path`（截断到 512 字符）、`code`、成功的 `subject`、可选的合法 `trace_id`（来自 `X-Trace-Id`）；**不记录令牌原文或完整 claims**。支持 `audit_chain=True` 接入防篡改哈希链与 `rag-guard audit verify/export`。
- 边界：只保护 HTTP 请求；ASGI 的 `lifespan` 与 `websocket` scope 原样透传（WebSocket 端点如需认证请单独处理）。这是“验证 IdP 签发的令牌 + 网关拦截”，不包含浏览器重定向登录、授权码换 token 或刷新令牌流程；令牌仍应通过 HTTPS 传输，部署方需自行完成 IdP 应用注册与 `issuer`/`audience` 配置。


## 10. 轻量管理后台、集群高可用与第三方 SIEM 接入（1.13.0）

### 10.1 轻量管理后台 `rag_guard.console`

零运行时依赖、单页内联（无第三方资源）的运维面板，提供策略状态、集群状态、指标、最近审计事件与哈希链校验；API 为只读 + 一个校验动作，默认带 `X-Frame-Options: DENY`、`Cache-Control: no-store`、CSP `default-src 'none'`。

```python
from rag_guard import Guard, ConsoleASGIMiddleware, ManagementConsole

guard = Guard("policy.json", audit_path="logs/rag_guard.jsonl", audit_chain=True)
console = ManagementConsole(guard, token="change-me")        # token=None 表示不校验（仅建议内网/本机）
app = ConsoleASGIMiddleware(app, console=console, path="/_rag_guard")
# WSGI: app.wsgi_app = ConsoleWSGIMiddleware(app.wsgi_app, console=console)
```

独立启动：`rag-guard console --port 8787 --policy policy.json --audit-log logs/rag_guard.jsonl --token change-me [--cluster-state cluster.sqlite3 --cluster-node-id node-a --cluster-leader-name alert-dispatch --cluster-ttl 15]`（或 `serve_console()` / `running_console()`）。

- 鉴权：`X-Console-Token: <token>` 或 `Authorization: Bearer <token>`，常量时间比较；失败 401 JSON + `WWW-Authenticate`。团队部署请叠加 `SSOGateMiddleware`。
- 接口：`GET {path}`（HTML 面板）、`GET {path}/api/overview`（版本、运行时长、策略摘要、审计文件/体积/事件数、集群摘要）、`GET {path}/api/cluster`（节点、quorum、Leader、租约到期时间与当前节点角色；元数据中的 token/secret/password/api key/authorization/credential 等字段脱敏）、`GET {path}/api/audit?limit=50&event=&decision=&trace_id=`（倒序、`limit` 上限 `max_events`，默认 200）、`GET {path}/api/metrics`（Prometheus 文本 + 快照）、`POST {path}/api/verify`（哈希链校验报告）；未知路径 404，非 GET/POST 返回 405 + `Allow`，挂载前缀之外原样透传给被包装应用。
- 边界：面板不做写操作与策略热更新（避免把高危写权限暴露在轻量界面上）；只读最近事件与全量审计计数，超大审计日志的概览统计为全量扫描，生产建议接 `siem` 转发而不是频繁轮询面板 API。

### 10.2 集群高可用状态 `rag_guard.cluster.ClusterState`

基于单个 SQLite（WAL）文件的协调原语，供多 worker / 多节点共享同一可靠存储（共享卷、NFSv4/SMB）使用；事务用 `BEGIN IMMEDIATE` 串行化原子读改写：

- **节点注册与法定人数**：`register_node(endpoint, version, ttl, meta)` / `heartbeat(ttl)` / `deregister_node()` / `list_nodes(include_stale=)` / `prune_stale()`；`quorum(size=)` 给出存活数、总数、严格多数门槛与 `healthy`。
- **选主与 fencing token**：`acquire_leader(name, ttl)`（同持有者续期或租约过期后可抢占，换主时 `token` 单调 +1）、`renew_leader(...)`（仅持有者且未过期时成立）、`step_down()`、`get_leader()`。下游资源应记录并拒绝小于当前 `token` 的写请求。
- **分布式限流**：`check_rate_limit(scope, limit, window_seconds, cost=1)` 固定窗口计数跨节点共享，返回 `allowed/count/remaining/limit/reset_at`。
- **跨节点防重放**：`remember_nonce(key, ttl)` 首次返回 `True`、重复返回 `False`，`is_nonce_seen(key)`，`delete_nonce(key)` 可释放失败预留；请传摘要（如 SHA-256(`jti`)），不要把原始令牌写入共享库。`ClusterIdempotencyCache` 提供带前缀的 `seen/release` 接口，可用于 Webhook nonce 或业务 `alert_id` 共享去重。
- **审计链锚点**：`sync_audit_anchor(name, log_path)` 读取哈希链日志尾部 `(seq, hash)` 并与集群锚点比较：`ok` / `ahead`（推进锚点）/ `behind`（本地落后，不覆盖）/ `diverged`（同 seq 不同 hash，检测篡改或分叉）；`read_audit_anchor(name)` 读取当前锚点。日志缺失、为空、尾部非法或未启用哈希链时抛 `ClusterError`。
- 查看：`rag-guard cluster status --state cluster.sqlite3 --node-id node-a --leader-name alert-dispatch [--register --node-version 1.43.0] [--prune]` 输出节点、法定人数与 leader JSON。
- 租约操作：`rag-guard cluster acquire|renew|step-down --state cluster.sqlite3 --node-id node-a --name alert-dispatch --ttl 15`。`acquire`/`renew` 成功退出码为 0，未获得租约为 2，参数或存储错误为 1。

### 10.3 第三方 SIEM / 日志管道 `rag_guard.siem`

`SiemForwarder(audit_log, transport=..., fmt="cef|leef|syslog|json", checkpoint=..., batch_size=100, max_events=0, retries=0, retry_backoff=0)` 增量读取审计 JSONL，按「位点 + 文件身份（device/inode）」检查点转发：

- **格式**：`format_cef`（ArcSight CEF 0，`rt` 毫秒时间、`suser`、`cs1`–`cs6`、`msg`，blocked/deny/error 等 `severity=8`，其余 `3`，对 `\`、`|`、`=` 与换行做转义）、`format_leef`（LEEF 2.0，`^` 分隔）、`format_syslog`（RFC 5424，local0，高severity 用 warning `<132>`、其余 info `<134>`，SD 参数 `rag-guard@32473`）、`format_json`（紧凑单行）。`format_event(event, fmt)` 统一分发。
- **传输**：`HTTPTransport(url, headers=, timeout=, mode="ndjson|json_array|splunk_hec")`（只允许 http/https，拒绝头名/头值中的 CRLF，仅 2xx 视为成功）、`SyslogTransport(host, port=514, protocol="udp|tcp", timeout=)`（TCP 换行分帧）、`MemoryTransport` / `CallbackTransport`（测试、干跑）。
- **CLI**：`rag-guard siem forward --audit-log logs/rag_guard.jsonl --format cef --checkpoint siem.checkpoint.json --http-url https://siem.example/ingest --http-header "Authorization: Bearer ..." [--http-mode splunk_hec]`；或 `--syslog-host/--syslog-port/--syslog-protocol`；`--dry-run` 把格式化事件打到 stdout（摘要到 stderr，不写检查点）；输出 JSON 摘要（`ok/read/sent/invalid/batches/offset/remaining`），失败退出码 1。
- **交付语义与边界**：至少一次（at-least-once）——只有整批发送成功后才原子推进检查点，失败批次下次重发（可用审计 `seq` 在 SIEM 侧去重）；仅消费以换行结尾的完整行，尾部未写完的半行留待下次；日志轮转（inode/device 变化）或原地截断（size < offset）时自动从 0 重读当前文件；无法解析/非对象的行计入 `invalid` 并跳过；检查点文件 0600、父目录 0700。转发内容为审计日志本身（调用方应确保审计事件已脱敏），默认不重试（`--retries` 可配指数退避）。


## 11. 基于角色的访问控制 RBAC（1.14.0）

`rag_guard.rbac` 提供零依赖的角色/权限模型，与管理后台原生集成，也可在业务代码中直接调用。

```json
{
  "version": 1,
  "roles": {
    "viewer": ["console:view", "policy:read", "metrics:read"],
    "auditor": ["console:view", "policy:read", "metrics:read", "audit:read", "audit:verify", "audit:export"],
    "operator": ["console:view", "policy:read", "metrics:read", "policy:write"],
    "admin": ["*"]
  },
  "user_bindings": {"alice": "admin"},
  "group_bindings": {"rag-admins": ["admin"], "security": "auditor", "*": "viewer"},
  "default_role": null
}
```

- **原子权限**：`console:view`、`policy:read`、`policy:write`、`metrics:read`、`audit:read`、`audit:verify`、`audit:export`、`rbac:manage`；只有 `admin` 使用 `"*"` 通配全部权限。未在角色中显式授予的权限一律拒绝。
- **角色解析**：`roles_for(subject, groups)` 合并 `user_bindings[subject]` 与 `group_bindings[group]`（`group_bindings["*"]` 匹配任意已认证主体），按角色名排序去重；未命中任何绑定且 `default_role=null` 时返回空角色并拒绝；`default_role` 必须引用已定义角色；空主体始终无角色。主体/组比较为精确、区分大小写字符串。
- **判定**：`RBACPolicy.authorize(subject, groups, permission)` 返回 `{allowed, permission, subject, groups, roles, permissions, reason}`，`reason` 为 `ok` / `no_role` / `missing_permission`；`permissions_for()` 返回权限集合。`load_rbac_policy(path|dict|RBACPolicy)` 校验 JSON 并对未知顶层键、未知权限、未知角色引用、空角色/空绑定、错误类型、非 1 版本抛 `RBACError`（`ValueError` 子类）。`RBACPolicy.default()` / `DEFAULT_RBAC_DICT` 提供四个标准角色（viewer/auditor/operator/admin）与空绑定模板。
- **管理后台权限矩阵**：`ManagementConsole(..., rbac=path_or_dict_or_policy)` 启用（CLI `rag-guard console --rbac rbac.json`）。共享令牌（如配置）仍先校验返回 401；随后从 `X-Rag-Guard-Subject` / `X-Rag-Guard-Groups`（逗号分隔，由 SSO 网关网脱伪造头后注入）解析身份，主体缺失返回 401 `unauthenticated` + `WWW-Authenticate: Bearer`；已认证但无权限返回 403 `{"error":"forbidden","permission":...,"reason":...,"subject":...,"roles":[...]}`。
  - `GET {path}`、`GET /api/overview` → `console:view`
  - `GET /api/audit` → `audit:read`
  - `GET /api/metrics` → `metrics:read`
  - `GET|POST /api/verify` → `audit:verify`
  - `GET /api/me` → 任意已认证主体，返回 `subject/groups/roles/permissions`
  - 可通过 `identity_resolver(headers) -> (subject, groups)` 接入自定义身份来源。
- **CLI**：`rag-guard rbac init [output] [--force]` 写入模板（默认 `rag_guard_rbac.json`）；`rag-guard rbac check --policy FILE [--subject S] [--group G ...] [--permission P] [--format json|text]` 未给 `--permission` 时列出角色与权限（退出码 0），给出权限时允许 0 / 拒绝 2 / 策略错误 1。
- **边界**：控制台只信任 SSO 网关或可信反向代理注入的身份头；若未经过 SSO 网关直接暴露控制台，客户端可伪造 `X-Rag-Guard-*` 头，此时必须同时配置共享令牌并仅在内网/受信代理后使用，或改用 `identity_resolver` 校验自有签名凭证。RBAC 只负责授权判定，不包含用户存储、密码登录或令牌签发；`policy:write`/`rbac:manage` 等写权限预留给后续写接口与外部调用方，当前管理后台所有端点均为只读。

## 12. 告警规则、窗口聚合、Webhook 投递与持久化发件箱（1.17.0 / 1.24.0 / 1.29.0）

`rag_guard.alerts` 提供零依赖的告警评估器，可把审计 JSONL 中的事件按规则聚合、去重、冷却，并通过 HMAC-SHA256 签名的 Webhook 外发。它不直接读取模型输出或原始请求参数；告警样本只保留 `ts`、`seq`、`event`、`decision`、`outcome`、`action`、`trace_id`、`tool`、`source`、`count`、`rules`、`code`、`reason`、`request_id` 等安全字段。

```json
{
  "version": 1,
  "rules": [
    {
      "id": "input_blocked",
      "name": "高危输入被阻断",
      "enabled": true,
      "severity": "high",
      "events": ["input_blocked"],
      "threshold": 1,
      "window_seconds": 60,
      "cooldown_seconds": 300,
      "dedupe_fields": ["event", "source", "rules"],
      "include_event": true
    }
  ]
}
```

- **匹配条件**：每条规则可按 `events` / `event_prefixes`、`decisions`、`sources`、`tools` / `tool_prefixes`、`rules` 过滤；`threshold` 是滑动窗口内的命中次数，`window_seconds` 是窗口长度，`cooldown_seconds` 是同一去重指纹再次告警前的抑制时间。
- **去重指纹**：`dedupe_fields` 只允许 `event`、`decision`、`outcome`、`action`、`tool`、`source`、`rules`、`code`；这些字段规范化后计算 SHA-256 前 16 位，同一指纹在冷却期内只累计 `suppressed`，不重复发送。
- **状态持久化**：`AlertState` 使用临时文件、`fsync`、`0600` 权限和 `os.replace` 原子替换；状态文件目录权限为 `0700`。`--dry-run` 只评估，不写状态、不投递。
- **持久化发件箱**：`AlertOutbox` 把最终投递失败的告警按 `alert_id` 幂等保存，记录尝试次数、最近错误、下次重试时间、投递结果和状态。默认最多尝试 5 次，初始退避 30 秒并指数增长；可通过 `retry_max_delay` / `--retry-max-delay` 限制最大等待，通过 `retry_jitter` / `--retry-jitter` 加入随机抖动，并识别 Webhook 错误上的 `Retry-After`。达到上限后进入 `dead`，可在恢复后用 `--include-dead` 手动补偿。`delivered` 与 `dead` 记录默认各保留最近 1000 条。`summary()` 汇总 pending/delivered/dead、到期数量、最老 pending/dead 年龄、下一次重试时间和高频错误；`prometheus_metrics()` 输出状态计数、到期数、积压年龄和下次重试时间。`prune_retention()` 可按 delivered/dead 保留期清理，pending 永远不会被保留期任务删除；`purge` 删除 pending 时必须显式传入 `allow_pending=True`。
- **Webhook 签名与防重放（1.32.0）**：`WebhookSink` 默认发送 v2 签名，请求头包含 `X-Rag-Guard-Timestamp`、`X-Rag-Guard-Nonce`、`X-Rag-Guard-Key-Id` 与 `X-Rag-Guard-Signature: sha256=<hex>`；签名内容为 `timestamp + "." + nonce + "." + body`。`signing_version="v1"` 可继续使用旧的 `timestamp + "." + body` 格式，但不提供 nonce 防重放。接收端使用 `WebhookVerifier` 校验时间戳窗口、密钥 ID、HMAC 签名和 nonce；`WebhookNonceCache` 是单进程内存缓存，多 worker/多实例应注入共享缓存（如 Redis）。示例接收端见 `scripts/webhook_receiver_example.py`，生产环境仍应使用 HTTPS 或受信内网 HTTP，并由部署方保护密钥与接收端可用性。
- **Webhook 退避、结构化尝试与业务幂等（1.33.0）**：`WebhookSink` 支持 `retry_max_delay`、`retry_jitter` 和 `Retry-After`（数字秒或 HTTP-date），每次尝试在返回值的 `attempts` 中记录 `attempt`、`status`、`error`、`retry_after` 与实际 `delay`；最终失败异常也携带 `attempts` 和 `retry_after`，`AlertOutbox` 会把服务端要求的等待时间用于下一次补偿。CLI 的 `alerts test`、`alerts scan`、`alerts outbox retry/list/stats/inspect/export/purge/prune` 均提供 `--retry-max-delay` 与 `--retry-jitter`。接收端示例新增 `WebhookAlertIdCache`，按业务 `alert_id` 去重；该缓存仍是单进程、best-effort，多实例或强一致场景应使用共享原子存储，并把告警处理与 `alert_id` 幂等事务绑定。

- **Leader 单写者与共享幂等预留（1.38.0）**：`AlertManager` 与 `AlertOutbox.retry` 可传入 `ClusterState`。非 Leader 节点不会评估阈值、发送 Webhook 或补偿发件箱；Leader 租约获取失败时 fail-closed，并在结果中返回 `leader_lease_error`。成功投递的告警会附带 `leader.node_id`、`leader.token` 与 `expires_at` 作为 fencing 元数据。CLI 的 `alerts test`、`alerts scan`、`alerts outbox retry` 均支持 `--cluster-state`、`--cluster-node-id`、`--leader-name`、`--leader-ttl`。`ClusterIdempotencyCache` 可把接收端 nonce/`alert_id` 预留迁移到共享 SQLite；它只负责预留与释放，不替代告警状态、发件箱或业务事务。

  最小接入：

  ```python
  import os
  from rag_guard.alerts import WebhookVerifier, WebhookVerificationError

  verifier = WebhookVerifier(
      os.environ["RAG_GUARD_WEBHOOK_SECRET"],
      max_age=300,
      allow_legacy_v1=False,
  )
  try:
      meta = verifier.verify(raw_body, request_headers)
  except WebhookVerificationError as exc:
      return 401, {"error": exc.code}
  ```

  零依赖示例服务端：

  ```bash
  RAG_GUARD_WEBHOOK_SECRET='replace-with-a-long-random-secret' \
  RAG_GUARD_WEBHOOK_PORT=8765 \
  python3 scripts/webhook_receiver_example.py
  ```

  示例只记录 `alert_id`、规则、严重级别和验签元数据，不记录原始请求体；生产环境仍应使用 HTTPS 或受信内网 HTTP，并由部署方保护密钥与接收端可用性。
- **重试与失败回滚**：网络错误、超时以及 `408`、`425`、`429`、`500`、`502`、`503`、`504` 会按指数退避重试；默认重试 2 次，可配置最大延迟、抖动和 `Retry-After`。若最终投递失败，`AlertManager` 会把该规则指纹的阈值/冷却状态恢复到投递前快照，并把告警写入 outbox，使后续事件可以再次触发，避免“状态已推进但告警丢失”。
- **CLI**：
  - `rag-guard alerts init [output] [--force]`：写入默认告警策略，默认文件为 `rag_guard_alerts.json`。
  - `rag-guard alerts check --policy FILE`：校验策略 JSON、字段、枚举、阈值、窗口、冷却和去重字段。
  - `rag-guard alerts test --policy FILE --event-json '{"event":"input_blocked",...}' [--webhook-url URL] [--secret SECRET] [--send] [--cluster-state CLUSTER.sqlite3 --cluster-node-id NODE --leader-name alert-dispatch --leader-ttl 15]`：评估单条事件；`--send` 时必须提供 Webhook 地址。
  - `rag-guard alerts scan --audit-log AUDIT.jsonl --policy FILE [--state STATE.json] [--outbox OUTBOX.json] [--outbox-max-attempts N] [--outbox-retry-backoff SECONDS] [--since-seq N] [--limit N] [--webhook-url URL] [--secret SECRET] [--timeout 5] [--retries 2] [--dry-run] [--show-alerts] [--fail-on-alert] [--cluster-state CLUSTER.sqlite3 --cluster-node-id NODE --leader-name alert-dispatch --leader-ttl 15]`：扫描审计 JSONL 并输出聚合结果；`--fail-on-alert` 在产生告警时返回非零退出码，适合 CI 或巡检脚本。
  - `rag-guard alerts outbox list [--path OUTBOX.json] [--status pending|delivered|dead] [--limit N]`：查看发件箱记录。
  - `rag-guard alerts outbox stats [--path OUTBOX.json] [--prometheus]`：查看积压、到期、最老记录年龄、下次重试和高频错误；`--prometheus` 输出 Prometheus 文本。
  - `rag-guard alerts outbox inspect --alert-id ID [--path OUTBOX.json]`：查看单条记录的尝试次数、错误、投递结果和时间戳。
  - `rag-guard alerts outbox export [--path OUTBOX.json] [--status pending|delivered|dead] [--since TS] [--until TS] [--time-field created_at|updated_at|delivered_at|next_attempt_at] [--limit N] [--format json|jsonl]`：按状态和时间窗导出记录。
  - `rag-guard alerts outbox retry [--path OUTBOX.json] --webhook-url URL [--secret SECRET] [--limit N] [--due-only|--all] [--include-dead] [--dry-run] [--cluster-state CLUSTER.sqlite3 --cluster-node-id NODE --leader-name alert-dispatch --leader-ttl 15]`：补偿到期的 pending 记录；`--include-dead` 同时重放死信，`--dry-run` 只列出候选记录。配置集群后，非 Leader 节点会跳过补偿。
  - `rag-guard alerts outbox purge [--path OUTBOX.json] [--status all|pending|delivered|dead] [--older-than-seconds N] [--allow-pending] --yes`：清理记录；删除操作必须显式传入 `--yes`，删除 pending 还必须传入 `--allow-pending`。
  - `rag-guard alerts outbox prune [--path OUTBOX.json] [--delivered-older-than-seconds N] [--dead-older-than-seconds N] --yes`：按 delivered/dead 保留期清理；pending 不参与保留期清理。
- **边界**：告警模块只负责规则匹配、本地状态、本地发件箱和投递，不提供告警后端、值班排班、通知升级、密钥管理或 Webhook 接收端鉴权；Webhook URL、签名密钥、状态文件和 outbox 文件属于部署方保护资产。outbox 是单文件、单写者的本地持久化队列，不是分布式消息队列；1.38.0 的 Leader 门禁可避免共享集群中的非 Leader 节点重复扫描或补偿，但不提供跨节点 outbox 复制、多消费者竞争或跨存储事务。多实例部署仍应让每个实例使用独立 outbox，或由外部消息队列/调度器统一消费。
