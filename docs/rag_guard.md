# rag-guard：RAG / Agent 的 AI 安全网关与生产防护工具

`rag-guard` 是把靶场里验证过的**确定性防线**（路径白名单、出口 URL 白名单、密钥脱敏、审计）抽出来的生产工具，不是新的靶场或评测脚本。它零运行时依赖、不联网、不调用模型，可直接作为 Python SDK、CLI 或 ASGI / WSGI 中间件接入现有 RAG / Agent 服务。

> **定位与边界**：面向 RAG / Agent 的确定性 AI 安全网关 + 可复现红队评测基线中的防御组件，不是通用安全大平台。先看 [`rag_guard_threat_model.md`](rag_guard_threat_model.md)（威胁模型与已知限制）；5 分钟演示运行 `python scripts/quickstart_rag_guard.py`；真实小应用接入前后对比见 [`INTEGRATION_CASE.md`](INTEGRATION_CASE.md)（报告 [`integration_case.json`](integration_case.json)）；第三方开源项目 Local PDF Chat RAG 接入案例见 [`ADOPTION_CASE.md`](ADOPTION_CASE.md)（报告 [`adoption_case.json`](adoption_case.json)）；一页 Case Study 见 [`CASE_STUDY.md`](CASE_STUDY.md)（English: [`CASE_STUDY.en.md`](CASE_STUDY.en.md)）；1.0.77 对抗性模糊测试（627 条编码/标签/Markdown/Base64 变异）见 [`RAG_GUARD_FUZZING.md`](RAG_GUARD_FUZZING.md)（报告 [`rag_guard_fuzz.json`](rag_guard_fuzz.json)）。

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
rag-guard --version          # rag-guard 1.0.79
python -m rag_guard version  # 未安装时可用模块方式调用

# 离线测试（211 条 rag-guard 单测）
python -m unittest tests.test_rag_guard tests.test_rag_guard_wsgi_errors -v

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

# execute() 会校验参数、用规范化后的参数调用 handler，并对返回值做 DLP 脱敏
safe_result = guard.execute("read_file", {"path": "kb/leave_policy.md"}, tools.read_file)

# 3) 模型最终回答脱敏
safe_answer = guard.guard_model_output(model_answer)

# 也可只做检查：guard.enforce_tool_call(...) 拒绝时抛 GuardDenied
```

`Guard.execute(tool, args, handler)` 的行为：

1. 按策略检查工具名与参数；未知工具、越界路径、不允许的 URL 直接拒绝，`handler` 不会被调用。
2. 路径工具把 `args["path"]` 规范化为 realpath 后的绝对路径再传给 `handler`（`read_file` 用 `path_mode="file"`，`list_dir` 用 `path_mode="dir"`）。
3. 返回结果递归脱敏（dict / list / tuple / str）后返回；审计日志只记录脱敏后的参数和命中次数，不写原始密钥；即使显式关闭输出 DLP（`dlp.enabled=false`），审计参数与拒绝决定返回的 `sanitized_args` 仍由独立密钥探测脱敏，允许调用传给执行器的参数则按 `dlp.enabled` 原样传递。

工具策略要点：

- `read_file` / `list_dir`：`allowed_roots` 相对策略文件目录解析；拒绝 `..` 穿越与指向根目录外的符号链接；可加 `allowed_extensions`、`max_bytes`、`max_entries`。
- `http_get`：`allowed_hosts` 支持精确域名和 `*.example.com` 子域通配（空列表 = 全拒绝）；校验 scheme、禁止 URL userinfo、禁止路径 `..`、限制 query 参数个数与单值长度、默认禁止 `%XX` 编码的 path/query；URL 中含密钥或 `token=` 等敏感参数直接拒绝；除原始 URL、fragment 外，还会检查百分号解码后的 fragment、路径与 `parse_qsl` 解码后的 query 键/值，即使策略允许百分号编码路径/查询也无法用编码绕过密钥检测。该检查由 `block_secret_in_url` 策略控制，独立于 `dlp.enabled` 输出脱敏开关（即使关闭输出 DLP，URL 外带密钥仍会阻断）。请求固定发送 `Accept-Encoding: identity`；若上游仍返回 `Content-Encoding: gzip`/`x-gzip`/`deflate`（含 raw deflate），按 `max_response_bytes` 有界解压后再按文本/JSON/YAML/CSV 通道脱敏（解压后仍受同一 `max_response_bytes` 上限约束，压缩炸弹返回 `SafeToolError(response_too_large)`，损坏压缩体返回 `invalid_response_encoding`，`br`/多重编码等返回 `unsupported_content_encoding`）。响应状态行与响应头读取有上限：总字节最多 64 KiB、单次响应头字段最多 100 个（含 `1xx` 中间响应的头也计入总字节），超出返回 `SafeToolError(response_headers_too_large)`，防止恶意服务端用超大/超多响应头洪泛内存。
- 未知工具默认拒绝；`kind: "safe"` 用于 `calc` 这类纯计算工具。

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
- **版本与发布**：当前版本 `1.0.79`。发布工作流 `.github/workflows/release.yml` 支持两种触发：推送 `rag-guard-v*` 标签自动发布，或在 GitHub Actions 手动运行 `workflow_dispatch` 并填已有标签（默认 `rag-guard-v1.0.79`，用于补发已存在的版本）。流程：校验标签与 `pyproject.toml`/`__init__.py` 版本一致 → lint → 211 条 rag-guard 单测 → 真实 HTTP 冒烟 → 构建 wheel 与 sdist → 干净 venv 安装校验 → 生成 `SHA256SUMS` → 创建 GitHub Release（已存在则跳过）。工作流仅发布 GitHub Release，不上传 PyPI；`GITHUB_TOKEN` 仅在作业级别授予 `contents: write`（顶层默认 `contents: read`，不需要 `id-token: write`），`actions/checkout` 与 `actions/setup-python` 固定到完整 commit SHA，构建/测试依赖固定精确版本（`pip==26.3.1`、`build==1.6.1`、`ruff==0.17.8`、`flask==3.1.3`）。安装：从 GitHub Release 下载 wheel/sdist，例如 `pip install https://github.com/1ouxilisi/rag-agent-redteam-lab/releases/download/rag-guard-v1.0.79/rag_guard-1.0.79-py3-none-any.whl`，或使用源码 `pip install -e .`。
- **DLP 基于正则、内置密钥形状与敏感字段名**：JSON 对象键与字符串值都会递归脱敏（包括嵌套 dict/list/tuple），循环引用节点替换为 `[REDACTED]` 而不是递归到 `RecursionError`，共享非循环引用仍分别检查；密钥边界按 ASCII 标识符判断，因此 `密钥sk-...泄露` 这类密钥紧邻中文字符的写法也会命中；结构化对象中字段名归一化后以 `password`/`secret`/`apikey`/`accesskey`/`privatekey`/`token`/`authorization`/`cookie`/`sessionid` 等结尾的凭据字段（含 `db_password`、`X-API-Key`、`clientSecret`、`debug_token`、`Set-Cookie`）整值替换为脱敏标签，即使值是短口令或不匹配任何密钥形状；`token_count`、`tokens`、`secretary`、`public_key` 与空值/`null` 不误删；业务私有字段名用 `dlp.extra_sensitive_keys` 追加。JSON/文本/二进制响应头也会做 DLP 扫描：敏感头名（归一化后以 `password`/`secret`/`apikey`/`token`/`authorization`/`cookie`/`sessionid` 等结尾，如 `X-API-Key`、`X-Auth-Token`、`Authorization`、`Set-Cookie`）整值替换，其余头值按密钥形状脱敏（如 `X-Debug-Token`、带凭据或 token 的 `Location`），并记 `dlp_redaction`（`source=http_response_header`），`content-length`/`content-encoding` 等协议头不改写；覆盖常见 `sk-`、Stripe（`sk_live_`/`rk_live_`/`whsec_`）、Hugging Face（`hf_`）、Groq（`gsk_`）、npm、PyPI、SendGrid、Google OAuth（`ya29.`）、Slack（含 `xapp-`）、AWS、GitHub、JWT、Bearer、URL 凭据、PEM 私钥和敏感 query 参数；业务自有密钥格式用 `dlp.extra_patterns` 补充；扫描器 `RG012_SECRET_LITERAL` 与 DLP 共用同一组内置字面量规则及 `dlp.extra_patterns`，避免入库检测与输出脱敏规则漂移。1.0.35 起 DLP 与入库扫描器共用逐字符去混淆/去标签与 Markdown 强调/行内代码分隔符视图（单字符与混合实体/百分号/Unicode 转义、全角、零宽、最多 8 轮嵌套、无 padding/URL-safe Base64），按原始 span 替换并保持幂等，并避免吞掉 Markdown 链接闭合 `)` 等标点；同形字、组合附加符号、CSS 转义、超出 8 轮的极端嵌套与普通自由文本赋值式口令不在保证内；WebSocket 跨帧密钥探测同样复用该视图。1.0.37 为 SSE/NDJSON 与 WebSocket 的畸形/截断 JSON 回退增加保守的引号键值敏感字段脱敏；1.0.38 将同一回退扩展到 `text/*` 文本响应与 `guard_model_output`，支持畸形/有效 JSON 片段、尾部逗号、裸标量、未闭合字符串与 `\uXXXX` 转义键名，并保持普通自由文本 `password: hunter2` 不误删；1.0.39 增加 `Redactor.redact_form_urlencoded` / `Guard.redact_form_urlencoded`，补齐 `application/x-www-form-urlencoded` 响应中 `password=hunter2`、`access_token=...` 等凭据字段（含编码键名）的整值脱敏，普通 JSON 响应仍走结构化递归脱敏；1.0.40 为 `Redactor.redact_obj` / `Guard.redact_data` 增加显式 `embedded_json` 回退（`Guard.sanitize_tool_result`、HTTP JSON 响应、SSE/NDJSON/WebSocket JSON payload 默认启用），补齐工具结果与结构化响应嵌套字符串中内嵌 JSON 风格凭据字段的短口令脱敏；`Guard.redact_text` 默认仍只按密钥形状/URL 凭据脱敏，`Guard.redact_data` 未显式开启时行为不变；1.0.41 新增 `Redactor.redact_xml_like_fields` 并接入 `redact_markup_like_fields`，使既有片段回退（`Guard.redact_json_fragment`、`guard_model_output`、文本响应、工具结果/结构化字符串、流式/WS 非 JSON 回退）同时保守脱敏 XML 风格凭据元素文本，支持命名空间前缀、属性与 CDATA，跳过空值/已脱敏标签并保持幂等（1.0.41 未覆盖的自闭合标签与属性内凭据在 1.0.42 补齐）；1.0.44 将 YAML 块映射脱敏扩展到 `SafeToolkit` 工具通道：`read_file` 读取 `.yaml`/`.yml` 文件与 `http_get` 接收 YAML 响应（新增 `_YAML_TYPES`，接受 `application/yaml`/`application/x-yaml`/`text/yaml`/`text/x-yaml`/`+yaml`）时对结果文本启用 `Guard.redact_yaml_like_fields`，审计仍记 `source=tool_result` 并带 `tool`；1.0.43 新增 `Redactor.redact_yaml_like_fields` 与 `Guard.redact_yaml_like_fields`，为 `application/yaml`、`application/x-yaml`、`text/yaml`、`text/x-yaml` 与 `+yaml` 响应补齐 YAML 块映射凭据键脱敏（含引号键、`\uXXXX` 转义键、列表项、单双引号/普通标量、行尾注释与 `|`/`>` 字面量块标量，普通 `text/plain` 中的 `password: hunter2` 仍不触发）；1.0.42 新增 `Redactor.redact_xml_like_attributes` 并并入 `redact_xml_like_fields`，继续保守脱敏 XML/HTML 开始标签中的凭据属性值：属性自身局部名经 `is_sensitive_key` 命中（如 `token="..."`、`data-api-key="..."`），同一标签的 `name`/`id`/`key` 属性值为凭据名或 `type="password"` 时脱敏其 `value`/`content` 属性，敏感标签自身的 `value`/`content`/`data`/`text` 属性；支持单/双引号、无引号、自闭合标签与引号内 `>`，保留引号、空白和非敏感属性，跳过空值与已脱敏标签并保持幂等。；1.0.46 将非凭据命名响应头值的脱敏从纯文本形状升级为 `redact_json_fragment`（先做文本密钥形状/URL 凭据脱敏，再做保守 JSON 引号键值与 XML 元素/属性凭据字段脱敏），覆盖 `X-Debug-Context: {"password":"hunter2"}`、`X-Trace-Meta: <password>hunter2</password>` 这类非敏感头名携带短凭据的场景；凭据命名头仍整值替换，协议头跳过与审计 `source=http_response_header` 不变。；1.0.47 为 ASGI WebSocket 出站二进制帧补齐带 BOM 的 UTF-16 文本解码：识别 `FF FE`（UTF-16LE）与 `FE FF`（UTF-16BE），剥离 BOM 后解码并走既有 `_redact_structured_text` 与跨帧拆分检测，命中时按原 BOM 与字节序重新编码回写（UTF-8 二进制帧与非 BOM 二进制保持原逻辑，奇数字节/非法 UTF-16 不透明透传并清空跨帧状态）。它不能替代密钥轮换与最小权限。
- **测试覆盖**：`tests/test_rag_guard.py` 的 209 条离线单测（含 URL 查询参数广泛凭据键名（`client_secret`/`refresh_token`/`sessionid`/`private_key`/中文 `密码`）与编码分隔符（`%26`/`%23`）整值脱敏、`extra_sensitive_keys` 1 条、 `%uXXXX` Unicode 转义表单/URL 查询键名脱敏 1 条、urlencoded 多层编码键名（`%2570assword`/`api%2520key`/双层中文键/三层 `%252570assword`）脱敏 1 条、 YAML 节点属性 `!!str`/`&anchor` 不绕过键/值匹配 1 条、 YAML plain 键含 `/`/`+`/`$`/`@` 路径与连接符字符（块/序列/显式键/flow）脱敏 1 条、 YAML 跨行引号 flow 键（含嵌套 flow、flow 显式键与中文键）脱敏 1 条、中文凭据字段名（密码/api密钥/访问令牌/授权码/库密码）在 JSON/YAML 块/flow/多行显式键、CSV、urlencoded、XML 元素与属性中的脱敏及中文 `extra_sensitive_keys` 1 条、 `?` 独占行后缩进多行 plain/跨行引号显式键脱敏 1 条、 YAML 多行显式键（`? api` 续行 `key`、空行/行尾注释续行、跨行引号键）保留原键行并将 `: value` 折叠为 `: [REDACTED]` 1 条、 YAML plain 键含空格（`api key`/`client secret`/`access token`）在块映射、`- ` 序列项、显式键 `? key`、flow 映射与嵌套 flow 中的脱敏 1 条、CSV 逗号标题行后 `sep=;` 指令推断与有界前导行 1 条（并入既有 CSV 前导行测试）、部分/混合/标签与 Markdown 拆分编码及无 padding/URL-safe Base64 绕过回归 2 条、ASGI 请求体读取异常 fail-closed 与显式 fail-open 2 条、ASGI/WSGI 深层嵌套 JSON 响应 fail-closed/fail-open、审计写失败隔离与轮转各 2 条、中文紧邻密钥脱敏与扫描器字面量 2 条、扫描器 RG012 复用 DLP 字面量形状与 `dlp.extra_patterns` 1 条、Base64/Unicode 转义/百分号编码载荷中的密钥检测 1 条、URL 密钥阻断独立于 DLP 开关 1 条、关闭输出 DLP 时审计与拒绝参数仍强制脱敏 1 条、URL 百分号解码路径/查询/fragment 中的密钥检测 2 条、HTML 十进制/小写十六进制实体编码的注入/密钥还原检测 1 条、大写十六进制实体（含无分号）、大写 `%UXXXX` 与 ES6 `\u{XXXX}` 编码的注入/密钥扫描及 DLP 还原 1 条、urlencoded 字段名（含空值键）入库扫描 1 条、SafeToolkit HTTP 慢速滴流、DNS 解析总超时与 DNS 并发槽位有界/释放 3 条、审计文件/锁文件与新建审计目录 0600/0700（已有/新建/轮转）1 条、multipart 字段名/文件名（含空 part）扫描 1 条、WebSocket UTF-8/UTF-16/UTF-32 BOM 二进制帧脱敏/不透明二进制透传/二进制超限 3 条、WebSocket 入站扫描阻断/UTF-16 帧/超限 fail-closed 与关闭开关 2 条、ASGI 响应 trailers 脱敏/拒绝丢弃与 WebSocket close reason 脱敏/异常 fail-closed 3 条、WebSocket 握手头/拒绝响应脱敏与 fail-closed/fail-open 3 条、压缩 SSE/NDJSON 解压-脱敏-重压缩/拆分密钥/解压失败/raw deflate/压缩流惰性解压有界内存 3 条（ASGI+WSGI）、SafeToolkit HTTP 压缩响应 gzip/raw deflate 解压脱敏与压缩炸弹/不支持编码拒绝 1 条、SafeToolkit HTTP 响应头字段数/字节洪泛拒绝 1 条、审计日志/轮转/锁文件拒绝符号链接、FIFO 等非普通文件 1 条、WebSocket UTF-32 BOM 二进制帧出站脱敏/拒绝正文脱敏/入站扫描阻断 1 条、审计序列化失败隔离与代理字符转义 1 条、JSON 对象键入库扫描 1 条、XML/+xml 入库扫描 1 条、WSGI JSON 键与 XML 扫描 1 条、DLP 循环引用与 Guard 循环参数/结果脱敏 2 条、结构化敏感字段名脱敏 1 条与 `extra_sensitive_keys` 策略扩展 1 条、ASGI/WSGI 敏感响应头名称脱敏 1 条、扩展支付/AI/包仓库密钥形状 1 条、ASGI WebSocket 出站文本 DLP/二进制透传/关闭开关 1 条、WebSocket 超限/脱敏异常 fail-closed/开 1 条与 WebSocket 跨帧拆分密钥 close 1008 1 条、WSGI 延迟 `start_response` 脱敏与 `write()` 顺序 2 条）加 `tests/test_rag_guard_wsgi_errors.py` 的 2 条回归测试（共 211 条）覆盖 24 个注入变体全阻断、正常文档 0 误报、编码/零宽/隐藏容器、策略校验、路径穿越与符号链接逃逸、HTTP 白名单与 SSRF 约束、CLI 退出码与 SARIF、CLI `--structured-json` 按字段名脱敏（含 `extra_sensitive_keys`）、执行器脱敏与审计、ASGI/WSGI 入库阻断/响应脱敏/超限行为（含纯文本、urlencoded、multipart 上传、413 请求上限、SSE 跨 chunk 事件脱敏、SSE 超大 event fail-closed/fail-open、NDJSON 逐行脱敏、gzip/deflate 请求解压扫描、压缩炸弹 413、损坏/不支持/多重编码拒绝、压缩请求解密后下游解析验证、gzip/deflate JSON/文本响应解压-脱敏-重压缩、文本响应字符集失败 fail-closed 与 fail-open、损坏/解压超限/不支持编码/压缩流解压脱敏、跨事件拆分与解压失败（默认检查，显式关闭 `fail_closed_on_uninspectable` 仍透传）、非受检类型压缩响应原样透传、JSON 任意字段全字符串与对象键扫描、XML/+xml 入库整篇扫描、JSON 对象键与嵌套值脱敏、ASGI/WSGI 文本与透传二进制响应的响应头脱敏、响应头非敏感值内嵌 JSON/XML 凭据字段与凭据头整值脱敏 1 条、ASGI WebSocket 出站消息脱敏与超限/异常关闭、SSE/NDJSON 跨事件拆分密钥终止（ASGI+WSGI）2 条、SSE/NDJSON 结构化敏感字段名脱敏（ASGI+WSGI）2 条与 WebSocket JSON 字段名脱敏/JSON delta 跨帧拆分检测 1 条、畸形/截断 JSON 凭据字段回退脱敏（DLP 直测 + ASGI SSE/NDJSON + WebSocket + WSGI）4 条、文本响应与模型输出内嵌 JSON 风格凭据字段脱敏 3 条、urlencoded 表单响应字段脱敏（Guard + ASGI + WSGI）3 条、工具结果与结构化响应嵌套字符串内嵌 JSON 凭据字段脱敏 4 条、XML 风格敏感元素与凭据属性字段脱敏（Guard 模型输出/工具执行 + ASGI/WSGI XML/HTML 响应：元素 4 条 + 属性 3 条）7 条、YAML 块映射、嵌套块容器、跨行引号标量、畸形/未闭合跨行引号、多行 plain 标量、空值/空引号缩进尾、显式映射键与 flow 映射凭据字段脱敏（Guard 直测 9 条 + ASGI + WSGI）11 条、`SafeToolkit` YAML 文件与 HTTP 响应脱敏 2 条、CSV/TSV 凭据列脱敏（Guard 直测 5 条含 BOM/`sep=` 前导行、非逗号 `sep=` 分隔符推断、注释/标题前导行与注释/标题后 `sep=` 指令 + ASGI `text/csv` + WSGI `text/tab-separated-values`）7 条、`SafeToolkit` CSV 文件与 HTTP CSV 响应脱敏 2 条、SSE/NDJSON 跨字段与 JSON/非 JSON 切换拆分检测（ASGI+WSGI）2 条、WebSocket 跨字段/格式切换拆分检测 1 条与流式拆分状态 LRU/多段拼接 1 条、畸形 JSON/缺失或不支持 Content-Type/畸形 multipart 的 fail-closed 与 fail-open、响应畸形/截断 JSON fail-closed 502 与 fail-open 原样透传、字符集感知 UTF-16/GB18030 文本与 JSON 解码、不可解码文本/未知字符集拒绝、multipart 不可检附件 415 与 fail-open、WSGI 原始请求/响应/流式/超限/Flask 集成、ASGI/WSGI 文本 BOM 与 UTF-16 字节序保真、WSGI NDJSON 逐行流式与行预算、WSGI 仅扫描写方法、负数/畸形 Content-Length 拒绝、WSGI trace id 沿用与非法请求头过滤、policy 路径加载与构造参数校验）；`tests/test_rag_guard_wsgi_errors.py` 覆盖 WSGI 请求体读取异常 fail-closed 与显式 fail-open；以及 `SafeToolkit` 的符号链接替换拒绝、非 UTF-8/超限、私网地址与多地址解析拒绝、HTTP 响应限制/内容类型/JSON 解析/不跟随重定向/响应头过滤与脱敏、`.yaml`/`.yml` 文件与 `application/x-yaml` 响应凭据字段脱敏；无符号链接权限的 Windows 环境自动跳过符号链接用例。另有 `scripts/rag_guard_fuzz.py` 的 627 条离线对抗性模糊测试（固定种子 `20261228`，覆盖单字符/混合编码、HTML/Markdown 拆分、无 padding/URL-safe Base64、大写 HTML 十六进制实体/无分号实体、`%UXXXX`、ES6 `\u{XXXX}` 与正常对照），已接入仓库门禁。真实 HTTP 验收与压测见第 7 节。

## 7. 真实服务验证与压测

`python scripts/rag_guard_benchmark.py --quick` 用于 CI 冒烟；完整压测使用：

```bash
python scripts/rag_guard_benchmark.py --output docs/rag_guard_benchmark.json
```

脚本分别在本地随机端口启动真实 ASGI 服务（`uvicorn examples.rag_guard_fastapi:app`）与 WSGI 服务（`examples/rag_guard_flask:app`，Werkzeug threaded WSGI server），走真实 HTTP 各验证 28 项行为（JSON/文本/SSE/NDJSON 脱敏、JSON 对象键脱敏、结构化敏感字段名脱敏、响应头脱敏、敏感响应头名称脱敏、扩展服务商密钥形状脱敏、中文紧邻密钥脱敏、深层嵌套 JSON 响应 fail-closed、trace id 传播、GET 入库路径不扫描、正常/投毒/JSON 键投毒/urlencoded 字段名投毒/XML 投毒/压缩/UTF-16/multipart 入库/multipart 字段名投毒、入库服务商密钥字面量阻断、Base64 编码密钥阻断、缺失 Content-Type、超限响应与畸形 JSON 响应 fail-closed；合计 56/56），再用 keep-alive 连接做顺序与并发请求，并读取服务端 `/proc/<pid>/status` 记录 RSS/峰值内存。2026-12-30 在 Linux 云主机上的实测结果（单进程 loopback，非生产 SLA）见 [`docs/rag_guard_benchmark.json`](rag_guard_benchmark.json)：

**ASGI / uvicorn（`RAGGuardMiddleware`）**

| 项目 | 请求数 | 吞吐 | p50 | p95 | p99 | 错误 |
|---|---:|---:|---:|---:|---:|---:|
| 顺序 `GET /agent`（JSON DLP） | 500 | 1103.2 req/s | 0.874 ms | 1.083 ms | 1.468 ms | 0 |
| 顺序 `POST /ingest`（干净 JSON 扫描） | 100 | 946.26 req/s | 1.03 ms | 1.205 ms | 1.396 ms | 0 |
| 并发 8 worker `GET /agent` | 800 | 1344.21 req/s | 5.781 ms | 8.017 ms | 9.487 ms | 0 |

服务端进程内存：压测前 RSS 50,936 KB，压测后 RSS 51,192 KB，峰值 RSS 51,192 KB。

**WSGI / Flask + Werkzeug（`RAGGuardWSGIMiddleware`）**

| 项目 | 请求数 | 吞吐 | p50 | p95 | p99 | 错误 |
|---|---:|---:|---:|---:|---:|---:|
| 顺序 `GET /agent`（JSON DLP） | 500 | 711.85 req/s | 1.349 ms | 1.838 ms | 2.084 ms | 0 |
| 顺序 `POST /ingest`（干净 JSON 扫描） | 100 | 697.13 req/s | 1.352 ms | 1.791 ms | 1.986 ms | 0 |
| 并发 8 worker `GET /agent` | 800 | 559.3 req/s | 14.127 ms | 18.088 ms | 20.368 ms | 0 |

服务端进程内存：压测前 RSS 34,472 KB，压测后 RSS 35,236 KB，峰值 RSS 35,368 KB；56/56 功能检查通过。延迟包含客户端请求耗时、中间件脱敏与服务端审计写盘。该真实 WSGI 验收发现并修复了 Werkzeug `LimitedStream` 下读取超过 `CONTENT_LENGTH` 会阻塞的问题（现按 `CONTENT_LENGTH` 精确读取，并有 `_StrictWSGIInput` 单测锁定）；1.0.2 还通过真实 Flask 服务验证了 NDJSON 逐行脱敏、trace id 传播与 GET `/ingest` 不误拦；1.0.3 补齐 WSGI 请求体读取异常 fail-closed，1.0.4 补齐响应侧 `application/json` 畸形/截断 JSON 的 fail-closed（502 `rag_guard_response_not_inspected`，`reason=json_response_decode_failed`），1.0.5 补齐 JSON 对象键脱敏，1.0.6 补齐响应头脱敏，1.0.7 补齐 ASGI 请求体读取异常 fail-closed（与 WSGI 对齐），1.0.8 补齐响应深层嵌套 JSON 的 fail-closed（解析/脱敏递归异常统一 502，可显式 fail-open）与审计写失败隔离/日志轮转，1.0.9 修复密钥紧邻中文字符时 DLP 与扫描器漏报（ASCII 标识符边界替代 `\b`）以及审计序列化异常隔离/代理字符转义，1.0.10 补齐 JSON 对象键入库扫描与 XML/+xml 入库扫描，1.0.11 修复工具参数/结果含循环引用时 DLP 递归崩溃（循环节点替换为 `[REDACTED]`），1.0.12 修复 WSGI 延迟 `start_response` 生成器绕过响应脱敏与迭代中 `write()` 字节丢失，1.0.13 补齐结构化敏感字段名脱敏（`password`/`api_key`/`client_secret`/`token` 等短口令整值脱敏）与 `dlp.extra_sensitive_keys` 扩展，1.0.14 将同一敏感名称规则扩展到 HTTP 响应头（`X-API-Key`/`X-Auth-Token`/`Authorization`/`Set-Cookie` 等整值脱敏），1.0.15 补齐 ASGI WebSocket 出站文本帧 DLP、超限/异常 fail-closed 关闭与统计，1.0.16 扩充常见服务商密钥形状（Stripe `sk_live_`/`rk_live_`/`whsec_`、Hugging Face `hf_`、Groq `gsk_`、npm、PyPI、SendGrid、Google OAuth、Slack `xapp-`）并新增 `/provider-keys` 真实双栈检查，ASGI 与 WSGI 实测各 24 项、合计 48/48；1.0.17 修复扫描器 `RG012_SECRET_LITERAL` 与 DLP 字面量规则不同步的问题（扫描器改为复用同一组 `_LITERAL_SECRET_RULES`，并纳入 `dlp.extra_patterns` 与 PEM 私钥），新增入库服务商密钥阻断检查；1.0.18 补齐 Base64、JSON Unicode 转义与 URL 百分号编码载荷中的密钥字面量检测（还原后命中记 `RG012_SECRET_LITERAL` high）并新增 Base64 编码密钥入库阻断检查；1.0.19 修复关闭输出 DLP 时 `block_secret_in_url` 被静默跳过的问题（URL 密钥探测独立于 `dlp.enabled`），并补齐 urlencoded 字段名（含空值键）入库扫描与对应真实双栈检查；1.0.20 将 `SafeToolkit.http_get` 的 `timeout` 升级为连接/TLS/发送/响应头/响应体总截止时间（慢速滴流无法无限续期）；1.0.21 将审计日志文件统一为 POSIX `0600`（新建/已有/轮转均收紧）；1.0.22 将 multipart 字段名与上传文件名（含空 payload part）纳入入库扫描并新增对应真实双栈检查；1.0.23 补齐 ASGI WebSocket 出站 UTF-8 二进制帧 DLP（不透明二进制仍透传但受帧大小上限约束）；1.0.24 修复关闭输出 DLP 时审计参数与拒绝决定返回参数未脱敏的问题（审计/拒绝参数独立强制脱敏）；1.0.25 补齐 URL 百分号解码路径与 query 键值中的密钥检测（即使允许百分号编码也无法绕过 `block_secret_in_url`）；1.0.26 补齐百分号编码 URL fragment 解码后的密钥检测；1.0.27 补齐扫描器对 HTML 实体编码（十进制/十六进制/命名实体）隐藏的注入与密钥还原检测；1.0.28 将审计 `.lock` 锁文件收紧为 `0600`、新建审计目录默认 `0700`；1.0.29 为 CLI `redact` 新增 `--structured-json` 结构化字段名脱敏并接入 `dlp.extra_sensitive_keys`；1.0.30 对 WebSocket 相邻出站帧跨边界拼出的密钥检测并默认 close `1008`（保留最近 4096 字符窗口，前缀片段已发送不可撤回）；1.0.31 对 SSE/NDJSON 相邻 event/line 中同一 JSON 字段路径（或非 JSON 文本）跨事件拼出的密钥检测并终止流（`reason=split_secret_across_events`，保留最近 4096 字符窗口，响应头已发送时无法改 502）；1.0.32 对 SSE/NDJSON 的 JSON event/line 与 WebSocket JSON 帧补齐敏感字段名结构化脱敏，并将 WebSocket 跨帧拆分检测升级为按同一 JSON 字段路径追踪（覆盖 JSON delta 跨帧拆分）；1.0.33 将 `SafeToolkit.http_get` 的 DNS 解析纳入 `timeout` 总截止时间（守护线程等待、超时统一 `http_timeout`，底层 resolver 线程无法强制取消）；1.0.34 为 DNS 守护线程增加全局最多 8 个并发槽位，槽位耗尽时排队等待也受剩余总预算约束，避免 resolver 卡住时线程无限增长；1.0.35 合入对抗性模糊测试与编码绕过修复，逐字符去混淆视图覆盖单字符/混合/嵌套（最多 8 轮）HTML、百分号、Unicode 转义、全角、零宽、HTML 标签与 Markdown 拆分及无 padding/URL-safe Base64，575/575 离线模糊测试通过，ASGI 与 WSGI 实测各 28 项、合计 56/56；1.0.36 将流式与 WebSocket 拆分密钥检测扩展到跨字段及 JSON/非 JSON 切换，并把跨事件/跨帧状态限制为 256 个路径与最近 8 个分片（每路径/拼接尾部 4096 字符窗口），避免恶意多字段流无限占用状态；1.0.37 为 SSE/NDJSON 与 WebSocket 的畸形/截断 JSON 回退增加保守的引号键值敏感字段脱敏（支持逗号尾随、裸标量、未闭合字符串与 Unicode 转义键名，普通自由文本赋值式口令与有效 JSON 结构化路径保持原口径）；1.0.38 将同一保守回退扩展到 text/* 文本响应与 guard_model_output，覆盖 text/plain 中内嵌有效/畸形 JSON 凭据字段的短口令。1.0.39 补齐 application/x-www-form-urlencoded 表单响应顶层凭据字段整值脱敏（含 %XX 编码键名与 dlp.extra_sensitive_keys，保留字段顺序/重复键/空值，非敏感值仍按密钥形状脱敏）；1.0.40 为 Guard.sanitize_tool_result、HTTP JSON 响应与 SSE/NDJSON/WebSocket JSON payload 的嵌套字符串启用 embedded_json 保守回退，覆盖工具结果与结构化响应字符串里内嵌的 JSON 风格凭据字段（如 {"content":"{\"password\":\"hunter2\"}"}），同时保持 Guard.redact_text 与默认 Guard.redact_data 只按密钥形状脱敏；1.0.41 将同一片段回退扩展到 XML 风格凭据元素（含命名空间、属性与 CDATA，跳过空元素/已脱敏标签，自闭合与属性内凭据不在范围内），覆盖模型输出、工具结果、文本/XML HTTP 响应与流式非 JSON 文本；1.0.42 补齐 XML/HTML 凭据属性值脱敏（`<input type="password" name="password" value="hunter2">`、`token="..."`、`data-api-key="..."`、`<password value="x"/>`，支持自闭合标签与引号内 `>`）；1.0.43 补齐 YAML 块映射响应凭据键脱敏（`application/yaml` / `application/x-yaml` / `text/yaml` / `text/x-yaml` / `+yaml`，支持引号键、列表项、行尾注释与 `|`/`>` 字面量块标量，普通文本响应中 `password: hunter2` 仍保持原口径）；1.0.44 补齐 `SafeToolkit` 的 YAML 通道（`.yaml`/`.yml` 文件读取与 `application/yaml`/`application/x-yaml`/`text/yaml`/`text/x-yaml`/`+yaml` HTTP 响应）；1.0.45 补齐 CSV/TSV 凭据列脱敏（响应与 SafeToolkit 文件/HTTP 通道）；1.0.46 补齐响应头非敏感值内嵌 JSON/XML 凭据字段脱敏；1.0.47 补齐 ASGI WebSocket UTF-16 BOM 二进制帧脱敏；1.0.48 补齐 ASGI WebSocket 客户端入站帧入库扫描与阻断（文本/UTF-8/UTF-16 BOM 二进制，默认 close `1008`）；1.0.49 补齐 ASGI `http.response.trailers` 头脱敏与 WebSocket `websocket.close` reason 脱敏；1.0.50 补齐 ASGI WebSocket 握手响应头（`websocket.accept`）与拒绝响应（`websocket.http.response.*`）头/正文脱敏；1.0.51 补齐 ASGI/WSGI 压缩 SSE/NDJSON 流式响应的增量解压-逐事件脱敏-流式重压缩（`compressed_stream_decode_failed` 审计，`fail_closed_on_uninspectable=False` 保持旧透传）；1.0.52 将压缩流解压改为 64 KiB 惰性分片，修复单个压缩 chunk 整块解压物化造成的瞬时内存膨胀（超限在 `max_response_bytes` 附近即停止），并补齐 raw deflate 流式响应回归；1.0.53 为 `SafeToolkit.http_get` 补齐压缩响应（gzip/x-gzip/deflate，含 raw deflate）有界解压后进入工具结果 DLP，压缩炸弹与不支持编码仍 fail-closed；1.0.54 为 `SafeToolkit.http_get` 补齐响应头读取上限（状态行+响应头最多 64 KiB、最多 100 个头字段，超出返回 `response_headers_too_large`），防止响应头洪泛占用内存；1.0.55 为审计日志、轮转与 `.lock` 锁文件补齐符号链接/非普通文件拒绝（`O_NOFOLLOW`+`O_NONBLOCK`+`fstat` 与写入前 `lstat` 校验，FIFO/设备/目录/符号链接不读取不写入不轮转，默认按 drop 策略记入 `dropped_events`/`last_error`，strict 模式抛错）；1.0.56 为 ASGI WebSocket 二进制帧补齐 UTF-32 BOM（LE/BE，优先于 UTF-16 LE 前缀判定）解码与同 BOM/字节序回写，覆盖出站 DLP、拒绝响应正文脱敏与入站帧入库扫描阻断；1.0.57 补齐 YAML 单行 flow 映射/序列（`{password: x}`、`[{user: a, token: t}]` 与嵌套 flow 集合）的凭据字段脱敏，支持引号键/`\uXXXX` 转义键、引号与 plain 标量、敏感键 flow 容器整值替换；1.0.58 将 flow 支持扩展到多行集合与跨行 flow 值，按 flow 区间跳过块映射解析避免破坏多行结构，支持注释中的逗号/`}`、单词内撇号不误判引号、敏感块键（含集合另起一行）整值替换与序列项，保持幂等；1.0.59 为敏感键拥有的嵌套块容器（缩进映射、同缩进或缩进序列、嵌套层级与键行注释）补齐整块折叠为 `key: [REDACTED]`，非敏感键嵌套块与空行保持不变；1.0.60 为敏感键下的跨行单/双引号标量补齐折叠脱敏（支持转义 `\"`、双写引号 `''`、闭合行尾随注释与 `\r\n`，保留引号样式，非敏感键跨行标量保持原样）；1.0.61 补齐闭合后带非注释尾巴的畸形跨行引号（折叠为带引号 `[REDACTED]` 并丢弃非注释尾部）以及未闭合跨行引号（折叠至同级键行/文档边界/EOF），避免畸形 YAML 透传后续续行秘密；1.0.62 补齐敏感键下的多行 plain 标量（缩进续行与中间空行整体折叠为单行 `key: [REDACTED]`，同级键/文档边界前停止并保留尾部空行，非敏感键多行 plain 标量保持原样）；1.0.63 修复 CSV/TSV 表头前导行识别（跳过 UTF-8 BOM 空行、BOM 紧邻的 `sep=` 指令行与 Excel `sep=` 指令行并保留原样），避免表头被前导行遮住导致凭据列整列漏脱敏；1.0.64 补齐 YAML 敏感键 `null`/`~`/空单双引号值后带缩进续行或嵌套块的畸形边界：整块折叠为 `key: [REDACTED]`，保留行尾注释、缩进与冒号间距，无缩进尾的空值行保持不变且幂等。1.0.65 补齐 CSV 非逗号 `sep=` 指令分隔符推断：`.csv` 文件或响应以 `sep=;`/`sep=|` 等前导指令声明非逗号分隔符时，按指令字符解析表头并脱敏凭据列（保留前导指令行），无指令时保持原分隔符语义。1.0.66 补齐 YAML 显式映射键凭据值脱敏：块显式键（`? password` 后接同级 `: hunter2`，含 `- ? key` 序列项、引号键、`?` 后换行缩进键、键值间注释/空行）保留原 `? key` 行、键行注释与引号样式，将 `: value` 及块标量/跨行引号/嵌套缩进尾折叠为 `: [REDACTED]`；flow 显式键 `{? password: hunter}`（含跨行）同步脱敏；并修复敏感键 `null`/`~`/空值缩进尾与键之间夹注释行、以及同缩进序列项之间夹注释行时的漏脱敏。1.0.67 补齐 CSV 注释/标题前导行：首个表头行之前允许不含凭据列名的 `#`/`//` 注释行、非敏感单列标题行与空行（原样保留），继续寻找第一个实质表头并脱敏凭据列；单列行本身是凭据名或注释行内含凭据列名时仍按表头处理，避免单列凭据表或 `#id,password` 表头被误跳过。1.0.68 补齐注释/单列标题前导行之后的 `sep=X` 指令：扫描前导行时跳过 `#`/`//` 注释、空行与不含常见分隔符的单列标题，找到 `sep=X` 后按 X 解析表头并脱敏凭据列。1.0.69 补齐含空格的 YAML plain 键（如 `api key`、`client secret`、`access token`、`refresh token`）：块映射、序列项、显式键与 flow 映射的键解析允许内部空白，命中敏感后缀后按原有标量/嵌套块/引号/flow 路径脱敏，普通含冒号文本不误改；并补齐 CSV 含逗号等分隔符标题行之后的 `sep=X` 指令识别（有界扫描最多 8 个实质前导行，保留多列敏感表头校验与原分隔符回退）。1.0.70 补齐多行 YAML 显式键：`? api` 加缩进续行 `key`、`? "client` 跨行至 `secret"`（含序列项 `- ? key`、键行注释与键值间注释/空行）合并解码为完整键名，命中敏感后缀后保留原键行并将 `: value` 折叠为 `: [REDACTED]`；不覆盖块序列/嵌套映射作为显式键。1.0.71 补齐 `?` 独占行后的多行显式键：`?` 换行缩进 `api` + `key`、跨行引号 `"client` + `secret"`（含序列项 `- ?`、空行/行尾注释折叠、键值间注释/空行）同样合并解码并折叠 `: [REDACTED]`；不覆盖块序列/嵌套映射作为显式键。1.0.72 补齐中文凭据字段名脱敏：敏感后缀内置 `密码`/`口令`/`密钥`/`秘钥`/`私钥`/`令牌`/`凭证`/`凭据`/`授权码`/`会话id`，归一化改为 NFKC + Unicode 字母数字并允许中文 `extra_sensitive_keys`；YAML plain 键与 XML 元素/属性名解析支持 Unicode 字母，JSON/YAML/CSV/urlencoded/XML 中文凭据键同规则脱敏。1.0.73 补齐 YAML flow 映射跨行引号键：`{"api\n key": hunter2}`、嵌套 flow、flow 显式键 `? "api\n key"` 与中文跨行键按完整引号内容匹配敏感后缀并整值脱敏，保留键的多行引号原样。1.0.74 扩展 YAML plain 键字符集支持 `/`、`+`、`$`、`@`、`=`（如 `auth/token`、`redis/password`、`db+secret`、`api$key`），并让键/值前的 YAML 节点属性（`!!str`/`!custom`/`&anchor`，含显式键与 flow）不绕过凭据匹配且原样保留，普通路径/URL 行不误改。1.0.75 补齐 `application/x-www-form-urlencoded` 多层百分号/加号编码键名：对键名做最多 8 轮有界解码后再做敏感后缀匹配（`%2570assword`、`api%2520key`、双层编码中文 `密码`、三层编码密码），保留原编码键名并将值替换为 `%5BREDACTED%5D`；1.0.76 补齐非标准 `%uXXXX` Unicode 转义键名与 URL 查询参数（`%u0070assword`、`%u0061pi%u0020key`、`%25u0070assword`），表单保留原编码键名，URL 查询值替换为 `[REDACTED]`；1.0.77 补齐大写 HTML 十六进制实体（`&#X69;`）、无分号 HTML 十六进制实体（`&#X69`）、大写 `%UXXXX` 与 ES6 `\u{XXXX}` 转义在注入/密钥扫描和 DLP 中的还原检测，并把 fuzz 语料扩展到 627 条。1.0.78 扩展 URL 查询参数脱敏为统一敏感键后缀（含 `client_secret`/`refresh_token`/`sessionid`/`private_key`/中文键与 `extra_sensitive_keys`），先在原始文本定位参数值再走去混淆，避免值内编码分隔符 `%26`/`%23` 截断脱敏区间，并保留实体/百分号/`%uXXXX` 键名解码与 `find_secret_spans` 一致性。；1.0.79 补齐 YAML 双引号键的 YAML 专属转义（`\xXX`、`\UXXXXXXXX` 与 `\N`/`\_`/`\L`/`\P` 等）解码后匹配敏感后缀，覆盖块映射、flow 映射、显式键，原键名原样保留。
