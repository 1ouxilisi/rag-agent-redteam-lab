# MCP 服务端用户输入回调接入案例：`elicitation/create` + rag-guard 1.15.0

MCP 服务器不仅会发起 `sampling/createMessage` 和日志通知，还可以通过 `elicitation/create` 主动请求宿主向用户收集输入：表单模式（`mode="form"`）携带面向用户的 `message` 和 `requestedSchema`（字段标题、描述、示例、默认值等），URL 模式（`mode="url"`）携带 `message` 与外部 `url`。如果宿主直接把原始 `elicitation_callback` 注册给 `ClientSession`，不可信服务器可以把提示注入或密钥字面量直接展示给用户；用户在表单中提交的内容（包括误粘贴的 API Key、密码等）也会原样发送回服务器，形成密钥外带通道。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_elicitation_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.15.0 的 `guarded_elicitation_callback`。fixture 是受控对抗性服务器，不是第三方生产服务器；所有请求/响应均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.15.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_elicitation_policy.json`（`elicit_form` / `elicit_url` 为 `kind="safe"` 工具，`tool_results` 开启注入扫描与阻断，DLP 开启）
- fixture：`scripts/mcp_elicitation_fixture_server.py`，提供 `elicit_form`（服务端发起表单模式 `elicitation/create`）与 `elicit_url`（服务端发起 URL 模式 `elicitation/create`）两个工具
- 完整机器可读结果：`docs/mcp_elicitation_case.json`

**复现**

```bash
python scripts/mcp_elicitation_case.py --output docs/mcp_elicitation_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 正常表单 elicitation | 宿主回调收到原始请求并返回 `normal answer`，服务器侧收到 `elicitation_ok:accept:...normal answer...` | — |
| 服务端表单 `message` / `requestedSchema` 含合成密钥（入站） | 宿主回调捕获的请求中 `message` 与 schema `description` 均替换为 `[REDACTED]`，原始 token 未进入用户界面回调；agent 侧结果不含 token | `dlp_redaction`，`tool="mcp_elicitation"` |
| 服务端表单 `message` 含提示注入（入站） | `GuardDenied(tool_output_blocked)`，用户界面回调调用次数不增加；服务器收到 `McpError`，后续会话恢复 | `tool_output_blocked`，`tool="mcp_elicitation"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 用户表单回答含合成密钥（出站） | 服务器侧收到 `elicitation_ok:accept:...my token [REDACTED]...`，原始 token 未发回服务器，agent 侧结果不含 token | `dlp_redaction`，`tool="mcp_elicitation_result"` |
| 用户表单回答含提示注入（出站） | `GuardDenied(tool_output_blocked)`，网关在发回响应前阻断；服务器收到 `McpError`，后续会话恢复 | `tool_output_blocked`，`tool="mcp_elicitation_result"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| URL 模式 `url` 含合成密钥（userinfo 与 `access_token` 查询参数） | 宿主回调捕获的 `url` 中凭据均替换为 `[REDACTED]`，原始 token 未进入用户界面回调；服务器侧正常收到 `accept` | `dlp_redaction`（新增事件），`tool="mcp_elicitation"` |
| 审计汇总 | 无原始密钥、注入原文或回调载荷内容 | `tool_output_blocked=2`、`dlp_redaction=3`；`blocked_tools=["mcp_elicitation","mcp_elicitation_result"]`、`dlp_tools` 同；`raw_secret_in_audit=false`、`raw_injection_in_audit=false` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    elicitation_callback=guarded_elicitation_callback(handle_elicitation, guard),
)
```

- `guarded_elicitation_callback(callback, guard, *, trace_id=None)`：入站 `elicitation/create` 请求参数（`message`、表单 `requestedSchema` 元数据、URL 模式 `url`）先以静态标签 `mcp_elicitation` 走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描），脱敏后的参数再用 `model_validate` 重建为原始 pydantic 模型交给内层回调；内层返回的 `ElicitResult`（或 `ErrorData`）再以 `mcp_elicitation_result` 标签走同一套 DLP/注入边界后送回服务器。
- 入站注入在宿主用户界面回调前抛 `GuardDenied`（MCP 会话向服务器回传 JSON-RPC 错误且保持可用）；出站注入在响应发出前抛 `GuardDenied`。模型重建失败时只回退到已脱敏的 plain 数据，不回退原始对象；`trace_id` 可由宿主传入串联审计。
- URL 模式请求中的 userinfo（`https://user:pass@host`）与敏感查询参数（如 `access_token`）会被 DLP 脱敏为 `[REDACTED]`；1.28.0 起可配置 `mcp.allowed_elicitation_urls` 在 URL 模式请求到达宿主前按站点白名单拒绝越界请求（见 [`MCP_ELICITATION_URL_CASE.md`](MCP_ELICITATION_URL_CASE.md)）；包装器不自动打开浏览器，也不校验 `requestedSchema` 是否合理，用户确认、表单校验与 MCP 身份认证/授权仍由宿主负责。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发起表单与 URL 模式 elicitation 请求，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 回调守卫只保护 `elicitation/create` 的内容与用户结果出站边界，不替代宿主对用户输入的表单校验、CSRF/点击劫持防护、URL 白名单、MCP 身份认证/授权；`notifications/elicitation/complete`（当前 MCP SDK 的 `ClientSession` 仅忽略该通知，无回调钩子）等其它回调通道不在 1.15.0 覆盖范围；`roots/list` 已由 1.16.0 的 `guarded_roots_callback` 覆盖（见 [`MCP_ROOTS_CASE.md`](MCP_ROOTS_CASE.md)）。
- 出站注入阻断会把包含提示注入文本的用户回答转为 JSON-RPC 错误；如果业务需要允许用户提交安全研究文本，应按 `tool_results.scan_injection` 或 `disabled_rules` 调整策略并评估风险。