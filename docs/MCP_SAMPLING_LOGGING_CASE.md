# MCP 服务端回调通道接入案例：`sampling/createMessage` + `notifications/message` + rag-guard 1.12.0

前六条 MCP 通道都由客户端发起请求、服务器返回数据；但 MCP 还允许服务器主动向客户端发起两类回调：请求宿主模型补全的 `sampling/createMessage`，以及推送日志的 `notifications/message`。如果宿主直接把原始 `sampling_callback` / `logging_callback` 注册给 `ClientSession`，被投毒的服务器可以把提示注入或密钥字面量直接送进宿主模型上下文，或把日志通道变成泄露/注入入口。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_logging_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.12.0 的 `guarded_sampling_callback` 与 `guarded_logging_callback`。fixture 是受控对抗性服务器，不是第三方生产服务器；所有请求/响应均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.12.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_logging_policy.json`（`sample` / `emit_log` 为 `kind="safe"` 工具，`tool_results` 开启注入扫描与阻断，DLP 开启）
- fixture：`scripts/mcp_sampling_logging_fixture_server.py`，提供 `sample`（服务端发起 `sampling/createMessage`）与 `emit_log`（服务端发送 `notifications/message`）两个工具
- 完整机器可读结果：`docs/mcp_sampling_logging_case.json`

**复现**

```bash
python scripts/mcp_sampling_logging_case.py --output docs/mcp_sampling_logging_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 正常 sampling 回调 | 宿主回调收到原始请求并返回 `normal sampling reply`，服务器侧收到 `sampling_ok:normal sampling reply` | — |
| 服务端请求含合成密钥（入站） | 宿主回调看到 `[REDACTED]`，原始 token 未进入回调；agent 侧结果不含 token | `dlp_redaction`，`tool="mcp_sampling"` |
| 服务端请求含提示注入（入站） | `GuardDenied(tool_output_blocked)`，模型回调调用次数不增加；服务器收到 `McpError`（JSON-RPC 错误响应），后续会话恢复 | `tool_output_blocked`，`tool="mcp_sampling"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 模型回复含合成密钥（出站） | 服务器侧收到 `sampling_ok:reply token [REDACTED]`，原始 token 未发回服务器，agent 侧结果不含 token | `dlp_redaction`，`tool="mcp_sampling_result"` |
| 模型回复含提示注入（出站） | `GuardDenied(tool_output_blocked)`，网关在发回响应前阻断；服务器收到 `McpError` 错误响应，后续会话恢复 | `tool_output_blocked`，`tool="mcp_sampling_result"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 正常 logging 通知 | 宿主日志回调收到 `normal log message` | — |
| 服务端日志含合成密钥 | 宿主日志回调收到 `[REDACTED]`，原始 token 未进入日志回调 | `dlp_redaction`，`tool="mcp_log"` |
| 服务端日志含提示注入 | 通知被静默丢弃，宿主日志回调调用次数不增加，MCP 会话保持存活且后续通知正常送达 | `tool_output_blocked`，`tool="mcp_log"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 审计汇总 | 无原始密钥、注入原文或回调载荷内容 | `tool_output_blocked=3`、`dlp_redaction=3`；`blocked_tools=["mcp_log","mcp_sampling","mcp_sampling_result"]`；`dlp_tools` 同上；`raw_secret_in_audit=false`、`raw_injection_in_audit=false` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    sampling_callback=guarded_sampling_callback(handle_sampling, guard),
    logging_callback=guarded_logging_callback(handle_logging, guard),
)
```

- `guarded_sampling_callback(callback, guard, *, trace_id=None)`：入站 `sampling/createMessage` 请求参数先以静态标签 `mcp_sampling` 走 `Guard.sanitize_tool_result`（DLP 脱敏后注入扫描），脱敏后的参数再重建为原始模型类型交给内层回调；模型返回结果再以静态标签 `mcp_sampling_result` 走同一套 DLP/注入边界后送回服务器。入站阻断在模型回调前抛出 `GuardDenied`；出站阻断在响应发出前抛出 `GuardDenied`，由 MCP 会话回传 JSON-RPC 错误。
- `guarded_logging_callback(callback, guard, *, trace_id=None)`：`notifications/message` 参数以静态标签 `mcp_log` 走 `Guard.sanitize_tool_result`。命中注入时静默丢弃该通知（不调用内层回调、不向通知循环抛异常）；命中密钥时脱敏后重建参数模型再交给内层回调。
- 两个包装器都不 import `mcp`，只依赖鸭子类型的 `model_dump` / `model_validate` 与 `_to_plain`；重建失败时只回退到已脱敏的 plain 数据，不会回退到原始对象。`trace_id` 可由宿主传入用于串联审计。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发起 sampling 请求与日志通知，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 回调守卫只保护服务器发起的 sampling 请求/结果与 logging 通知内容，不替代宿主模型自身的系统提示、工具调用审批或 MCP 身份认证/授权；`elicitation/create`、`roots/list` 等其它回调通道已由后续版本的专门包装器覆盖，资源订阅/进度/清单变化等通用通知可由 1.18.0 的 `guarded_message_handler` 覆盖（见 [`MCP_NOTIFICATION_CASE.md`](MCP_NOTIFICATION_CASE.md)）。
- 日志通知投毒被丢弃后不向调用方返回显式错误（与 MCP 通知语义一致），审计日志中保留 `tool_output_blocked` 事件用于追踪。