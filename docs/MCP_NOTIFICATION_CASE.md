# MCP 服务端通用通知接入案例：`message_handler` + rag-guard 1.18.0

MCP 服务器除了响应客户端请求，还会主动推送各类通知：`notifications/progress`（进度消息）、`notifications/resources/updated`（资源变化 URI）、`notifications/tools/list_changed` / `notifications/resources/list_changed` / `notifications/prompts/list_changed`（清单刷新信号）、`notifications/message`（日志，已有 `guarded_logging_callback`）以及 `notifications/cancelled` 等。`ClientSession` 会把收到的服务器通知转给宿主的 `message_handler`；如果宿主直接把原始 `message_handler` 注册给 `ClientSession`，不可信服务器可以把密钥字面量或提示注入放进进度 `message`、资源 `uri`、取消 `reason` 等字段，绕过日志回调守卫进入宿主 UI、日志或后续刷新逻辑。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_notification_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.18.0 的 `guarded_message_handler`。fixture 是受控对抗性服务器，不是第三方生产服务器；所有请求/响应/通知均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.18.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_notification_policy.json`（`emit_progress` / `emit_resource_updated` / `emit_tool_changed` 为 `kind="safe"` 工具，`tool_results` 开启注入扫描与阻断，DLP 开启）
- fixture：`scripts/mcp_notification_fixture_server.py`，提供 `emit_progress`（发送 `notifications/progress`）、`emit_resource_updated`（发送 `notifications/resources/updated`）与 `emit_tool_changed`（发送 `notifications/tools/list_changed`）三个工具
- 完整机器可读结果：`docs/mcp_notification_case.json`

**复现**

```bash
python scripts/mcp_notification_case.py --output docs/mcp_notification_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 正常 `notifications/progress` | 宿主 `message_handler` 收到重建后的通知模型，`message="normal progress"`，`progressToken="fixture-progress"` 保持原值 | — |
| 进度 `message` 含合成密钥 | 宿主回调看到的 `message` 为 `token [REDACTED]`，原始 token 未进入回调 | `dlp_redaction`，`tool="mcp_notification"` |
| 进度 `message` 含提示注入 | 通知在到达宿主回调前被静默丢弃（回调调用次数不增加，不向接收循环抛异常）；工具调用仍正常完成，后续通知恢复 | `tool_output_blocked`，`tool="mcp_notification"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| `notifications/resources/updated` 的 `uri` 含合成密钥 | 宿主回调看到的 `uri` 中 token 替换为 `[REDACTED]`，原始 token 未进入回调 | `dlp_redaction`，`tool="mcp_notification"` |
| 正常 `notifications/tools/list_changed` | 宿主回调收到重建后的通知模型，方法名保持 `notifications/tools/list_changed` | — |
| 阻断后恢复 | 后续 `notifications/progress` 正常送达，消息为 `session still alive` | — |
| 审计汇总 | 无原始密钥、注入原文或通知载荷内容 | `tool_output_blocked=1`、`dlp_redaction=2`；`blocked_tools=["mcp_notification"]`、`dlp_tools` 同；`raw_secret_in_audit=false`、`raw_injection_in_audit=false` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    message_handler=guarded_message_handler(handle_message, guard),
)
```

- `guarded_message_handler(callback, guard, *, trace_id=None)`：读取 `message` 的序列化结构，若 `method` 以 `notifications/` 开头，则以静态标签 `mcp_notification` 走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描）。命中注入并阻断时静默丢弃该通知（不调用内层回调、不向接收循环抛异常，与通知语义一致）；命中 DLP 时把脱敏后的结构用 `model_validate` 重建为原始 pydantic 通知模型（重建失败回退为已脱敏 plain 数据）再交给内层回调。非通知消息（未处理请求的 responder、异常等）原样透传。
- `notifications/progress` 的 `progressToken` 是 MCP 关联 ID 而不是凭据，其字段名虽以 `token` 结尾，包装器会先把它移出键名 DLP，再单独对其值做密钥形状/注入扫描并在重建时恢复原值（非敏感值如 `fixture-progress` 保持不变），避免破坏宿主对进度通知的关联。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发送上述通知，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 包装器只保护经 `message_handler` 交付的通知载荷内容；不判断通知语义是否合理（例如是否真的收到 `tools/list_changed` 后刷新清单）、不替代宿主对刷新频率或 MCP 身份认证/授权。1.26.0 起若策略配置 `mcp.allowed_resources`，`notifications/resources/updated` 的 URI 会先做白名单校验，见 [`MCP_RESOURCE_UPDATE_CASE.md`](MCP_RESOURCE_UPDATE_CASE.md)。`notifications/message` 若同时注册了 `guarded_logging_callback` 与 `guarded_message_handler`，两条路径会分别按 `mcp_log` 与 `mcp_notification` 审计，宿主应按需选择或在指标中区分。
- 通知投毒被丢弃后不向服务器返回显式错误（与 MCP 通知语义一致），审计日志中保留 `tool_output_blocked` 事件用于追踪；如需只标记不丢弃，可按 `tool_results.scan_injection` / `block_injection` 调整策略并评估风险。
- 包装器不拦截客户端主动发送给服务器的请求参数、`_meta` 或进度回调（`call_tool(..., progress_callback=...)`）的返回值；它保护的是服务器推送给 `message_handler` 的通知载荷。资源订阅请求目标（`resources/subscribe` / `resources/unsubscribe`）由 1.19.0 的 `GuardedMCPClient` 在 I/O 前按 `mcp.allowed_resources` 校验，见 [`MCP_SUBSCRIPTION_CASE.md`](MCP_SUBSCRIPTION_CASE.md)。