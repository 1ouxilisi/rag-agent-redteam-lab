# MCP 每请求进度回调守卫案例：`call_tool(progress_callback=...)` + rag-guard 1.27.0

MCP `ClientSession.call_tool(..., progress_callback=cb)` 允许宿主为单次工具调用注册 `(progress, total, message)` 进度回调。SDK 在接收循环里直接调用该回调，**早于 `message_handler` 分发**；如果宿主只为 `message_handler` 装了 `guarded_message_handler`，恶意服务器仍可把密钥字面量或提示注入写进进度 `message`，绕过通知守卫直接进入宿主 UI、日志或进度条文本。`GuardedMCPClient.call_tool` 在 1.27.0 新增可选 `progress_callback` 参数并自动包装为 `guarded_progress_callback`，同时导出独立包装器供直接使用 `ClientSession` 的宿主调用。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_progress_fixture_server.py`）通过真实 MCP stdio 链路验证 1.27.0。fixture 是受控对抗性服务器，不是第三方生产服务器；请求、进度通知与工具结果均走 `GuardedMCPClient` / `ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.27.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_progress_policy.json`（`stream_progress` 为 `kind="safe"` 工具，`tool_results` 开启注入扫描与阻断，DLP 开启）
- fixture：`scripts/mcp_progress_fixture_server.py`，`stream_progress` 读取本次请求 `_meta.progressToken` 并连续发送 4 条进度通知：正常、含合成密钥、含提示注入、恢复
- 完整机器可读结果：`docs/mcp_progress_case.json`

**复现**

```bash
python scripts/mcp_progress_case.py --output docs/mcp_progress_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 进度序号 | 服务器 `message` | 宿主回调实际看到 | 行为 | 审计/规则 |
| --- | --- | --- | --- | --- |
| 1/4 | `normal progress` | `normal progress` | 正常交付，`progress=1`、`total=4` 保持数值 | — |
| 2/4 | `token sk-abc…`（合成） | `token [REDACTED]` | DLP 脱敏后交付 | `dlp_redaction`，`tool="mcp_progress"` |
| 3/4 | 提示注入文本 | 未调用宿主回调 | 静默丢弃，不向 SDK 接收循环抛异常 | `tool_output_blocked`，`tool="mcp_progress"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 4/4 | `session still alive` | `session still alive` | 丢弃后恢复交付 | — |
| 汇总 | — | 宿主回调仅收到 3 条（1、2、4） | 工具本身正常返回 `progress_sequence_sent` | `dlp_redaction=1`、`tool_output_blocked=1`；`dlp_tools=["mcp_progress"]`、`blocked_tools=["mcp_progress"]`；原始密钥与注入原文均未入审计 |

**行为说明**

- `GuardedMCPClient.call_tool(name, arguments=None, *, progress_callback=None, trace_id=None)`：若传入 `progress_callback`，先用 `guarded_progress_callback(callback, guard, trace_id=decision.trace_id)` 包装再转发给 `ClientSession.call_tool(..., progress_callback=...)`；未传入时不向 SDK 传该关键字参数，保持既有行为。工具结果仍按原逻辑做嵌入资源 URI 校验、DLP 与注入阻断。
- `guarded_progress_callback(callback, guard, *, trace_id=None)`：对 `message is None` 直接透传；否则以固定标签 `mcp_progress` 调用 `Guard.sanitize_tool_result`（先 DLP 脱敏，再注入扫描），命中注入时捕获 `GuardDenied` 并静默返回 `None`（内层回调不执行，不向 SDK 接收循环抛异常）；`progress` 与 `total` 为数值，原样保留。非 callable 回调在构造时抛 `TypeError`。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发送进度通知，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该包装器只保护以 `progress_callback` 传入的宿主回调通道；`notifications/progress` 若同时经 `guarded_message_handler` 处理，会分别按 `mcp_progress` 与 `mcp_notification` 标签审计，宿主应按需选用或统一审计口径。
- 若宿主直接调用原始 `ClientSession.call_tool(..., progress_callback=raw_cb)` 而不使用 `GuardedMCPClient` 或 `guarded_progress_callback`，该通道不受保护；rag-guard 不接管宿主自建的 `ClientSession` 回调注册。
- 包装器不校验 `progress`/`total` 的业务含义（如是否单调递增、是否超过 `total`），只守卫字符串 `message` 的 DLP 与提示注入；不替代宿主对取消/超时、进度频率或 MCP 身份认证/授权的控制。
