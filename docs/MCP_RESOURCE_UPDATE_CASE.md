# MCP 资源更新通知 URI 白名单案例：`notifications/resources/updated` + rag-guard 1.26.0

MCP 服务器在资源订阅后会推送 `notifications/resources/updated`，载荷中的 `params.uri` 由服务器控制。即使宿主只订阅了允许的资源，恶意服务器仍可推送白名单之外资源（甚至把密钥编进 URI）的“更新”通知，诱导宿主 UI、自动刷新器或后续逻辑去访问/展示越界目标。rag-guard 1.18.0 的 `guarded_message_handler` 已对通知载荷做 DLP 与注入阻断；1.26.0 在配置 `mcp.allowed_resources` 时进一步对资源更新通知 URI 做白名单校验。

本案例复用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_notification_fixture_server.py`）通过真实 MCP stdio 链路验证 1.26.0 的 `guarded_message_handler(..., server=...)`。fixture 是受控对抗性服务器，不是第三方生产服务器；所有请求/响应/通知均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.26.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_resource_update_policy.json`（`mcp.allowed_resources=["file:///workspace/safe/*"]`，`emit_progress` / `emit_resource_updated` 为 `kind="safe"` 工具，DLP 开启）
- fixture：`scripts/mcp_notification_fixture_server.py`，使用 `emit_resource_updated` 发送 `notifications/resources/updated`、`emit_progress` 发送对照进度通知
- 完整机器可读结果：`docs/mcp_resource_update_case.json`

**复现**

```bash
python scripts/mcp_resource_update_case.py --output docs/mcp_resource_update_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 允许 URI `file:///workspace/safe/notes.md` | 宿主 `message_handler` 收到重建后的通知模型，方法与 URI 保持原值 | — |
| 越界 URI `file:///private/secret.txt` | 通知在到达宿主回调前静默丢弃（回调调用次数不增加，工具调用仍正常完成） | `mcp_access_denied`，`kind="resource"`、`code="resource_not_allowed"`、`server="fixture-resource-update"`，不记录原始 URI |
| 越界 URI 内含合成密钥 | 通知在到达宿主回调前静默丢弃；审计记录不含该密钥 | `mcp_access_denied`，无原始密钥/URI |
| 允许 URI 内含合成密钥 | 宿主回调看到的 URI 中 token 替换为 `[REDACTED]`，原始 token 未进入回调 | `dlp_redaction`，`tool="mcp_notification"` |
| 对照 `notifications/progress` | 正常进度通知仍送达宿主回调，方法与 `message` 保持原值 | — |
| 丢弃后恢复 | 再次发送允许 URI 的更新通知正常送达 | — |
| 审计汇总 | 无原始密钥，也未出现 `file:///private` 越界 URI | `mcp_access_denied=2`、`dlp_redaction=1`；`denied_servers=["fixture-resource-update"]`、`denied_kinds=["resource"]`、`denied_codes=["resource_not_allowed"]`、`dlp_tools=["mcp_notification"]` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    message_handler=guarded_message_handler(
        handle_message, guard, server="fixture-resource-update"
    ),
)
```

- `guarded_message_handler(callback, guard, *, trace_id=None, server="mcp")`：在原有通知 DLP/注入守卫之前，若通知方法为 `notifications/resources/updated` 且策略配置了 `mcp.allowed_resources`，先对 `params.uri` 调用 `Guard.enforce_mcp_access("resource", uri, server=server, trace_id=trace_id)`。允许后继续走 `mcp_notification` 的 DLP 脱敏与注入阻断；越界时 `GuardDenied` 被捕获并静默丢弃通知（不调用内层回调、不向接收循环抛异常），审计事件由 `enforce_mcp_access` 写入且不记录原始 URI。
- 缺少 `params.uri`、URI 为空白或非字符串的畸形资源更新通知在启用白名单时同样被丢弃，并记录 `mcp_access_denied`（`reason="MCP resource update notification has no usable uri"`，不记录原始内容）。`server` 必须是字符串且非空白，否则构造时抛 `ValueError`；默认值为 `"mcp"`，建议与 `GuardedMCPClient(..., server=...)` 使用同一接入名。
- 未配置 `mcp.allowed_resources`（`null`）时行为与 1.18.0 一致，仅做 DLP 与注入守卫；其他通知方法（进度、清单变化、日志等）不受该白名单检查影响。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发送上述通知，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该检查只约束服务器推送的 `notifications/resources/updated` 中的 URI 字符串，不替代宿主在收到通知后自行调用 `read_resource` 时的白名单与内容守卫，也不判断通知是否真的对应已订阅资源或最新内容。
- 通知被丢弃后不向服务器返回显式错误（与 MCP 通知语义一致），审计日志中保留 `mcp_access_denied` 或 `tool_output_blocked` 事件用于追踪；如需只标记不丢弃，可按策略关闭 `mcp.allowed_resources` 并评估风险。
- 包装器不拦截客户端主动发送给服务器的请求参数、`_meta` 或进度回调（`call_tool(..., progress_callback=...)`）的返回值；资源订阅目标由 1.19.0 与 `GuardedMCPClient.subscribe_resource` / `unsubscribe_resource` 在 I/O 前校验，见 [`MCP_SUBSCRIPTION_CASE.md`](MCP_SUBSCRIPTION_CASE.md)。
