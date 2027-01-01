# MCP 资源订阅通道接入案例：`resources/subscribe` + rag-guard 1.19.0

MCP 客户端可以主动向服务器发送 `resources/subscribe` 订阅资源变化，服务器随后通过 `notifications/resources/updated` 推送更新。若只给 `read_resource` 加白名单而不管订阅入口，调用方就能绕过 `mcp.allowed_resources` 订阅白名单外资源；未包装的 `resources/unsubscribe` 也会把任意 URI 发给服务器。rag-guard 1.19.0 在 `GuardedMCPClient` 上补齐 `subscribe_resource` / `unsubscribe_resource`，在 MCP I/O 前应用同一套 `mcp.allowed_resources` 白名单，并与 1.18.0 的 `guarded_message_handler` 组合覆盖“订阅权限 + 通知内容”边界。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_subscription_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.19.0 的资源订阅守卫。fixture 是受控服务器，不是第三方生产服务器；所有请求/响应/通知均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.19.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_subscription_policy.json`（`subscription_state` 为 `kind="safe"` 工具，`mcp.allowed_resources=["file:///workspace/safe/*"]`，`tool_results` 开启注入扫描与阻断，DLP 开启）
- fixture：`scripts/mcp_subscription_fixture_server.py`，实现 `resources/list`、`resources/subscribe`、`resources/unsubscribe`，订阅时发送 `notifications/resources/updated`，并提供 `subscription_state` 工具返回服务器侧订阅状态与请求计数
- 完整机器可读结果：`docs/mcp_subscription_case.json`

**复现**

```bash
python scripts/mcp_subscription_case.py --output docs/mcp_subscription_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 允许资源的 `subscribe_resource` | 请求到达服务器（`active=["file:///workspace/safe/notes.md"]`、`subscribe_calls=1`），服务器发送的 `notifications/resources/updated` 经 `guarded_message_handler` 重建后送达宿主，`uri` 保持原值 | — |
| 白名单外资源的 `subscribe_resource` | 在 MCP I/O 前抛 `GuardDenied(resource_not_allowed)`；服务器 `subscribe_calls` 仍为 1、`active` 不变、无通知到达宿主 | `mcp_access_denied`，`kind="resource"`、`code="resource_not_allowed"`、`server="fixture-subscription"`，不记录原始 URI |
| 白名单外资源的 `unsubscribe_resource` | 在 MCP I/O 前抛 `GuardDenied(resource_not_allowed)`；服务器 `unsubscribe_calls` 仍为 0、`active` 不变 | `mcp_access_denied`，`kind="resource"`、`code="resource_not_allowed"` |
| 允许资源的 `unsubscribe_resource` | 请求到达服务器，`active=[]`、`unsubscribe_calls=1` | — |
| 退订后恢复订阅 | 再次订阅允许资源成功，服务器 `subscribe_calls=2`、`active=["file:///workspace/safe/notes.md"]`，资源更新通知继续送达宿主 | — |
| 审计汇总 | 无被拒 URI 原文进入审计 | `mcp_access_denied=2`；`denied_codes=["resource_not_allowed"]`、`denied_kinds=["resource"]`、`denied_servers=["fixture-subscription"]` |

**行为说明**

- 调用方式：

```python
client = GuardedMCPClient(session, guard, server="my-mcp")
await client.subscribe_resource("file:///workspace/safe/notes.md")
await client.unsubscribe_resource("file:///workspace/safe/notes.md")
```

- `subscribe_resource(uri, *, trace_id=None)` / `unsubscribe_resource(uri, *, trace_id=None)`：拒绝空白 `uri`（`ValueError`），先通过 `Guard.enforce_mcp_access("resource", uri, server=..., trace_id=...)` 校验 `mcp.allowed_resources`（精确 URI 或尾部 `*` 前缀，scheme 大小写不敏感）；白名单外目标在 I/O 前抛 `GuardDenied(code="resource_not_allowed")` 并写 `mcp_access_denied`（不记录原始 URI），服务器不会收到请求。通过后调用 session 的对应方法，返回结果以 `mcp_resource` 标签经 `Guard.sanitize_tool_result` 处理为 plain 数据（标准 `EmptyResult` 为 `{}`）。
- 订阅成功后的 `notifications/resources/updated` 仍需宿主将 `guarded_message_handler` 注册为 `ClientSession.message_handler`（见 [`MCP_NOTIFICATION_CASE.md`](MCP_NOTIFICATION_CASE.md)），才能对通知载荷做 DLP 脱敏与提示注入丢弃。
- 本案例的允许/拒绝资源 URI 均为 fixture 内的本地合成目标，不涉及真实凭据；fixture 通过真实 MCP 协议处理订阅请求与通知，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 守卫保护的是经 `GuardedMCPClient` 发出的 `resources/subscribe` / `resources/unsubscribe` 目标；绕过包装器直接调用原始 `session.subscribe_resource` 不在保护范围。宿主应只向模型/工具暴露 `GuardedMCPClient`。
- `allowed_resources` 采用 URI 字符串匹配（精确或尾部 `*` 前缀），不做路径规范化（`..`、符号链接、URL 编码）解析；宿主应使用规范化后的资源 URI 配置白名单。
- 策略收紧后，既有订阅若已被移出 `allowed_resources`，通过包装器退订同样会被拒绝；需要清理旧订阅时应显式调整策略或由受信运维清理。通知载荷仍由 `guarded_message_handler` 按内容规则守卫，不因订阅过期而自动失效。
- 订阅权限不替代服务器自身的访问控制与 MCP 身份认证/授权；本守卫只做宿主侧的确定性白名单门禁。