# MCP sampling 请求规模上限案例：rag-guard 1.43.0

MCP `sampling/createMessage` 的 `messages`、`systemPrompt` 及其他参数全部由不可信服务器控制。此前的 sampling 策略只限制 `includeContext`、输出 `maxTokens`、工具列表与 `toolChoice.mode`；`mcp_sampling` 内容边界只检查消息块内容，不限制消息数量或整次请求的体积。恶意或失配的服务器可以用数百条消息、超长文本或超大 `systemPrompt` 填满宿主模型上下文、放大 token 成本与内存占用。rag-guard 1.43.0 新增 `mcp.max_sampling_messages` 与 `mcp.max_sampling_request_bytes`，在 `Guard.enforce_mcp_sampling()` 阶段、宿主回调与内容扫描之前拒绝超量或超大请求。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_limits_fixture_server.py`）通过真实 MCP stdio 链路验证 1.43.0。fixture 是受控的本地夹具，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.43.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_limits_policy.json`（`mcp.max_sampling_messages=2`、`mcp.max_sampling_request_bytes=400`，工具 `sample` 为 `kind="safe"`）
- fixture：`scripts/mcp_sampling_limits_fixture_server.py` 提供 `sample` 工具，按 `mode` 发送单条普通消息、两条允许消息、三条超量消息、单条超长文本消息、小消息叠加超长 `systemPrompt` 或恢复请求；宿主以 `guarded_sampling_callback(..., server="fixture-sampling-limits")` 包装采样回调
- 完整机器可读结果：`docs/mcp_sampling_limits_case.json`

**复现**

```bash
python scripts/mcp_sampling_limits_case.py --output docs/mcp_sampling_limits_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `mode="normal"`：单条小消息 | 允许 | 到达宿主采样回调，返回 `sampling_ok:normal sampling reply` |
| `mode="two_messages"`：两条小消息（数量等于上限） | 允许 | 到达宿主采样回调，回调解消息列表长度 2 |
| `mode="many_messages"`：三条小消息（数量超过上限，体积低于字节上限） | 拒绝（`sampling_messages_blocked`，`kind="sampling_messages"`） | 宿主回调零触达；服务器收到 JSON-RPC 错误 `-32602` |
| `mode="oversized_message"`：单条消息文本超过 400 字节 | 拒绝（`sampling_request_blocked`，`kind="sampling_request"`） | 宿主回调零触达；服务器收到 JSON-RPC 错误 `-32602` |
| `mode="oversized_system_prompt"`：小消息 + 超长 `systemPrompt` 超过 400 字节 | 拒绝（`sampling_request_blocked`，`kind="sampling_request"`） | 宿主回调零触达；证明字节上限覆盖整次请求而不只是 `messages` |
| 恢复：`mode="recovery"` | 允许 | 到达宿主采样回调并返回正常结果；会话保持可用 |
| 审计汇总 | — | `mcp_access_denied=3`（`server="fixture-sampling-limits"`、`kind="sampling_messages"` 1 次与 `kind="sampling_request"` 2 次、`code="sampling_messages_blocked"` 1 次与 `code="sampling_request_blocked"` 2 次、`trace_id="mslc-sampling"`）；宿主采样回调共 3 次；审计不含原始 `messages`、`systemPrompt` 或超长标记 |

**行为说明**

- 策略字段 `mcp.max_sampling_messages`（默认 `null` 不启用）：正整数上限；启用时请求 `messages` 必须为列表且长度不大于上限，否则抛 `GuardDenied(code="sampling_messages_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_messages"`）。缺失或非列表按非法拒绝。
- 策略字段 `mcp.max_sampling_request_bytes`（默认 `null` 不启用）：正整数上限；按紧凑 UTF-8 JSON（`ensure_ascii=False`、无多余空格）计算整次 sampling 请求参数的字节数，覆盖 `messages`、`systemPrompt`、`tools`、`toolChoice` 等全部字段；超限或请求无法序列化（含循环引用、不可编码字符串等）抛 `GuardDenied(code="sampling_request_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_request"`）。
- 两项检查与既有 `allowed_sampling_context` / `max_sampling_tokens` / `allowed_sampling_tools` / `max_sampling_tools` / `allowed_sampling_tool_choices` 一起在 `Guard.enforce_mcp_sampling()` 内执行，位于 sampling 内容边界、DLP/注入扫描与宿主回调之前；拒绝后 MCP 会话仍可继续处理后续请求。审计原因固定，不记录原始请求内容或体积明细。
- 边界按序列化后的 UTF-8 字节数计算，不含 MCP/JSON-RPC 传输层包头；不同 JSON 序列化器对同一对象可能产生不同空白/转义字节数，策略上限应按 rag-guard 的紧凑序列化口径评估。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该策略只限制单次 sampling 请求的消息数量与序列化体积，不做请求频率/速率限制、token 估算或模型输入 token 计数；恶意服务器仍可高频发起小请求，需要宿主侧配额、速率限制与预算控制。
- 绕开 `guarded_sampling_callback` 直接使用原始 `ClientSession` 回调不在保护范围；超大请求的 JSON 反序列化发生在守卫之前，传输层请求体大小上限仍需 MCP 客户端/宿主设置。
