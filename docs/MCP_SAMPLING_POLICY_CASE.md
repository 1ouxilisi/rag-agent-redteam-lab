# MCP sampling 上下文与 token 策略案例：`allowed_sampling_context` / `max_sampling_tokens` + rag-guard 1.34.0

MCP 服务器可主动向宿主发起 `sampling/createMessage` 请求，让宿主模型生成补全。请求参数由不可信服务器控制：`includeContext` 可取 `none`、`thisServer` 或 `allServers`，其中 `allServers` 会要求宿主把其他已连接 MCP 服务器的上下文带入采样请求；`maxTokens` 由服务器指定，恶意或失配的服务器可请求超大 token 预算消耗宿主模型配额。现有 1.12.0 的 `guarded_sampling_callback` 只做 DLP 脱敏与提示注入扫描，不约束请求的上下文范围与 token 上限。rag-guard 1.34.0 新增 `mcp.allowed_sampling_context` 与 `mcp.max_sampling_tokens`，在参数进入宿主采样回调前执行策略拒绝。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_policy_fixture_server.py`）通过真实 MCP stdio 链路验证 1.34.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.34.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_policy.json`（`mcp.allowed_sampling_context=["none","thisServer"]`、`mcp.max_sampling_tokens=64`，`sample` 工具 `kind="safe"`）
- fixture：`scripts/mcp_sampling_policy_fixture_server.py` 提供 `sample` 工具，按参数向宿主发送 `sampling/createMessage`（可指定 `include_context` 与 `max_tokens`），宿主以 `guarded_sampling_callback(..., server="fixture-sampling-policy")` 包装采样回调并记录实际到达回调的次数
- 完整机器可读结果：`docs/mcp_sampling_policy_case.json`

**复现**

```bash
python scripts/mcp_sampling_policy_case.py --output docs/mcp_sampling_policy_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `includeContext="none"`, `maxTokens=32` | 允许 | 到达宿主回调，返回 `sampling_ok:normal sampling reply` |
| 省略 `includeContext`, `maxTokens=16` | 缺失按 `none` 允许 | 到达宿主回调，返回正常结果 |
| `includeContext="thisServer"`, `maxTokens=64`（恰好等于上限） | 允许 | 到达宿主回调，返回正常结果 |
| `includeContext="allServers"`, `maxTokens=32` | 拒绝（`sampling_context_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `includeContext="none"`, `maxTokens=65`（超过上限） | 拒绝（`sampling_tokens_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| 恢复：`includeContext="none"`, `maxTokens=8` | 允许 | 到达宿主回调，返回正常结果；会话保持可用 |
| 审计汇总 | — | `mcp_access_denied=2`（`server="fixture-sampling-policy"`、`kind="sampling_context"` / `"sampling_tokens"`、`code="sampling_context_blocked"` / `"sampling_tokens_blocked"`），审计不含原始 `allServers` 上下文和请求 `messages` |

**行为说明**

- 策略字段 `mcp.allowed_sampling_context` 默认 `null` 不启用；配置后必须是 `none`、`thisServer`、`allServers` 的非空数组子集（去重排序）。`includeContext` 缺失或为 `None` 时按 `none` 处理；非字符串、非法值或不在允许集合内抛 `GuardDenied(code="sampling_context_blocked", tool="mcp_sampling")`，写 `mcp_access_denied`（`kind="sampling_context"`，不记录原始上下文值）。
- 策略字段 `mcp.max_sampling_tokens` 默认 `null` 不启用；配置后必须是正整数。采样请求的 `maxTokens` 必须是正整数且不大于该上限，否则抛 `GuardDenied(code="sampling_tokens_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_tokens"`，不记录原始请求参数）。缺失、布尔值、字符串、0 与负数均按不合法拒绝。
- 两个策略都由 `Guard.enforce_mcp_sampling(params, server=..., trace_id=...)` 执行，`guarded_sampling_callback(callback, guard, *, trace_id=None, server="mcp")` 在 DLP/注入守卫之前调用它；被拒绝时宿主回调与模型都不会收到请求，MCP 会话保持可用。策略放行（或未配置策略）后，参数继续走既有 `mcp_sampling` DLP 脱敏与提示注入扫描，出站结果继续走 `mcp_sampling_result` 守卫。
- 允许/拒绝指标沿用 `mcp_access` 指标源（放行规则 `sampling_policy`）；仅在 `audit.log_allowed` 开启时写允许审计。直接绕过 `guarded_sampling_callback` 使用原始 `ClientSession` 回调不在覆盖范围。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 只校验服务器声明的 `includeContext` 与 `maxTokens`，不限制 `modelPreferences`、`temperature`、`systemPrompt` 长度、`messages` 长度或 `tools`/`toolChoice` 等其他采样参数，也不代表宿主实际模型账单上限；宿主仍应自行设置模型配额、超时与内容安全策略。
- `includeContext` 的语义由宿主采样实现决定；本策略只决定是否把请求交给宿主回调，不验证宿主是否真的没有注入其他服务器上下文。`none` 与 `thisServer` 是策略允许项而非保证项。
