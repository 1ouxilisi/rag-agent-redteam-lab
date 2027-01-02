# MCP sampling 工具定义策略与采样工具注解过滤案例：`allowed_sampling_tools` / `max_sampling_tools` + rag-guard 1.39.0

MCP 服务器可在 `sampling/createMessage` 请求中携带 `tools` 列表，让宿主模型在采样时看到服务器提供的工具定义。该列表完全由不可信服务器控制：服务器可以塞入未授权工具、重复工具名或超大工具列表，也可以给采样工具伪造 `ToolAnnotations`（如 `readOnlyHint=true`）绕过仅作用于 `tools/list` 的 `mcp.trusted_tool_annotations` 过滤。rag-guard 1.39.0 在宿主 sampling 回调之前增加工具名称白名单与数量上限，并对 sampling `tools` 复用注解信任白名单过滤。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_tools_fixture_server.py`）通过真实 MCP stdio 链路验证 1.39.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.39.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_tools_policy.json`（`mcp.allowed_sampling_tools=["allowed_tool","trusted_read"]`、`mcp.max_sampling_tools=2`、`mcp.trusted_tool_annotations=["trusted_read"]`，工具 `sample` 为 `kind="safe"`）
- fixture：`scripts/mcp_sampling_tools_fixture_server.py` 提供 `sample` 工具，按 `mode` 参数向宿主发送携带不同 `tools` 列表的 `sampling/createMessage`（无工具、允许工具、未授权工具、3 个工具、重复工具名、含注入描述的允许工具）；宿主以 `guarded_sampling_callback(..., server="fixture-sampling-tools")` 包装采样回调并记录实际到达回调的工具定义
- 完整机器可读结果：`docs/mcp_sampling_tools_case.json`

**复现**

```bash
python scripts/mcp_sampling_tools_case.py --output docs/mcp_sampling_tools_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `mode="none"`（无 `tools`） | 允许 | 到达宿主回调，返回 `sampling_ok:normal sampling reply` |
| `mode="allowed"`：`allowed_tool` + `trusted_read` | 允许（名称命中白名单、数量 2 不超限） | 到达宿主回调；`allowed_tool` 的 `annotations` 被剥离，`trusted_read` 保留 `{"readOnlyHint": true, "destructiveHint": false}` |
| `mode="disallowed"`：`evil_tool` | 拒绝（`sampling_tools_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `mode="too_many"`：3 个工具（上限 2） | 拒绝（`sampling_tools_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `mode="duplicate"`：两个同名 `allowed_tool` | 拒绝（`sampling_tools_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `mode="injection"`：允许工具但 `description` 含提示注入 | 工具策略通过，随后被 `mcp_sampling` 注入守卫阻断（`tool_output_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| 恢复：`mode="none"` | 允许 | 到达宿主回调，返回正常结果；会话保持可用 |
| 审计汇总 | — | `mcp_access_denied=3`（`server="fixture-sampling-tools"`、`kind="sampling_tools"`、`code="sampling_tools_blocked"`、`trace_id="mst-sampling"`）、`tool_output_blocked=1`（`tool="mcp_sampling"`）；审计不含原始工具名 `evil_tool`、注入描述或请求 `tools` 字段 |

**行为说明**

- 策略字段 `mcp.allowed_sampling_tools` 默认 `null` 不启用；配置为工具名数组时启用，条目必须为非空字符串、不含空白/控制字符、不支持 `*` 通配，解析时去重排序；空数组 `[]` 启用并拒绝所有非空 sampling `tools`（无 `tools` 或空列表仍放行）。
- 策略字段 `mcp.max_sampling_tools` 默认 `null` 不启用；配置后必须为正整数；`tools` 数组长度超过上限即拒绝。两者均同步于 `MCPPolicy`、`to_dict`、`DEFAULT_POLICY_DICT` 与 `_parse_mcp`。
- `Guard.enforce_mcp_sampling(params, server=..., trace_id=...)` 在任一工具策略启用时校验 `tools`：非列表、条目非映射、`name` 缺失/空白/非字符串、重复工具名、数量超限或名称不在白名单，均 fail-closed 抛 `GuardDenied(code="sampling_tools_blocked", tool="mcp_sampling")`，写 `mcp_access_denied`（`kind="sampling_tools"`，不记录原始工具名、描述或请求载荷）。拒绝发生在宿主 sampling 回调与 DLP/注入扫描之前，MCP 会话保持可用。
- `guarded_sampling_callback` 在策略通过后按 `mcp.trusted_tool_annotations` 过滤 sampling `tools`：仅名称精确命中的工具保留服务器声明的 `annotations`，其余工具复制映射并移除 `annotations`（含畸形非映射值），不修改原始请求对象；与 `GuardedMCPClient.list_tools()` 共用同一过滤实现。关闭 `trusted_tool_annotations` 时保持原行为。
- 策略通过后的 sampling 参数仍走既有 `mcp_sampling` DLP 脱敏与提示注入扫描（工具描述/输入 schema 字符串也在扫描范围内），出站结果仍走 `mcp_sampling_result` 守卫；工具策略拒绝会计入 `mcp_access` 指标（规则 `sampling_tools_blocked`）。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 只约束服务器声明的 sampling `tools` 列表与工具名/数量，不验证工具真实行为、`inputSchema`/`description` 语义或 `toolChoice` 模式；工具描述中的注入依赖后续 `mcp_sampling` 扫描器，非语义分类器。
- 工具白名单只是名称匹配，不代表宿主已授权执行该工具；宿主采样实现是否执行模型返回的 tool call 仍由宿主自行限制与确认。直接绕过 `guarded_sampling_callback` 使用原始 `ClientSession` 回调不在保护范围。
