# MCP sampling 工具选择模式策略案例：`allowed_sampling_tool_choices` + rag-guard 1.40.0

MCP `sampling/createMessage` 在携带 `tools` 时可用 `toolChoice.mode` 控制模型如何使用工具：`none` 禁止调用、`required` 强制至少调用一次、`auto` 由模型自行决定（缺失 `toolChoice` 或 `mode` 按默认 `auto`）。该字段和 `tools` 一样由不可信服务器控制：即使宿主原本只打算做文本采样，服务器也可用 `required` 强迫模型进入工具调用流程。rag-guard 1.40.0 新增可选模式白名单 `mcp.allowed_sampling_tool_choices`，在宿主 sampling 回调前拒绝不在白名单内的模式与畸形 `toolChoice`。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_tool_choice_fixture_server.py`）通过真实 MCP stdio 链路验证 1.40.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.40.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_tool_choice_policy.json`（`mcp.allowed_sampling_tools=["allowed_tool"]`、`mcp.allowed_sampling_tool_choices=["auto","none"]`，工具 `sample` 为 `kind="safe"`）
- fixture：`scripts/mcp_sampling_tool_choice_fixture_server.py` 提供 `sample` 工具，按 `mode` 参数向宿主发送带 `allowed_tool` 与不同 `toolChoice` 的 `sampling/createMessage`（缺省、`none`、`auto`、`required`）；宿主以 `guarded_sampling_callback(..., server="fixture-sampling-tool-choice")` 包装采样回调并记录实际到达回调的 `toolChoice`
- 完整机器可读结果：`docs/mcp_sampling_tool_choice_case.json`

**复现**

```bash
python scripts/mcp_sampling_tool_choice_case.py --output docs/mcp_sampling_tool_choice_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `mode="default"`：携带 `allowed_tool`，省略 `toolChoice` | 允许（缺失按默认 `auto`，`auto` 在白名单内） | 到达宿主回调，返回 `sampling_ok:normal sampling reply`；宿主收到的参数不含 `toolChoice` 字段 |
| `mode="none"`：`toolChoice={"mode":"none"}` | 允许 | 到达宿主回调；宿主收到的 `toolChoice` 为 `{"mode": "none"}` |
| `mode="auto"`：`toolChoice={"mode":"auto"}` | 允许 | 到达宿主回调；宿主收到的 `toolChoice` 为 `{"mode": "auto"}` |
| `mode="required"`：`toolChoice={"mode":"required"}` | 拒绝（`sampling_tool_choice_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| 恢复：`mode="default"` | 允许 | 到达宿主回调并返回正常结果；会话保持可用 |
| 审计汇总 | — | `mcp_access_denied=1`（`server="fixture-sampling-tool-choice"`、`kind="sampling_tool_choice"`、`code="sampling_tool_choice_blocked"`、`trace_id="mstc-sampling"`）；回调共 4 次；审计不含原始 `toolChoice` 键或 `"required"` 模式值，无 `tool_output_blocked` 事件 |

**行为说明**

- 策略字段 `mcp.allowed_sampling_tool_choices` 默认 `null` 不启用；配置后仅允许列出的模式，条目必须为 `auto`、`required`、`none` 之一（区分大小写，解析时去重排序）；空数组 `[]` 启用并拒绝所有 sampling 请求（包括缺失 `toolChoice` 的默认 `auto`）。
- `Guard.enforce_mcp_sampling()` 在策略启用时计算有效模式：`toolChoice` 缺失/为 `None`、或 `toolChoice` 为映射但 `mode` 缺失/为 `None` 时按 `auto`；`toolChoice` 非映射、`mode` 非字符串、未知模式或不在白名单内均 fail-closed，抛 `GuardDenied(code="sampling_tool_choice_blocked", tool="mcp_sampling")` 并写 `mcp_access_denied`（`kind="sampling_tool_choice"`，原因固定，不记录原始模式或请求载荷）。
- 与 `mcp.allowed_sampling_tools` / `mcp.max_sampling_tools` 同时配置时两者都生效：先校验 `tools` 再校验 `toolChoice`，任一拒绝都发生在宿主回调、sampling 注解过滤和 `mcp_sampling` DLP/注入扫描之前；通过后继续原有 `guarded_sampling_callback` 流程并原样传递 `toolChoice`。
- 官方 MCP SDK 客户端在回调前会拒绝非法字面量（如 `mode="sometimes"`）的 `toolChoice`；`Guard.enforce_mcp_sampling()` 对自定义/旧版 session 直传的畸形 non-mapping 或非字符串 `mode` 仍 fail-closed（由单元测试覆盖）。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 只校验 `toolChoice.mode`；不校验 `toolChoice` 中其他未知键（保持协议向前兼容），不强制 `required` 必须伴随非空 `tools`，也不验证宿主模型是否真的遵从 `toolChoice` 或宿主是否已授权执行模型返回的工具调用。
- 绕开 `guarded_sampling_callback` 直接使用原始 `ClientSession` 回调不在保护范围；模式策略不替代宿主对工具执行的审批、权限与配额控制。
