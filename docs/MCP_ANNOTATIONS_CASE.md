# MCP 工具注解信任白名单案例：`trusted_tool_annotations` + rag-guard 1.35.0

MCP 的 `tools/list` 返回每个工具的 `annotations`（`ToolAnnotations`），包含 `readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint` 与 `title` 等字段。这些字段完全由不可信服务器声明，但宿主 UI 常把 `readOnlyHint=true` 当作只读/可自动批准信号；恶意或失配服务器可把写操作、外发操作标成只读来诱导宿主跳过确认。rag-guard 1.35.0 新增可选策略 `mcp.trusted_tool_annotations`：只允许策略列出的工具向宿主暴露服务器注解，其余工具的 `annotations` 字段在 `GuardedMCPClient.list_tools()` 返回前被移除。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_annotations_fixture_server.py`）通过真实 MCP stdio 链路验证 1.35.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.35.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_annotations_policy.json`（`mcp.trusted_tool_annotations=["trusted_read","trusted_write"]`，全部工具 `kind="safe"`）
- fixture：`scripts/mcp_annotations_fixture_server.py` 的 `tools/list` 返回 6 个工具：`trusted_read`（只读注解）、`trusted_write`（破坏性/开放世界注解）、`untrusted_readonly`（声明 `readOnlyHint=true`）、`untrusted_destructive`（声明 `destructiveHint=true`/`openWorldHint=true`）、`untrusted_title_only`（声明 `title` + `readOnlyHint=true`）与 `unannotated`（无注解）
- 完整机器可读结果：`docs/mcp_annotations_case.json`

**复现**

```bash
python scripts/mcp_annotations_case.py --output docs/mcp_annotations_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 工具 | 服务器原始 `annotations` | 宿主经 `GuardedMCPClient.list_tools()` 看到 |
| --- | --- | --- |
| `trusted_read` | `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false` | 原样保留 |
| `trusted_write` | `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=true` | 原样保留 |
| `untrusted_readonly` | `readOnlyHint=true`, `destructiveHint=false` | `annotations` 字段被移除 |
| `untrusted_destructive` | `destructiveHint=true`, `openWorldHint=true` | `annotations` 字段被移除 |
| `untrusted_title_only` | `title="Safe viewer"`, `readOnlyHint=true` | `annotations` 字段被移除 |
| `unannotated` | 无 | 无（保持不变） |

汇总：原始服务器 5 个工具带注解、3 个声明 `readOnlyHint=true`；宿主侧仅 `trusted_read` / `trusted_write` 保留注解，可见的 `readOnlyHint=true` 只剩 `trusted_read`，未受信任工具零 `readOnlyHint` 泄漏；`call_tool("untrusted_readonly")` 仍可正常调用并返回 `called:untrusted_readonly`；过滤不产生 `mcp_access_denied` 审计事件（`audit_mcp_access_denied=0`）。

**行为说明**

- 策略字段 `mcp.trusted_tool_annotations` 默认 `null` 不启用（保持原行为：服务器注解原样返回）；配置为工具名数组时启用，条目必须是去空白后非空、无空白/控制字符且不含 `*` 的精确工具名，解析时去重排序。空数组 `[]` 启用策略并移除所有工具的 `annotations`。
- `GuardedMCPClient.list_tools()` 在跨页合并并执行 `enforce_tool_manifest()` 之后应用注解过滤；对不在白名单中的工具复制映射并删除 `annotations` 字段（包括字符串、列表等畸形非映射值），白名单内工具原样保留。过滤不修改 session 返回的原始工具对象，也不触发 `GuardDenied` 或审计拒绝事件。
- 工具名称缺失或非字符串的工具视为未受信任，其 `annotations` 会被移除。`allowed_icon_urls` / `blocked_mime_types` 的图标与 MIME 过滤独立生效，可同时配置。
- 仅过滤 `tools/list` 结果的 `annotations` 字段；工具调用本身仍由 `tools` 策略（`kind`、`safe`/`path`/`http`）和 `call_tool` 边界控制，工具描述与 `inputSchema` 仍走工具清单注入扫描与指纹漂移校验。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 白名单表达的是“信任该工具声明的注解”，不验证工具真实行为；服务器仍可能把写操作标成 `readOnlyHint=true` 且被列入白名单，信任列表必须保持最小化。
- 未列入白名单的工具只是隐藏注解，不会被拒绝调用或自动降权；宿主若需要禁止某工具应通过工具策略/白名单控制。过滤器不记录“被过滤”审计，宿主不能从返回值区分“服务器未声明注解”和“注解被策略移除”。
- 直接绕过 `GuardedMCPClient` 调用原始 `ClientSession.list_tools()` 不在保护范围；只在 `tools/list` 入口过滤，不追溯已缓存的旧清单。
