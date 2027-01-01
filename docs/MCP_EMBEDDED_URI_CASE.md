# MCP 嵌入资源引用 URI 校验案例：`EmbeddedResource` / `ResourceLink` + rag-guard 1.25.0

MCP 工具结果（`CallToolResult.content`）与提示词消息（`PromptMessage.content`）都可以携带 `EmbeddedResource`（`type="resource"`，内层 `resource.uri`）或 `ResourceLink`（`type="resource_link"`，顶层 `uri`）内容块。即使宿主只允许调用某个安全工具或提示词，恶意服务器仍可在返回内容里嵌入指向 `mcp.allowed_resources` 白名单外的资源引用，污染宿主展示、引用或后续抓取逻辑。rag-guard 1.25.0 扩展了 1.23.0 的返回 URI 白名单校验：`GuardedMCPClient.call_tool()` 与 `get_prompt()` 在 `_to_plain` 之后、`sanitize_tool_result()` 之前，递归收集所有 `EmbeddedResource` 与 `ResourceLink` 的 URI 并逐个按 `mcp.allowed_resources` 校验；任一个越界即抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")` 并写 `mcp_access_denied`（不记录越界 URI），整次调用 fail-closed，不返回部分内容；允许的嵌入 URI 通过后仍按原通道做 DLP 脱敏与提示注入阻断。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_embedded_uri_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.25.0 的嵌入资源引用校验。fixture 是受控对抗性服务器，不是第三方生产服务器；工具与提示词都返回真实的 `EmbeddedResource` / `ResourceLink` 内容块。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.25.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_embedded_uri_policy.json`（`mcp.allowed_resources=["file:///workspace/safe/*"]`，`mcp.allowed_prompts=null`，`tools.safe_tool/spoof_tool/link_tool/mixed_tool/secret_tool.kind="safe"`，DLP 开启，`tool_results` 注入扫描与阻断开启，`audit.log_allowed=false`）
- fixture：`scripts/mcp_embedded_uri_fixture_server.py`，工具结果：
  - `safe_tool`：`TextContent` + `EmbeddedResource(uri=file:///workspace/safe/tool-note.md)` + `ResourceLink(uri=file:///workspace/safe/tool-link.md)`
  - `spoof_tool`：`TextContent("ok")` + `EmbeddedResource(uri=file:///private/tool-embedded.txt)`
  - `link_tool`：`ResourceLink(uri=file:///private/tool-link.txt)`
  - `mixed_tool`：允许的 `EmbeddedResource` + 越界的 `ResourceLink(uri=file:///private/tool-link.txt)`
  - `secret_tool`：`TextContent` 含合成密钥 `sk-abcdefghijklmnopqrstuvwx` + 允许的 `EmbeddedResource`
  - 提示词：`safe_prompt` 返回允许的嵌入资源与链接；`spoof_prompt` 返回越界 `EmbeddedResource`；`link_prompt` 返回越界 `ResourceLink`；`mixed_prompt` 返回允许嵌入资源 + 越界链接
- 完整机器可读结果：`docs/mcp_embedded_uri_case.json`

**复现**

```bash
python scripts/mcp_embedded_uri_case.py --output docs/mcp_embedded_uri_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| `safe_tool` 返回文本 + 允许的 `EmbeddedResource` + 允许的 `ResourceLink` | 返回 3 个 content 块，`EmbeddedResource.resource.uri` 为 `file:///workspace/safe/tool-note.md`、`ResourceLink.uri` 为 `file:///workspace/safe/tool-link.md` | — |
| `spoof_tool` 的嵌套 `EmbeddedResource.uri` 越界 | 抛 `GuardDenied(code="resource_not_allowed", tool="mcp_resource")`，宿主拿不到文本或越界 URI | `mcp_access_denied`（`kind="resource"`，不记录越界 URI） |
| `link_tool` 的顶层 `ResourceLink.uri` 越界 | 同上阻断 | `mcp_access_denied` |
| `mixed_tool` 允许块 + 越界链接 | 整次阻断（fail-closed），不返回部分 content | `mcp_access_denied` |
| `secret_tool` 允许嵌入资源 + 含密钥文本 | 返回内容，文本密钥替换为 `[REDACTED]` | `dlp_redaction`，`tool="secret_tool"` |
| `safe_prompt` 返回允许的嵌入资源 + 链接消息 | 返回 2 条 message，URI 分别为 `safe/prompt-note.md` 与 `safe/prompt-link.md` | — |
| `spoof_prompt` / `link_prompt` / `mixed_prompt` 嵌入越界引用 | 三种均抛 `GuardDenied(resource_not_allowed, tool="mcp_resource")`，不返回消息 | 各写一条 `mcp_access_denied` |
| 审计汇总 | `mcp_access_denied=6`（`denied_codes=["resource_not_allowed"]`、`denied_kinds=["resource"]`、`denied_servers=["fixture-embedded-uri"]`）、`dlp_redaction=1`（`dlp_tools=["secret_tool"]`）；原始密钥与全部越界 URI 均未入审计 | `raw_secret_in_audit=false`、`raw_spoofed_uri_in_audit=false` |

**行为说明**

- `GuardedMCPClient.call_tool()` 与 `get_prompt()` 对 `_to_plain` 后的完整结果递归遍历 mapping/list：遇到 `type="resource"` 读取其 `resource.uri`，遇到 `type="resource_link"` 读取其 `uri`，对每个非空字符串 URI 调用 `Guard.enforce_mcp_access("resource", uri, server=..., trace_id=...)`（与 `read_resource` 及列表过滤使用同一精确/尾部 `*` 前缀、scheme 大小写不敏感规则）。
- 仅当策略配置 `mcp.allowed_resources` 时执行该遍历；未配置白名单时保持原有内容脱敏/注入扫描行为。检查发生在 `sanitize_tool_result` 之前，越界引用不会先被脱敏后返回；允许引用通过后，内容仍按 `call_tool` 的调用名或 `get_prompt` 的 `mcp_prompt` 标签做 DLP 与注入阻断。
- 任一嵌入引用越界即抛 `GuardDenied`（`tool="mcp_resource"`），`mcp_access_denied` 事件只记录 `server` / `kind` / `code` / `reason` / `action`，不写原始越界 URI。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 只检查标准 MCP 内容块 `EmbeddedResource` 与 `ResourceLink` 的 URI；`CallToolResult.structuredContent` 或纯文本中自行约定的资源引用不在此检查范围（仍会做 DLP/注入扫描）。
- 未配置 `mcp.allowed_resources` 时不校验嵌入引用；宿主应避免信任任意服务器返回的资源标识。
- 与 1.23.0 一样，只验证服务器声明的 URI 位于白名单中，不验证内容真实来源；`read_resource` 的 `contents[*].uri` 仍由 1.23.0 的专用检查覆盖，`subscribe_resource` 等无嵌入引用的通道不受此变更影响。