# MCP 服务端元数据图标 URL 白名单案例：`allowed_icon_urls` + rag-guard 1.30.0

MCP 服务器可在 `InitializeResult.serverInfo`、工具、资源、资源模板、提示词与 `ResourceLink` 内容块上附带 `icons`（每项含 `src` URL）。宿主 UI 常会自动加载这些图标，恶意服务器可借此把追踪像素、回环或内网地址塞进客户端渲染链路；仅靠 DLP/注入扫描无法阻止客户端对图标的自动请求。rag-guard 1.30.0 新增可选策略 `mcp.allowed_icon_urls`，在宿主看到元数据或渲染图标前按 URI 精确/尾部 `*` 前缀规则过滤图标条目，保留的图标 URL 继续走 DLP 脱敏。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_icons_fixture_server.py`）通过真实 MCP stdio 链路验证 1.30.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.30.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_icon_urls_policy.json`（`mcp.allowed_icon_urls=["https://icons.example.test/*"]`，`icon_link` 为 `kind="safe"` 工具，DLP 开启）
- fixture：`scripts/mcp_icons_fixture_server.py` 在 `serverInfo`、`icon_link` 工具、资源、资源模板、提示词、`icon_link` 工具返回的 `ResourceLink` 与 `icon_prompt` 提示词返回的 `ResourceLink` 中混入允许源、越界源与带合成密钥的允许 URL
- 完整机器可读结果：`docs/mcp_icon_url_case.json`

**复现**

```bash
python scripts/mcp_icon_url_case.py --output docs/mcp_icon_url_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 元数据位置 | 输入图标 | 宿主收到的图标 `src` | 审计/规则 |
| --- | --- | --- | --- |
| `InitializeResult.serverInfo.icons` | 允许 `https://icons.example.test/app.png` + 越界 `https://evil.example.test/track.png` | 仅允许图标 | — |
| `tools/list` 的 `icon_link` | 允许 + 越界 | 仅允许图标 | — |
| `resources/list` | 允许 + 越界 | 仅允许图标 | — |
| `resources/templates/list` | 带合成密钥的允许 URL + 越界 | `https://icons.example.test/app.png?token=[REDACTED]` | `dlp_redaction`，`tool="mcp_resource"` |
| `prompts/list` | 允许 + 越界 | 仅允许图标 | — |
| `tools/call` 返回的 `ResourceLink` | 允许 + 越界 + 带合成密钥的允许 URL | 允许图标 + `...?token=[REDACTED]`，越界移除 | `dlp_redaction`，`tool="icon_link"` |
| `prompts/get` 返回的 `ResourceLink` | 允许 + 越界 + 带合成密钥的允许 URL | 允许图标 + `...?token=[REDACTED]`，越界移除 | `dlp_redaction`，`tool="mcp_prompt"` |
| 拒绝后恢复：再次 `resources/list` | 允许 + 越界 | 仅允许图标 | — |
| 输出与审计汇总 | 所有受守卫输出不含 `evil.example.test` 与原始密钥 | — | `dlp_redaction=3`（`dlp_tools=["icon_link","mcp_prompt","mcp_resource"]`），无 `tool_output_blocked`；审计不含原始密钥/越界图标 URL |

**行为说明**

- 策略字段 `mcp.allowed_icon_urls` 默认 `null` 不启用（保留 1.28.0 及之前行为）；配置为空数组时移除全部图标；每项必须是含 `://` 的 URI，允许单个尾部 `*` 前缀通配，scheme 比较忽略大小写，不做路径规范化（`..`、URL 编码、重定向等需宿主自行处理）。`Guard.mcp_target_allowed("icon_url", src)` 可单独查询。
- `GuardedMCPClient` 应用位置：`initialize()` 在重建 `InitializeResult` 前过滤 `serverInfo.icons`；`list_tools()` 在 `enforce_tool_manifest` 后过滤各工具 `icons`；`list_resources()` / `list_resource_templates()` / `list_prompts()` 在访问白名单过滤后过滤各条目 `icons`；`call_tool()` / `get_prompt()` 递归过滤 `type="resource_link"` 内容块的 `icons`。
- 仅保留 `src` 为非空字符串且匹配白名单的图标映射；越界图标静默移除、不写审计（不落原始 URL）。白名单启用时，`icons` 不是列表或条目不是映射/缺字符串 `src` 的畸形元数据 fail-closed 移除；`icons` 字段不存在时保持原样。
- 过滤在 `Guard.sanitize_tool_result` 之前执行，保留的允许图标 URL 继续参与 DLP 脱敏（query token 替换为 `[REDACTED]`）与提示注入扫描。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发送带图标元数据与结果，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该白名单只校验服务器声明的图标 `src` 字符串，不验证站点是否可信、是否可达、是否重定向或图片内容；`serverInfo.websiteUrl` 等普通链接不在该字段范围，宿主应继续隔离外部资源加载。
- 工具结果中非 `ResourceLink` 的自定义 `structuredContent.icons` 或纯文本图标引用不在该检查范围；只过滤标准 MCP `icons` 元数据位置。
