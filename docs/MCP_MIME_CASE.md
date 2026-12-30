# MCP 有效内容 MIME 类型阻断案例：`blocked_mime_types` + rag-guard 1.31.0

MCP 服务器的资源、资源模板、图标、`resources/read` 返回内容，以及 `tools/call` / `prompts/get` 结果内容块都带有服务器声明的 `mimeType`。宿主 UI 或富文本渲染器可能把 `text/html`、`image/svg+xml`、`application/javascript` 等主动内容当作页面或可执行脚本渲染，导致追踪像素、SSRF、XSS 或本地文件读取；仅做 DLP/注入扫描无法阻止渲染阶段执行。rag-guard 1.31.0 新增可选策略 `mcp.blocked_mime_types`，按规范化后的 MIME 基础类型阻断有效内容，并对元数据列表与图标做 MIME 过滤。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_mime_fixture_server.py`）通过真实 MCP stdio 链路验证 1.31.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.31.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_mime_policy.json`（`mcp.blocked_mime_types=["text/html","application/xhtml+xml","image/svg+xml","application/javascript","text/javascript"]`，工具均 `kind="safe"`，DLP 开启）
- fixture：`scripts/mcp_mime_fixture_server.py` 在 `serverInfo` 图标、工具图标、资源/模板元数据、提示词图标、`resources/read` 内容、工具结果和提示词结果中混入安全类型（`text/markdown` / `text/plain` / `image/png`）与有效内容类型（`text/html` / `image/svg+xml`），并提供 `read_stats` 返回服务器侧按 URI 读取计数
- 完整机器可读结果：`docs/mcp_mime_case.json`

**复现**

```bash
python scripts/mcp_mime_case.py --output docs/mcp_mime_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 位置 | 输入 | 宿主结果 | 审计/规则 |
| --- | --- | --- | --- |
| `InitializeResult.serverInfo.icons` | `image/png` + `image/svg+xml` | 仅保留 `image/png` | — |
| `tools/list` 工具图标 | `image/png` + `image/svg+xml` | 仅保留 `image/png` | — |
| `resources/list` | `text/markdown` 资源 + `text/html` / `image/svg+xml` 资源 | 仅返回 `file:///workspace/safe/notes.md`，其图标仅保留 `image/png` | — |
| `resources/templates/list` | `text/markdown` 模板 + `text/html` 模板 | 仅返回安全模板，图标仅保留 `image/png` | — |
| `prompts/list` | 提示词图标混合 `image/png` / `image/svg+xml` | 提示词保留，图标仅保留 `image/png` | — |
| `read_resource(SAFE_RESOURCE)` | `text/markdown` + `text/plain` 两分块 | 原样通过 | — |
| `read_resource(SPOOF_REQUEST)` | `text/html; charset=utf-8` | `GuardDenied(code="mime_type_blocked", tool="mcp_mime_type")` | `mcp_access_denied`，`kind="mime_type"` |
| `read_resource(MIXED_REQUEST)` | `text/markdown` + 大写 `TEXT/HTML` 混合 | 整次读取 fail-closed 阻断 | 同上 |
| `read_resource(SVG_REQUEST)` | `image/svg+xml` | 阻断 | 同上 |
| `call_tool("safe_tool")` | 文本 + `ResourceLink`(`text/markdown`, 图标 png+svg) | 通过，链接图标仅保留 `image/png` | — |
| `call_tool("html_tool")` | `EmbeddedResource` 内 `text/html; charset=utf-8` | 阻断 | `mcp_access_denied`，`kind="mime_type"` |
| `call_tool("svg_link_tool")` | `ResourceLink` `image/svg+xml` | 阻断 | 同上 |
| `call_tool("svg_image_tool")` | `ImageContent` `image/svg+xml` | 阻断 | 同上 |
| `get_prompt("safe_prompt")` | 文本 + `ResourceLink`(`text/markdown`, 图标 png+svg) | 通过，链接图标仅保留 `image/png` | — |
| `get_prompt("html_prompt")` | `EmbeddedResource` `text/html` | 阻断 | 同上 |
| `get_prompt("svg_prompt")` | `ResourceLink` `image/svg+xml` | 阻断 | 同上 |
| 恢复：再次 `read_resource(SAFE_RESOURCE)` | 安全分块 | 正常返回两分块 | — |
| `read_stats` | 服务器侧读取计数 | 4 次 `resources/read` 均到达服务器（阻断发生在响应到达宿主前） | — |
| 审计汇总 | 输出与审计不含原始 `text/html` / `image/svg+xml` | — | `mcp_access_denied=8`（`denied_servers=["fixture-mime"]`、`denied_kinds=["mime_type"]`、`denied_codes=["mime_type_blocked"]`） |

**行为说明**

- 策略字段 `mcp.blocked_mime_types` 默认 `null` 不启用（保留 1.30.0 及之前行为）；配置为空数组时不阻断任何 MIME。每项必须是 `type/subtype` 形式的精确 MIME 类型，不支持通配符 `*`；解析时去参数（`;` 后忽略）、去空白并转小写、去重排序，例如 `TEXT/HTML; charset=utf-8` 归一化为 `text/html`。畸形/空白/含通配符或缺少 `/` 的条目抛 `PolicyError`。
- 比较时 MIME 基础类型忽略参数与大小写（`text/html; charset=utf-8`、`TEXT/HTML` 均命中 `text/html`）；缺失、空白或非字符串 `mimeType` 不阻断；`structuredContent` 等非 MCP 内容块元数据不按内容 MIME 处理。
- 列表过滤：`list_resources()` / `list_resource_templates()` 移除 `mimeType` 被阻断的条目；所有元数据图标（`serverInfo.icons`、工具、资源、资源模板、提示词及 `ResourceLink.icons`）移除 `mimeType` 被阻断的条目，与 `mcp.allowed_icon_urls` 同时配置时两者同时生效。
- 内容阻断：`read_resource()` 遍历 `contents[*].mimeType`，任一分块被阻断立即抛 `GuardDenied(code="mime_type_blocked", tool="mcp_mime_type")` 并写 `mcp_access_denied`（`kind="mime_type"`），整次读取 fail-closed 不返回部分内容；`call_tool()` / `get_prompt()` 只检查返回内容块（`image`、`audio`、`resource_link` 顶层 `mimeType` 与 `resource` 内 `EmbeddedResource.resource.mimeType`），任一命中同样整次阻断。审计不记录原始 MIME 值。
- 阻断发生在服务器响应到达宿主之后：服务器侧 `read_stats` 显示 4 次读取均到达，防的是把有效内容交给宿主 UI 渲染/执行；需要 I/O 前拦截应使用资源白名单 `mcp.allowed_resources` 或宿主侧权限控制。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该策略只按服务器声明的 `mimeType` 字符串做精确基础类型匹配，不做内容嗅探、不解码/解析正文、不验证文件魔数；服务器可把 HTML 谎报为 `text/plain`，宿主渲染前仍应自行做内容安全策略（CSP、禁用 `innerHTML`、隔离 iframe、不自动加载外部资源）。
- 不覆盖非标准 MCP 扩展字段中的 MIME、非内容块 `structuredContent`、`text/plain` 中伪装成 HTML 的文本或宿主自定义渲染器不使用 MIME 的路径；`serverInfo.websiteUrl` 等普通链接不在该字段范围。
