# MCP sampling 消息内嵌内容块守卫案例：rag-guard 1.41.0

MCP `sampling/createMessage` 的 `messages` 由不可信服务器构造。除普通文本外，`SamplingMessage.content` 可以是内容块列表，`ToolResultContent.content` 还可嵌套 `EmbeddedResource`、`ResourceLink`、`ImageContent` 等块。此前 rag-guard 只对工具结果、资源和 prompt 结果应用资源 URI 白名单、MIME 黑名单、图标过滤与 blob 解码检查，采样消息内的嵌套块可绕过这些边界。rag-guard 1.41.0 把同一组策略复用到 sampling 消息：在宿主回调前拒绝越界 URI 与被阻断 MIME，过滤 `ResourceLink` 与 sampling `tools` 的未授权图标，并在 `inspect_blob_resources=true` 时解码文本型内嵌 blob 做 DLP 脱敏与注入扫描。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_sampling_content_fixture_server.py`）通过真实 MCP stdio 链路验证 1.41.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.41.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_sampling_content_policy.json`（`mcp.allowed_resources=["file:///safe/*"]`、`mcp.allowed_icon_urls=["https://icons.example.test/*"]`、`mcp.blocked_mime_types=["text/html","image/svg+xml"]`、`mcp.inspect_blob_resources=true`，工具 `sample` 为 `kind="safe"`）
- fixture：`scripts/mcp_sampling_content_fixture_server.py` 提供 `sample` 工具，按 `mode` 参数向宿主发送 `sampling/createMessage`（普通文本，或符合 SEP-1577 的 `tool_use` → `tool_result` 消息结构，在 `tool_result.content` 中放入受控内容块）；宿主以 `guarded_sampling_callback(..., server="fixture-sampling-content")` 包装采样回调
- 完整机器可读结果：`docs/mcp_sampling_content_case.json`

**复现**

```bash
python scripts/mcp_sampling_content_case.py --output docs/mcp_sampling_content_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `mode="text"`：普通文本消息 | 允许 | 到达宿主回调，返回 `sampling_ok:normal sampling reply` |
| `mode="allowed_content"`：`tool_result` 嵌套 `file:///safe/note.md` 与带两个图标的 `file:///safe/link.md` | 允许；越界图标被剥离 | 到达宿主回调；回调收到的 `resource_link.icons` 仅保留 `https://icons.example.test/safe.png`，恶意图标被移除 |
| `mode="resource_uri_blocked"`：嵌套 `file:///private/secret.txt` | 拒绝（`resource_not_allowed`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `mode="mime_blocked"`：嵌套 `image/svg+xml` 图片块 | 拒绝（`mime_type_blocked`） | 未到达宿主回调，服务器收到 JSON-RPC 错误 `-32602` |
| `mode="blob_redacted"`：`application/json` blob 含 `password: hunter2` | 允许；blob 解码后 DLP 脱敏并重编码 | 到达宿主回调；回调收到的 blob 解码为 `{"password": "[REDACTED]", "note": "keep"}`，不含 `hunter2` |
| `mode="blob_injection_blocked"`：`application/json` blob 含提示注入文本 | 拒绝（`tool_output_blocked`） | 未到达宿主回调；审计 `tool="mcp_blob_resource"` |
| 恢复：`mode="recovery"` | 允许 | 到达宿主回调并返回正常结果；会话保持可用 |
| 审计汇总 | — | `mcp_access_denied=2`（`server="fixture-sampling-content"`，`kind="resource"` / `"mime_type"`，`code="resource_not_allowed"` / `"mime_type_blocked"`，`trace_id="mscc-sampling"`）；`tool_output_blocked=1`；回调共 4 次；审计不含原始 URI、MIME、`hunter2` 或注入文本 |

**行为说明**

- 复用现有 `mcp` 策略字段，不新增配置项：`allowed_resources` 检查 sampling 消息内所有 `EmbeddedResource.resource.uri` 与 `ResourceLink.uri`；`blocked_mime_types` 检查嵌套 `image` / `audio` / `resource_link` 的 `mimeType` 及 `resource.resource.mimeType`；`allowed_icon_urls` 与 `blocked_mime_types` 过滤 `ResourceLink.icons` 和 sampling `tools[*].icons`；`inspect_blob_resources=true` 时递归解码消息内文本型 `BlobResourceContents`，按 MIME 选择 JSON/CSV/TSV/YAML/表单脱敏后重编码，并在注入命中时 fail-closed。
- 以上检查发生在 `Guard.enforce_mcp_sampling()` 的 sampling 策略校验之后、通用 `mcp_sampling` DLP/注入扫描与宿主回调之前；任一拒绝抛 `GuardDenied`，服务器收到 JSON-RPC 错误，回调零触达。检查只读取并重建消息与工具元数据，不修改原始请求对象。
- 拒绝审计沿用 `mcp_access_denied`（`kind="resource"` / `"mime_type"` / `"blob_resource"`）与 `tool_output_blocked`，原因固定，不记录原始 URI、MIME 类型、凭据或注入文本。
- 官方 MCP SDK 1.30 的 `SamplingMessage.content` 顶层 union 不含 `EmbeddedResource` / `ResourceLink`，本案例按 SEP-1577 把它放进 `ToolResultContent.content` 的嵌套 `ContentBlock` 列表中验证；无论是顶层还是嵌套，守卫均递归处理。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 图标过滤只处理 `ResourceLink.icons` 与 sampling `tools[*].icons`；不检查 sampling 消息中普通图片/音频的 base64 内容本身是否携带隐写或恶意载荷，也不对非文本型 blob（如二进制压缩包）解码扫描。
- 绕开 `guarded_sampling_callback` 直接使用原始 `ClientSession` 回调不在保护范围；内容边界不替代宿主对采样内容的最小权限、配额与模型输出安全策略。
