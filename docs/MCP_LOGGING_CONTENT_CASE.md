# MCP logging 通知内容块守卫案例：rag-guard 1.42.0

MCP 日志通知 `notifications/message` 的 `params.data` 类型为任意值（`Any`），服务器可在其中放普通文本、`ResourceLink`、`EmbeddedResource`、`ImageContent` 或含凭据的文本型 blob。此前 `guarded_logging_callback` 只对整条参数做 `mcp_log` 的 DLP 脱敏与提示注入扫描，日志 `data` 内的资源 URI、MIME 类型、图标 URL 与内嵌 blob 不经过 MCP 内容边界，可绕过 `mcp.allowed_resources`、`mcp.blocked_mime_types`、`mcp.allowed_icon_urls` 与 `mcp.inspect_blob_resources`。rag-guard 1.42.0 把同一组内容边界复用到日志通知：在 DLP/注入扫描与宿主日志回调之前校验并清洗 `data`，拒绝项静默丢弃日志并写审计，宿主日志回调零触达，MCP 会话保持可用。

本案例使用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_logging_content_fixture_server.py`）通过真实 MCP stdio 链路验证 1.42.0。fixture 是受控的本地夹具，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.42.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_logging_content_policy.json`（`mcp.allowed_resources=["file:///safe/*"]`、`mcp.allowed_icon_urls=["https://icons.example.test/*"]`、`mcp.blocked_mime_types=["text/html","image/svg+xml"]`、`mcp.inspect_blob_resources=true`，工具 `emit_log` 为 `kind="safe"`）
- fixture：`scripts/mcp_logging_content_fixture_server.py` 提供 `emit_log` 工具，按 `mode` 参数调用 `session.send_log_message(level="info", data=<受控值>, logger="fixture")` 发出服务器主动日志通知；宿主以 `guarded_logging_callback(..., server="fixture-logging-content")` 包装日志回调
- 完整机器可读结果：`docs/mcp_logging_content_case.json`

**复现**

```bash
python scripts/mcp_logging_content_case.py --output docs/mcp_logging_content_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求 | 宿主策略判定 | 结果 |
| --- | --- | --- |
| `mode="safe"`：普通文本日志 | 允许 | 到达宿主日志回调，`data="hello safe log"`，工具返回 `logged` |
| `mode="secret"`：日志文本含 `sk-...` | 允许；DLP 脱敏 | 到达宿主日志回调，文本含 `[REDACTED]`、不含原始 secret；审计 `dlp_redaction`、`tool="mcp_log"` |
| `mode="link_icons"`：`ResourceLink` 带两个图标 | 允许；未授权图标被剥离 | 到达宿主日志回调，`icons` 仅保留 `https://icons.example.test/safe.png`，恶意图标被移除 |
| `mode="blob_redacted"`：`application/json` blob 含 `password: hunter2` 与 `note: keep` | 允许；blob 解码后 DLP 脱敏并重编码 | 到达宿主日志回调；blob 解码为 `{"password": "[REDACTED]", "note": "keep"}`，不含 `hunter2` |
| `mode="resource_uri_blocked"`：`EmbeddedResource` URI `file:///private/secret.txt` | 拒绝（`resource_not_allowed`） | 静默丢弃，宿主回调零触达；工具返回 `logged`，会话保持可用 |
| `mode="mime_blocked"`：`image` 块 `mimeType="image/svg+xml"` | 拒绝（`mime_type_blocked`） | 静默丢弃，宿主回调零触达；会话保持可用 |
| `mode="blob_injection_blocked"`：`application/json` blob 含提示注入文本 | 拒绝（`tool_output_blocked`，`tool="mcp_blob_resource"`） | 静默丢弃，宿主回调零触达；会话保持可用 |
| `mode="blob_malformed_blocked"`：`application/json` blob 非法 base64 | 拒绝（`mcp_blob_decode_failed`） | 静默丢弃，宿主回调零触达；会话保持可用 |
| `mode="text_injection_blocked"`：日志文本含提示注入 | 拒绝（`tool_output_blocked`，`tool="mcp_log"`） | 静默丢弃，宿主回调零触达；会话保持可用 |
| 恢复：`mode="recovery"` | 允许 | 到达宿主日志回调，`data="hello recovery log"`；会话仍可用 |
| 审计汇总 | — | `mcp_access_denied=3`（`server="fixture-logging-content"`，`kind="resource"` / `"mime_type"` / `"blob_resource"`，`code="resource_not_allowed"` / `"mime_type_blocked"` / `"mcp_blob_decode_failed"`，`trace_id="mlcc-logging"`）；`tool_output_blocked=2`（`tool="mcp_blob_resource"` 与 `"mcp_log"`）；`dlp_redaction=2`（`tool="mcp_blob_resource"` 与 `"mcp_log"`）；宿主日志回调共 5 次；审计不含原始 URI、MIME、`hunter2`、原始 secret 或注入文本 |

**行为说明**

- 复用现有 `mcp` 策略字段，不新增配置项：先对整个通知参数的 `ResourceLink.icons` 按 `allowed_icon_urls` 与 `blocked_mime_types` 过滤；再对 `data` 检查嵌套 `EmbeddedResource` / `ResourceLink` 的 URI（`allowed_resources`）、内容块 `mimeType`（`blocked_mime_types`）；`inspect_blob_resources=true` 时递归解码文本型 `BlobResourceContents`，按 MIME 结构化脱敏并重新 base64 编码，注入命中 fail-closed；最后对整条参数执行 `mcp_log` 的 DLP 脱敏与提示注入扫描。
- `guarded_logging_callback` 新增可选参数 `server: str = "mcp"`，用于将拒绝审计归属到具体 MCP 服务器；旧调用不传 `server` 时保持兼容，`server` 为空字符串会抛 `ValueError`。
- 任一内容边界拒绝抛出的 `GuardDenied` 在回调包装层被捕获并返回 `None`：日志通知被静默丢弃，不向 MCP 接收循环抛异常；拒绝审计由 `enforce_mcp_access` / `enforce_mcp_mime_type` / `enforce_mcp_blob_decode` / `sanitize_tool_result` 写入，原因固定，不记录原始 URI、MIME、凭据或注入文本。
- 过滤与 blob 洗牌只读取并重建通知参数，不修改原始回调参数对象（如原始 `icons` 列表与 blob 字符串保持不变）。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 日志通知的 `data` 是任意值：当前只对其中可识别的 MCP 内容块（`resource_link` / `resource` / `image` / `audio` 等映射）应用资源、MIME、图标与文本型 blob 检查；不检查普通 `ImageContent` / `AudioContent` 的 base64 载荷本身，也不对非文本型 blob（如压缩包、二进制）解码扫描。
- 绕开 `guarded_logging_callback` 直接把原始日志回调交给 `ClientSession` 不在保护范围；内容边界不替代宿主对日志内容的最小权限、落盘保留与告警策略。
