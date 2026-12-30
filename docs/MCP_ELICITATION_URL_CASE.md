# MCP URL 模式 elicitation 站点白名单案例：`allowed_elicitation_urls` + rag-guard 1.28.0

MCP 服务器可通过 URL 模式 `elicitation/create` 请求宿主引导用户打开一个外部链接（`params.mode="url"`、`params.url`）。`guarded_elicitation_callback`（1.15.0）会脱敏 `message`/`url` 中的密钥并阻断注入，但 URL 的业务去向完全由服务器控制：恶意服务器可让宿主在 UI 中展示并引导用户点击钓鱼域名或内网地址。rag-guard 1.28.0 新增可选策略 `mcp.allowed_elicitation_urls`，在入站 URL 模式 elicit 请求到达宿主回调前按 URI 精确/尾部 `*` 前缀规则校验站点白名单。

本案例复用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_elicitation_fixture_server.py`）通过真实 MCP stdio 链路验证 1.28.0。fixture 是受控对抗性服务器，不是第三方生产服务器。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.28.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_elicitation_url_policy.json`（`mcp.allowed_elicitation_urls=["https://auth.example.test/*"]`，`elicit_form` / `elicit_url` 为 `kind="safe"` 工具，DLP 开启）
- fixture：`scripts/mcp_elicitation_fixture_server.py` 的 `elicit_url` 工具向客户端发起 `elicitation/create` URL 模式请求
- 完整机器可读结果：`docs/mcp_elicitation_url_case.json`

**复现**

```bash
python scripts/mcp_elicitation_url_case.py --output docs/mcp_elicitation_url_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 服务器请求的 URL | 宿主回调 | 服务器结果 | 审计/规则 |
| --- | --- | --- | --- |
| 允许 `https://auth.example.test/consent?state=ok` | 收到重建后的参数，`url` 原值保留 | `elicitation_ok:accept` | — |
| 越界 `https://evil.example.test/consent` | 未调用 | JSON-RPC 错误（`elicitation_error:McpError`） | `mcp_access_denied`，`kind="elicitation_url"`、`code="elicitation_url_not_allowed"`、`server="fixture-elicit-url"`，不落原始 URL |
| 越界且路径含合成密钥 `https://evil.example.test/sk-…` | 未调用 | JSON-RPC 错误，agent 未看到密钥 | `mcp_access_denied`，无原始密钥/URL |
| 允许但含合成密钥 `https://auth.example.test/consent?token=sk-…` | 收到脱敏后参数，`url` 中 token 替换为 `[REDACTED]` | `elicitation_ok:accept`，agent 未看到密钥 | `dlp_redaction`，`tool="mcp_elicitation"` |
| 拒绝后恢复：再次允许 URL | 正常送达原值 | `elicitation_ok:accept` | — |
| 审计汇总 | 无原始密钥，也未出现 `evil.example.test` | — | `mcp_access_denied=2`、`dlp_redaction=1`；`denied_servers=["fixture-elicit-url"]`、`denied_kinds=["elicitation_url"]`、`denied_codes=["elicitation_url_not_allowed"]`、`dlp_tools=["mcp_elicitation"]` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    elicitation_callback=guarded_elicitation_callback(
        handle_elicitation, guard, server="fixture-elicit-url"
    ),
)
```

- `guarded_elicitation_callback(callback, guard, *, trace_id=None, server="mcp")`：若策略配置了 `mcp.allowed_elicitation_urls` 且入站参数 `mode == "url"`，先对原始 `url` 调用 `Guard.enforce_mcp_access("elicitation_url", url, server=server, trace_id=trace_id)`。越界时抛 `GuardDenied`（`code="elicitation_url_not_allowed"`、`tool="mcp_elicitation_url"`），回调不执行，MCP 会话向服务器回 JSON-RPC 错误并保持可用；缺失/空白/非字符串 `url` 的 URL 模式请求同样失败关闭，记录 `mcp_access_denied`（固定安全 `reason="MCP URL elicitation has no usable url"`）。允许的请求继续走 `mcp_elicitation` 的 DLP 脱敏与注入阻断。
- 白名单字段 `mcp.allowed_elicitation_urls` 默认 `null` 不启用（保留 1.15.0 行为）；配置为空数组时拒绝所有 URL 模式 elicit 请求；每项必须是含 `://` 的 URI，允许单个尾部 `*` 前缀通配，scheme 比较忽略大小写，不做路径规范化（`..`、URL 编码、重定向等需宿主自行处理）。表单模式（`mode="form"`）请求不受该白名单影响。
- `server` 为可选关键字参数（默认 `"mcp"`，必须是非空字符串），建议与 `GuardedMCPClient(..., server=...)` 使用同一接入名，便于审计关联。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发起 URL 模式 elicit 请求，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 该白名单只校验服务器请求中声明的 `url` 字符串，不验证目标站点是否可信、是否可达、是否发生重定向或最终打开页面内容；宿主仍应要求用户确认再打开链接，并使用浏览器/操作系统安全策略隔离。
- 拒绝 URL 请求时不会把请求展示给宿主回调；服务器会收到 JSON-RPC 错误且 MCP 会话保持可用。若宿主希望在 UI 中显示“已拒绝的请求”而非直接拒绝，需要自行捕获并评估风险。
