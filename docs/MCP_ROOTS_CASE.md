# MCP 服务端根目录回调接入案例：`roots/list` + rag-guard 1.16.0

MCP 服务器可以通过 `roots/list` 向宿主反向请求客户端可访问的本地根目录：宿主注册的 `list_roots_callback` 返回一组 `Root(uri, name)`，服务器据此得知客户端暴露的工作区、凭据目录或文件系统根路径。如果宿主直接把原始回调注册给 `ClientSession`，不可信服务器不仅能枚举宿主的本地根目录，还可能通过请求 `_meta` 注入提示词，或借 `name`/`uri` 把密钥、提示注入原样带回模型上下文。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_roots_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.16.0 的 `guarded_roots_callback`。fixture 是受控对抗性服务器，不是第三方生产服务器；所有请求/响应均走 `mcp.ClientSession` 与 stdio JSON-RPC。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.16.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_roots_policy.json`（`probe_roots` / `probe_roots_meta` 为 `kind="safe"` 工具，`tool_results` 开启注入扫描与阻断，`mcp.allowed_roots=["file:///workspace/*"]`，DLP 开启）
- fixture：`scripts/mcp_roots_fixture_server.py`，提供 `probe_roots`（服务端发起 `roots/list`）与 `probe_roots_meta`（携带 `_meta.note` 再发起 `roots/list`）两个工具
- 完整机器可读结果：`docs/mcp_roots_case.json`

**复现**

```bash
python scripts/mcp_roots_case.py --output docs/mcp_roots_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 行为 | 审计/规则 |
| --- | --- | --- |
| 正常 `roots/list` 探测 | 宿主回调返回 3 个根（允许的 `file:///workspace/project`、不允许的 `file:///private/secrets`、不允许的 `file:///other/private`），`allowed_roots` 过滤后只有 `file:///workspace/project` 到达服务器；被拒根的 `name` 未出现 | — |
| 请求 `_meta.note` 含合成密钥（入站） | 宿主回调看到的 `note` 中 token 替换为 `[REDACTED]`，原始 token 未进入回调；服务器侧结果不含 token | `dlp_redaction`，`tool="mcp_roots_request"` |
| 请求 `_meta.note` 含提示注入（入站） | `GuardDenied(tool_output_blocked)`，宿主回调调用次数不增加；服务器收到 `McpError`，后续会话恢复 | `tool_output_blocked`，`tool="mcp_roots_request"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 回调返回的根 `uri`/`name` 含合成密钥（出站） | 服务器侧收到 `roots_ok:...file:///workspace/keys/[REDACTED]...name "token [REDACTED]"`，原始 token 未发回服务器，agent 侧结果不含 token | `dlp_redaction`，`tool="mcp_roots"` |
| 回调返回的根 `name` 含提示注入（出站） | `GuardDenied(tool_output_blocked)`，网关在响应发出前阻断；服务器收到 `McpError`，后续会话恢复 | `tool_output_blocked`，`tool="mcp_roots"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 阻断后恢复 | 后续 `probe_roots` 仍只返回允许根，MCP 会话保持可用 | — |
| 审计汇总 | 无原始密钥、注入原文或 roots 载荷内容 | `tool_output_blocked=2`、`dlp_redaction=2`；`blocked_tools=["mcp_roots","mcp_roots_request"]`、`dlp_tools` 同；`raw_secret_in_audit=false`、`raw_injection_in_audit=false` |

**行为说明**

- 宿主注册方式：

```python
session = ClientSession(
    read_stream,
    write_stream,
    list_roots_callback=guarded_roots_callback(handle_roots, guard),
)
```

- `guarded_roots_callback(callback, guard, *, trace_id=None)`：入站 `roots/list` 请求携带的 `context.meta`（请求 `_meta`）先以静态标签 `mcp_roots_request` 走 `Guard.sanitize_tool_result`（DLP 脱敏后提示注入扫描）；命中 DLP 时用脱敏后的 `meta` 重建请求上下文再交给内层回调，重建失败采用 fail-closed（抛 `RuntimeError`，绝不把未脱敏的 `meta` 交给回调）。内层回调返回的 `ListRootsResult` 先按 `mcp.allowed_roots` 过滤（仅保留 `uri` 为字符串且通过匹配的 `Root`，匹配规则为 scheme 大小写不敏感 + 尾部 `*` 前缀通配；`allowed_roots` 为空数组时返回空 `roots`），再以 `mcp_roots` 标签走同一套 DLP/注入边界后以 pydantic 模型重建送回服务器。
- 入站注入在宿主 roots 回调前抛 `GuardDenied`（MCP 会话向服务器回传 JSON-RPC 错误且保持可用）；出站注入在响应发出前抛 `GuardDenied`。`trace_id` 可由宿主传入串联审计。
- 官方 MCP SDK 的 `Root.uri` 校验要求 `file://` scheme；`mcp.allowed_roots` 与 `mcp.allowed_resources` / `mcp.allowed_prompts` 相互独立，前者只控制 roots 出站暴露范围，不改变资源/提示词白名单。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 通过真实 MCP 协议发起 `roots/list` 请求，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入。
- 回调守卫只保护 `roots/list` 的 `_meta` 入站与根列表出站边界，不替代宿主对根目录清单本身的配置、操作系统文件权限、MCP 身份认证/授权；`notifications/roots/list_changed` 通知由服务器主动推送根变化，不属于本回调守卫覆盖范围，其载荷可由 1.18.0 的 `guarded_message_handler`（见 [`MCP_NOTIFICATION_CASE.md`](MCP_NOTIFICATION_CASE.md)）按通用通知边界处理。
- `allowed_roots` 采用 URI 字符串匹配（精确或尾部 `*` 前缀），不做路径规范化（如 `..`、符号链接、URL 编码）解析；宿主应使用规范化后的根 URI 配置白名单。
- 出站注入阻断会把包含提示注入文本的根条目整条响应转为 JSON-RPC 错误；如果业务需要暴露含安全研究文本的根名称，应按 `tool_results.scan_injection` 或 `disabled_rules` 调整策略并评估风险。