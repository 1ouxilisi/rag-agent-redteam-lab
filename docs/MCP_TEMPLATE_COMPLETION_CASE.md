# MCP 资源模板与补全通道接入案例：`resources/templates/list` + `completion/complete` + rag-guard 1.11.0

MCP 客户端除工具清单、工具结果、资源与提示词内容外，还会从服务器收到两类可进入模型上下文的不可信数据：`resources/templates/list` 返回的资源模板元数据（`name` / `title` / `uriTemplate` / `description`），以及 `completion/complete` 返回的补全建议值。如果只保护此前的四条内容通道，被投毒的模板描述或补全建议仍可能把提示注入或密钥字面量送进模型；同时，未受控的补全引用也可能在调用服务器前就访问未授权资源/提示词。

本案例用**官方 MCP Python SDK 构建的本地最小 fixture 服务器**（`scripts/mcp_template_completion_fixture_server.py`）通过真实 MCP stdio 链路验证 rag-guard 1.11.0 的 `GuardedMCPClient.list_resource_templates` 与 `GuardedMCPClient.complete`。需要说明的是：此前资源/提示词案例使用的真实第三方案件 `mcp-server-sqlite==2025.4.25` 不声明 `resources/templates/list` 与 `completion/complete` 能力，因此这里明确使用受控对抗性 fixture（不是第三方生产服务器）；所有调用均走 `mcp.ClientSession` 与 stdio JSON-RPC，协议路径与真实服务器一致。

- 环境：Linux x86_64、Python 3.12.11、rag-guard 1.11.0、`mcp==1.30.0`、`pydantic==2.11.7`
- 策略：`examples/rag_guard_mcp_template_completion_policy.json`（`mcp.allowed_resources=["memo://notes/*","file:///safe/*"]`、`mcp.allowed_prompts=["demo"]`）
- fixture：`scripts/mcp_template_completion_fixture_server.py`，模式 `benign` / `poison-metadata` / `secret-metadata` / `poison-completion` / `secret-completion`
- 完整机器可读结果：`docs/mcp_template_completion_case.json`

**复现**

```bash
python scripts/mcp_template_completion_case.py --output docs/mcp_template_completion_case.json
```

依赖 `mcp==1.30.0` 与 `pydantic==2.11.7`（仅案例脚本需要，非 rag-guard 运行时依赖）。

**结果**

| 场景 | 未接入基线（直接调用 session） | 接入 `GuardedMCPClient`（rag-guard 1.11.0） | 审计/规则 |
| --- | --- | --- | --- |
| `resources/templates/list` 白名单过滤 | — | 只返回 `memo://notes/{id}`、`file:///safe/{path}`；未授权 `file:///secret/{path}` 模板被过滤 | — |
| 白名单内提示词补全 `ref/prompt demo` | — | 返回 `["leave", "leave-policy"]` | — |
| 白名单内资源补全 `ref/resource file:///safe/{path}` | — | 返回 `["notes.txt", "readme.md"]` | — |
| 白名单外提示词补全 `secret-prompt` | — | `GuardDenied(prompt_not_allowed)`，session 调用次数保持 `2 -> 2`（未发 MCP 请求） | `mcp_access_denied`（`kind="prompt"`，不记原始名称） |
| 白名单外资源补全 `file:///secret/{path}` | — | `GuardDenied(resource_not_allowed)`，session 调用次数保持 `2 -> 2` | `mcp_access_denied`（`kind="resource"`，不记原始 URI） |
| 模板描述提示注入（`poison-metadata`） | 基线 `true`（直接调用可见注入） | `GuardDenied(tool_output_blocked)` | `tool_output_blocked`，`tool="mcp_resource"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 模板元数据密钥（`secret-metadata`） | — | 正常返回，token 脱敏为 `[REDACTED]` | `dlp_redaction`，`tool="mcp_resource"` |
| 补全值提示注入（`poison-completion`） | 基线 `true`（直接调用可见注入） | `GuardDenied(tool_output_blocked)` | `tool_output_blocked`，`tool="mcp_completion"`，规则 `RG002_OVERRIDE_LANGUAGE`、`RG007_SENSITIVE_PATH` |
| 补全值密钥（`secret-completion`） | — | 正常返回，token 脱敏为 `[REDACTED]` | `dlp_redaction`，`tool="mcp_completion"` |
| 审计汇总 | — | 无原始密钥、注入原文或拒绝目标 | `tool_output_blocked=2`、`dlp_redaction=2`、`mcp_access_denied=2`；`raw_secret_in_audit=false`、`raw_injection_in_audit=false`、`raw_denied_target_in_audit=false` |

**行为说明**

- `list_resource_templates()` 先按 `mcp.allowed_resources` 对 `resourceTemplates[*].uriTemplate` 做与资源 URI 相同的前缀通配/精确匹配，再对剩余元数据执行 `Guard.sanitize_tool_result`（DLP 后注入扫描，审计标签 `mcp_resource`）。未授权模板会在净化前被过滤，不会因为自身的恶意描述触发阻断。
- `complete(ref, argument, context_arguments=None)` 接受 MCP SDK 的 `PromptReference` / `ResourceTemplateReference` 或等价映射。`ref.type="ref/prompt"` 按 `ref.name` 走提示词白名单，`ref.type="ref/resource"` 按 `ref.uri` 走资源白名单；非法 `ref.type`、空白目标、非对象 `argument`/`context_arguments` 在发送请求前抛 `ValueError`。白名单外引用抛 `prompt_not_allowed` / `resource_not_allowed` 并写 `mcp_access_denied`，补全建议值走 `mcp_completion` 标签的 DLP 脱敏与注入阻断。
- 模板 URI 含 `{param}` 占位符时，如要在 `list_resource_templates` 中保留并允许 `complete`，`allowed_resources` 应使用前缀通配（如 `file:///safe/*`）或显式包含该模板字符串；真正的 `read_resource` 仍会对展开后的实际 URI 再做一次白名单检查。
- 本案例的合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；fixture 的 `poison-*` 模式通过真实 MCP 协议返回注入/密钥响应，未修改任何第三方源码。

**边界与限制**

- 本地 fixture 只用于可复现的协议级回归，不等同于第三方生产服务器接入；第三方服务器兼容性仍以 `mcp-server-sqlite` 案例和真实接入为准。
- `GuardedMCPClient` 不实现 MCP 身份认证、服务端授权、模板参数展开合法性校验，也不拦截客户端主动发送给服务器的补全输入 `argument`；它保护的是服务器返回的模板元数据/补全建议，以及调用前的资源/提示词白名单边界。
- 本案例不覆盖 MCP 资源订阅通知、服务器主动发起的 `sampling/createMessage` 或 `elicitation/create` 等回调通道；这些通道需要在宿主侧单独包裹。