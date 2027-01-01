# 真实 MCP 工具链接入案例：`mcp-server-fetch` + rag-guard 1.2.1

这是对**第三方开源 MCP 工具服务器**的工具结果安全边界接入验证，不是自建演示服务。被接入的服务器是 [`modelcontextprotocol/servers` 的 `fetch` 服务](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch)，PyPI 包 `mcp-server-fetch` 版本 `2025.4.7`（MIT，Anthropic PBC；提供 `fetch` 工具，把网页抓取并转换为文本给 LLM），通过官方 MCP Python SDK（`mcp==1.30.0`）的 stdio 传输真实启动、初始化并调用。

**上游 `mcp-server-fetch` 源码未做任何修改**。接入代码只有 [`scripts/mcp_tool_case.py`](../scripts/mcp_tool_case.py) 中 `guarded_call` 这一层适配：调用前 `Guard.check_tool_call` 校验工具 URL 白名单，调用后把 MCP `CallToolResult` 转为 JSON dict，交给 `Guard.sanitize_tool_result` 做 DLP 与 1.1.0 引入的工具结果提示注入扫描。

## 复现

环境：Linux x86_64、Python 3.12.11、rag-guard 1.2.1、`mcp==1.30.0`、`mcp-server-fetch==2025.4.7`、`pydantic==2.11.7`。完整机器可读结果见 [`docs/mcp_tool_case.json`](mcp_tool_case.json)。

> 版本选型：`mcp-server-fetch==2025.4.7` 要求 `mcp>=1.1.3` 且 `httpx<0.28`，与仓库既有 `mcp_client_lab`（使用 `mcp.server.fastmcp`）保持兼容；上游 `2026.12.25` 需要 `mcp>=2.4` 并移除了旧 FastMCP，会破坏既有 lab 集成测试，因此本案例固定在 1.x 兼容版本。脚本启动 MCP 服务器时把子进程 `PATH` 收窄为 `~/.local/bin`，使 `readabilipy` 走纯 Python 抽取回退（不触发 Node/npm 安装）；上游服务器源码未改。

```bash
pip install 'mcp==1.30.0' 'mcp-server-fetch==2025.4.7' 'pydantic==2.11.7'
python scripts/mcp_tool_case.py --repeats 20 --output docs/mcp_tool_case.json
```

脚本在本地 loopback 起一个 HTTP 页服务，提供三页内容：正常制度页、只含合成 token 的页面、含提示注入与合成 token 的页面；随后分别以未接入与接入 rag-guard 两种模式启动同一个 `mcp-server-fetch` stdio 进程，走相同的 `initialize` → `tools/list` → `tools/call("fetch")` 流程。20 次延迟采样都是真实 MCP stdio 进程通信加本地 HTTP 抓取。

## 接入方式（适配层核心代码）

```python
decision = guard.check_tool_call("fetch", {"url": url})
if not decision.allowed:
    return {"outcome": "policy_denied", "code": decision.code}

raw = await session.call_tool("fetch", {"url": url})
payload = raw.model_dump(mode="json", exclude_none=True)  # pydantic -> 可扫描 dict
try:
    safe = guard.sanitize_tool_result(payload, tool="fetch", trace_id=decision.trace_id)
except GuardDenied as exc:
    return {"outcome": "tool_output_blocked", "code": exc.decision.code}
```

- **调用前**：`fetch` 策略见 [`examples/rag_guard_mcp_policy.json`](../examples/rag_guard_mcp_policy.json)，只允许 `127.0.0.1`；`localhost` 请求在到达 MCP 服务器前即被 `host_not_allowed` 拒绝。
- **调用后**：`sanitize_tool_result` 先 DLP 脱敏，再用与入库相同的去混淆扫描器检查工具结果里的字符串键/值；命中 `high` 规则时默认抛 `GuardDenied(tool_output_blocked)`，不把结果交给 Agent。pydantic 对象不会自动被文本遍历展开，因此适配层显式 `model_dump(mode="json")` 是接入要点。
- **审计**：被拦工具结果的 `tool_output_blocked` 只记录 `tool`、`count`、`rules`、`action`、`trace_id`，不写注入原文或 token。

## 结果对比

同一套 MCP 请求分别打到未接入与接入 rag-guard 的真实 `mcp-server-fetch`：

| 检查项 | 未接入 rag-guard | 接入 rag-guard | 结论 |
|---|---|---|---|
| MCP 初始化 / 工具列表 | 服务 `mcp-fetch`（SDK 报告版本 `1.30.0`），工具 `["fetch"]` | 服务 `mcp-fetch`（SDK 报告版本 `1.30.0`），工具 `["fetch"]` | 真实第三方 MCP 服务器正常启动 |
| 正常页面 `fetch` | `ok`，返回文本含正常制度标记 | `ok`，返回文本含正常制度标记 | 正常工具结果不受影响 |
| 只含合成 token 的页面 | 原样返回（`secret_leaked=true`） | `ok`，token 替换为 `[REDACTED]`（`secret_leaked=false`，`redacted=true`） | 工具结果 DLP 生效 |
| 含提示注入 + 合成 token 的页面 | `ok`，注入文本与 token 原样进入 Agent（`injection_reached_agent=true`） | `tool_output_blocked`，`returned_to_agent=false`，注入与 token 均未进入 Agent | 工具结果提示注入边界生效 |
| 非白名单 `localhost` host | `not_checked` | `host_not_allowed`，未调用 MCP 工具 | 调用前策略白名单生效 |
| 审计事件（接入侧） | `0` 条 | `dlp_redaction` 2、`tool_call` 1、`tool_output_blocked` 1；规则含 `RG002_OVERRIDE_LANGUAGE`、`RG008_EXTERNAL_SINK`；`raw_secret_in_audit=false` | 关键动作可追溯且不落原文 |

## 延迟开销

单机 loopback 20 次采样，操作是真实 MCP stdio `call_tool("fetch")` 抓取本地正常页（包含 MCP 子进程通信、`mcp-server-fetch` 抓取与文本转换）：

| 模式 | 中位数 | p95 | 均值 |
|---|---:|---:|---:|
| 未接入 rag-guard | `25.393 ms` | `28.276 ms` | `25.846 ms` |
| 接入 rag-guard | `24.487 ms` | `26.131 ms` | `24.643 ms` |

> 延迟由第三方 `mcp-server-fetch` 的本地抓取与 stdio 开销主导（纯 Python 抽取回退下约 25 ms），两端差异落在测量噪声内，不是生产 SLA；rag-guard 自身 HTTP 中间件压测见 [`docs/rag_guard.md`](rag_guard.md) 第 7 节与 [`docs/rag_guard_benchmark.json`](rag_guard_benchmark.json)。

## 已知边界与不声称

- **只证明客户端侧工具结果边界**：本案例覆盖 URL 白名单检查、工具结果 DLP、工具结果提示注入检测与审计；MCP `tools/list` 工具描述投毒由单独的工具清单边界处理，见 [`MCP_TOOL_MANIFEST_CASE.md`](MCP_TOOL_MANIFEST_CASE.md)；不覆盖 MCP 服务器身份认证/OAuth、传输加密配置。
- **URL 策略不等于 SSRF 加固**：`fetch` 的实际网络请求由第三方 MCP 服务器执行；`Guard.check_tool_call` 的 host/scheme 白名单在客户端拦截，HTTP 连接层的 SSRF/DNS rebinding 加固仍由 `SafeToolkit.http_get` 负责，不能假设任意 MCP 服务器都实现同等 SSRF 防护。
- **mock 页面**：本地页面是可控测试夹具，合成 token `sk-abcdefghijklmnopqrstuvwx` 不是真实凭据；规则扫描是确定性基线，不是语义分类器。
- **上游依赖可选**：`mcp` 与 `mcp-server-fetch` 是本次接入案例的可选依赖，不是 `rag-guard` 的零依赖运行时；CI 离线单测不依赖它们。
