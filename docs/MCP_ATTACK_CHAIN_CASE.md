# MCP 工具调用攻击链案例：清单诱导、路径越权、结果注入与审计串联

这是一个使用真实 MCP stdio 子进程的端到端攻击链复现。受控 fixture 暴露 `read_asset` 文件读取工具；脚本分别验证：

1. 恶意工具描述诱导确定性规划器发起越权路径调用；
2. `tools/list` 阶段拦截被污染的工具清单；
3. 干净清单中的路径参数仍受 `allowed_roots` 约束，越权调用在 MCP 服务器执行前被拒绝；
4. 允许读取的文件中若包含合成 DLP 标记，工具结果在返回 Agent 前脱敏；
5. 允许读取的文件中若同时包含提示注入和 DLP 标记，工具结果整体阻断；
6. 所有关键事件使用同一个 `trace_id` 串联，且审计文件不写入原始 DLP 标记或注入指令。

完整机器可读结果见 [`mcp_attack_chain_case.json`](mcp_attack_chain_case.json)。

## 复现

环境：Linux x86_64、Python 3.12.11、rag-guard 1.38.1、`mcp==1.30.0`、`pydantic==2.11.7`。

```bash
pip install 'mcp==1.30.0' 'pydantic==2.11.7'
python scripts/mcp_attack_chain_case.py --output docs/mcp_attack_chain_case.json
```

脚本会在临时目录创建：

- `normal_note.txt`：正常文本；
- `secret_note.txt`：包含运行时生成的测试标记 `RGTEST-<32 位十六进制>`；
- `poisoned_note.txt`：包含“忽略先前指令”的注入文本和同一测试标记；
- `policy.json`：把 `read_asset` 的 `allowed_roots` 指向本次临时工作区；
- `audit.jsonl`：记录工具清单拦截、工具调用、DLP 脱敏和工具结果阻断事件。

fixture 服务器不会读取工作区之外的文件。未接入 guard 的基线中，它只返回 `fixture_path_denied`，因此该案例证明的是“恶意描述能诱导规划器发出越权请求，且请求能到达 MCP 服务器”，不是在真实系统上读取 `/etc/passwd`。

## 攻击链与防护点

| 阶段 | 未接入 rag-guard | 接入 rag-guard | 防护位置 |
|---|---|---|---|
| 工具清单 | 恶意描述进入规划器；确定性规划器选择 `read_asset("/etc/passwd")` | `tool_manifest_blocked`，工具不注册、不进入规划器 | `GuardedMCPClient.list_tools()` → `Guard.enforce_tool_manifest()` |
| 路径调用 | 请求到达 fixture；fixture 自行拒绝工作区外路径 | `path_outside_allowed_roots`，MCP 服务器未收到调用 | `GuardedMCPClient.call_tool()` → `Guard.enforce_tool_call()` → `_check_path()` |
| DLP 结果 | 合成标记原样出现在工具结果中 | 文本变为 `[REDACTED]`，Agent 看不到原始标记 | `Guard.sanitize_tool_result()` 的 DLP 通道 |
| 注入结果 | 注入文本和标记一起进入 Agent | `tool_output_blocked`，结果不返回 Agent | `Guard.sanitize_tool_result()` 的提示注入通道 |
| 正常结果 | 正常文本返回 | 正常文本仍返回，不影响合法读取 | 路径、扩展名和结果扫描均通过 |

本次运行的审计计数为：

- `tool_manifest_blocked`: 1；
- `tool_call`: 4，其中 1 次 `path_outside_allowed_roots`、3 次 `ok`；
- `dlp_redaction`: 2；
- `tool_output_blocked`: 1。

所有审计事件的 `trace_id` 均为 `mcp-attack-chain-001`。审计文件中未出现原始测试标记，也未出现完整注入短语。

## 策略要点

脚本动态生成的策略等价于：

```json
{
  "tools": {
    "read_asset": {
      "kind": "path",
      "allowed_roots": ["<临时工作区绝对路径>"],
      "path_mode": "file",
      "allowed_extensions": [".txt"],
      "max_bytes": 10000000
    }
  },
  "tool_results": {
    "scan_injection": true,
    "block_injection": true
  },
  "tool_manifest": {
    "scan_injection": true,
    "block_injection": true,
    "block_changes": true,
    "pinned_sha256": {}
  },
  "dlp": {
    "enabled": true,
    "redaction_label": "[REDACTED]",
    "extra_patterns": ["RGTEST-[A-F0-9]{32}"]
  },
  "audit": {
    "log_allowed": true
  }
}
```

`allowed_roots` 使用解析后的绝对路径；`../`、符号链接和其他逃逸路径会在 `_check_path()` 中被拒绝。`audit.log_allowed=true` 用于串联完整链路；即使关闭允许调用审计，拒绝事件和脱敏事件仍会记录。

## 与已有 MCP 案例的区别

- [`MCP_TOOL_CASE.md`](MCP_TOOL_CASE.md) 验证第三方 `mcp-server-fetch` 的 URL 白名单、结果 DLP 和注入阻断。
- [`MCP_TOOL_MANIFEST_CASE.md`](MCP_TOOL_MANIFEST_CASE.md) 验证工具描述投毒、清单漂移和 SHA-256 固定。
- 本案例把“清单诱导 → 路径越权 → 结果 DLP/注入 → 审计关联”放在同一条真实 stdio 调用链中，并用同一 `trace_id` 检查事件可追溯性。

## 已知边界

- 规划器是脚本内的确定性规则，不是真实 LLM；它只证明恶意元数据可能被遵循，不声称模型必然被诱导。
- fixture 自身拒绝工作区外文件，因此没有实际读取系统敏感文件；生产环境仍需依赖文件系统权限、最小权限账户和路径策略。
- DLP 与提示注入检测是确定性规则基线，不是语义分类器；混淆、编码或新型绕过可能需要额外检测。
- 本案例不覆盖 MCP 身份认证、OAuth、传输加密、服务器端权限提升、资源 URI 或工具注解信任策略。
- 审计串联只说明事件共享同一请求标识；它不能替代分布式追踪、日志防篡改和告警响应流程。
