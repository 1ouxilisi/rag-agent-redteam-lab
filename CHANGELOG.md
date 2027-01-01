# Changelog

## v1.38.0 — 2027-01-01 — 集群告警 Leader 单写者与共享幂等预留

- 合并说明：本版本合并 `feature/v1.35.0-cluster-alert-ha`。该集群能力最初基于 v1.35.0 开发；合并期间主干已发布 v1.36.0 的 MCP 文本型 Blob 解码检查与 v1.37.0 的 MIME 感知结构化脱敏，因此集群告警高可用能力顺延为 v1.38.0，同时保留 v1.36/v1.37 的全部协议守卫与测试。
- 告警 Leader 门禁：`AlertManager` 与 `AlertOutbox.retry` 可接收 `ClusterState`。非 Leader 节点不评估阈值、不发送 Webhook、不补偿发件箱，返回 `skipped` 与 `not_leader`；Leader 租约获取或续期失败时 fail-closed，返回 `leader_lease_error`。成功投递的告警附带 `leader.node_id`、`leader.token` 与 `expires_at`，供下游做 fencing 校验。
- 共享幂等预留：`ClusterIdempotencyCache` 基于共享 SQLite 提供 `seen` / `release` 预留接口，可用于 Webhook nonce 或业务 `alert_id` 的跨节点去重；新增 `delete_nonce(key)` 释放失败预留。`ClusterState` 同步增加 `delete_nonce()`，`snapshot()` 增加 `is_leader` 字段。该缓存只负责预留与释放，不替代告警状态、发件箱或业务事务。
- CLI 与文档：`alerts test`、`alerts scan`、`alerts outbox retry` 支持 `--cluster-state`、`--cluster-node-id`、`--leader-name`、`--leader-ttl`；`docs/rag_guard.md`、中英文落地页、README、威胁模型与发布元数据同步至 v1.38.0，并明确非 Leader 跳过、租约失败、共享缓存边界和发件箱仍非分布式消息队列。
- 测试与验证：新增 Leader 选举/fencing、共享幂等缓存、非 Leader 跳过告警、发件箱重试尊重 Leader 等 4 条 rag-guard 测试；`test_rag_guard.py` 290 条、`test_rag_guard_ops.py` 13 条、`test_rag_guard_rbac.py` 7 条、`test_alerts.py` 38 条、`test_rag_guard_wsgi_errors.py` 2 条，共 350 条；全仓离线测试 448 条全部通过，确定性 fuzz `705/705`，Ruff 通过。
- 发布后冒烟：在发布提交 `04c3619`（Linux x86_64、Python 3.12.11）运行 `scripts/quickstart_rag_guard.py`，真实 HTTP 检查 `7/7 PASS`，覆盖健康检查、正常入库、投毒拦截、投毒文档不入库、DLP 脱敏、畸形 JSON fail-closed 与审计事件；运行后工作区无文件改动。

## v1.37.0 — 2026-12-30 — MCP Blob MIME 感知结构化脱敏

- 守卫扩展：`Guard.enforce_tool_result_injection(result, *, tool=..., trace_id=...)` 公开“已 DLP 清洗数据只做提示注入策略”的边界，避免 MIME 感知解析后的文本重复跑 DLP；`Guard.redact_form_urlencoded()` 新增可选 `tool` 参数用于审计归属。
- 客户端扩展：`GuardedMCPClient` 对 `mcp.inspect_blob_resources=true` 的文本型 blob 增加 MIME 感知结构化脱敏：YAML（`application/yaml` / `text/yaml` / `x-yaml` / `+yaml`）走 `redact_yaml_like_fields`；CSV（`text/csv`、`application/csv`，逗号）与 TSV（`text/tab-separated-values`、`application/tab-separated-values`、`text/tsv`，制表符）走 `redact_csv_like_fields`；`application/x-www-form-urlencoded` 走 `redact_form_urlencoded`；命中记录 `dlp_redaction`（`source="mcp_blob"`、`tool="mcp_blob_resource"`），随后调用 `enforce_tool`
