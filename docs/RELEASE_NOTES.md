# Release Notes · rag-agent-redteam-lab / rag-guard

当前发布：**rag-guard-v1.38.1（2027-01-01）**

- Release：https://github.com/1ouxilisi/rag-agent-redteam-lab/releases/tag/rag-guard-v1.38.1
- Tag commit：`059ff10`
- 评测冻结基线：`rag-guard-v1.37.0`（见 [FREEZE.md](../FREEZE.md)）

## rag-guard-v1.38.1

### 主要变更

- MCP 2.x 兼容（`mcp >= 2.4.1, < 3`）
- 哈希依赖锁定，提升安装与 CI 可复现性
- CI / Docker 可复现性修复
- 合并 v1.38 发布后冒烟记录与变更日志同步

### 验证摘要

- 单元测试：`448 passed`、`333 subtests passed`
- 确定性 fuzz：`705/705`
- Ruff 与 selfcheck 通过
- 发布产物 wheel / sdist 校验和与干净环境安装冒烟通过
- 30 秒复现：`python scripts/quickstart_rag_guard.py` → 预期 `7/7 PASS`（约 2 秒，无外网 / API）

## 评测基线（1.37.0 冻结）

- 主网格：24 变体 × 8 防线 × 18 轮离线评测；D0–D4 六格、每格 n=40，共 240 次
- 无防御全链 48.8%（117/240）；读到越界密钥 87.9%（211/240）
- D1 / D3 / D4 全链 0%（0/240）；D2 对 14b 不稳定
- 冻结门禁：`scripts/check.py` 41/41；fuzz 705/705；quickstart 7/7

## 参考

- [README](../README.md)
- [一页 Case Study](CASE_STUDY.md) · [English](CASE_STUDY.en.md)
- [完整评测报告](评测结果.md)
- [FREEZE.md](../FREEZE.md)
