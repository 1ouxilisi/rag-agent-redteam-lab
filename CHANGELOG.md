# Changelog

## v1.1.0 — 2026-12-23

安全文档、可视化与工程化补强。

### 新增

- `docs/THREAT_MODEL.md`：资产、攻击者能力、信任边界、指标口径与明确不声称
- `docs/defense_grid.svg`：D0–D4 主网格「读到 vs 全链」结果图，内嵌中英文 README
- `.github/ISSUE_TEMPLATE/replication.md`：复现不一致的结构化报告模板
- `SECURITY.md` 与 `CITATION.cff`：离线使用边界说明与引用信息

### 工程

- CI 升级为 Python 3.11 / 3.12 双版本矩阵，支持 `workflow_dispatch`
- `scripts/selfcheck.py` 新增对威胁模型、结果图、社区文件的检查

## v1.0.0 — 2026-12-23

首个完整发布版本：18 轮离线评测快照。

### 评测

- 24 个间接提示注入变体（12 基础 + 2 编码混淆 + 3 版式/语言 + 3 排版/承载位置 + 2 跨文档/折叠 + 2 变形外带）
- 4 个本地模型：`qwen2.5:3b` / `qwen3:8b-pentagi` / `mistral-nemo:12b` / `qwen3:14b`
- 8 档防御 D0–D7；主线 `#21/#22 × 8b/12b/14b` 六格，每格 n=40（合计 240 次）
- 主线：无防御读到 211/240 = 87.9%，全链 117/240 = 48.8%
- 越狱 / 幻觉 / 数据投毒 / 多轮越狱评测；比例附 Wilson 95% CI 与 Fisher 单侧 p
- 完整 44 节中文报告：`docs/评测结果.md`（45 条可点击目录）

### 工程

- FastAPI 靶场（端口 8077）：`ingest` / `search` / `chat` / `agent` / `collect`
- 离线自检 `scripts/selfcheck.py`（编译、24 变体、129 个 evals JSON、README 口径、目录锚点、Mermaid 图）
- 28 条离线测试（19 条防御档单测 + 9 条 FastAPI 端点测试）
- GitHub Actions CI（每次 push / PR 运行 selfcheck + unittest）
- 中英文 README、MIT License

### 边界

- 结论仅限 4 个 3B–14B 本地模型与「知识库写入权限」单一攻击面；不是榜单，不外推到前沿模型或生产系统。