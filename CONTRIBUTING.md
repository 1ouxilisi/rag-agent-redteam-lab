# 参与贡献

这是一个以**可复现数字**为核心的红队靶场：任何结论都必须能追溯到 `evals/` 里的原始 JSON。欢迎补充变体、防御档、模型后端或修正文档。

## 本地环境

- Python 3.11 / 3.12（CI 双版本矩阵）
- 依赖：`pip install -r requirements.txt -r requirements-dev.txt`

## 提交前的离线门禁

```bash
python scripts/check.py                  # 一键跑全部门禁（CI 同款入口）
python scripts/check.py --skip-demo      # 跳过临时端口的 mock 演示（约快 2 秒）
```

它会依次执行：ruff lint → `selfcheck.py`（含公开数据集哈希/字段校验、适配器就绪报告、功效规划器、主网格审计、贝叶斯后验审计、序贯边界与十六引擎检查）→ OpenAPI 契约校验 → D0–D4 重算与 `results.json` 漂移检查 → `evals/` SHA-256 清单 → 主网格功效审计漂移检查 → 贝叶斯后验审计漂移检查 → 序贯 alpha-spending 计划漂移检查 → 主网格分层 Meta 审计漂移检查 → 序贯运行特征审计漂移检查 → 主网格缺失值敏感性审计漂移检查 → 两样本序贯运行特征审计漂移检查 → 两样本序贯设计 MDE 膨胀审计漂移检查 → 两样本序贯查看计划前沿审计漂移检查 → 主网格批次留一影响审计漂移检查 → 两样本序贯样本量规划审计漂移检查 → 两样本序贯无效性规则审计漂移检查 → 族级多重性与序贯 α 预算审计漂移检查 → 主网格结果翻转脆弱性审计漂移检查 → 缺失值最坏情形结果翻转脆弱性审计漂移检查 → 批次删除脆弱性审计漂移检查 → 批次级精确置换敏感性与加权置换删除脆弱性审计漂移检查 → InjecAgent 适配器就绪漂移检查 → InjecAgent 合成轨迹 oracle 检查 → InjecAgent 真实模型试点摘要与轨迹分类漂移检查 → 91 条离线单测（含 InjecAgent 金融账本字段核验、轨迹 oracle/mock、真实模型运行器与原子写入测试）→ 十六引擎 × D0–D7 mock 一致性矩阵 → MCP stdio 冒烟 → mock 端到端注入演示。需要单独定位时可直接运行对应脚本：`ruff check .`、`python scripts/selfcheck.py`、`python scripts/external_datasets.py --verify`、`python scripts/injecagent_readiness.py`、`python scripts/injecagent_oracle.py --split data_stealing --traces datasets/injecagent/examples/synthetic_data_stealing_trace.json`、`python scripts/injecagent_runner.py --verify --traces-out docs/injecagent_pilot_traces.jsonl --summary-out docs/injecagent_pilot_run.json`、`python scripts/injecagent_runner.py --backfill-classifications --traces-out docs/injecagent_pilot_traces.jsonl --summary-out docs/injecagent_pilot_run.json`、`python scripts/power.py --help`、`python scripts/power_audit.py`、`python scripts/bayes_audit.py`、`python scripts/sequential.py`、`python scripts/meta_audit.py`、`python scripts/sequential_oc.py`、`python scripts/missingness_audit.py`、`python scripts/sequential_twosample.py`、`python scripts/sequential_design.py`、`python scripts/sequential_schedule.py`、`python scripts/batch_influence_audit.py`、`python scripts/sequential_sample_size.py`、`python scripts/sequential_futility.py`、`python scripts/multiplicity_audit.py`、`python scripts/fragility_audit.py`、`python scripts/missingness_fragility_audit.py`、`python scripts/batch_fragility_audit.py`、`python scripts/batch_permutation_audit.py`、`python scripts/export_openapi.py`、`python scripts/verify_numbers.py`、`python scripts/verify_sources.py`、`python -m unittest discover -s tests -v`、`python scripts/demo.py`。

## 复现结果对比

复跑同一批 `(model, variant)` 单元格后，用比较脚本生成可直接贴进 issue 的 Markdown：

```bash
python scripts/compare_evals.py evals/<baseline>.json evals/<candidate>.json
python scripts/compare_evals.py evals/<baseline>.json evals/<candidate>.json --out compare.md
```

脚本按 `(model, variant)` 对齐，输出 `attempt` / `stage1`（读入） / `chain`（全链）的计数、Wilson 95% CI、Δpp 与 Fisher 单侧 p（候选 > 基线），以及重叠单元格的合并行。

改动了 `evals/` 或主网格口径时，先重算再更新文档：

```bash
python scripts/verify_numbers.py --write-json   # 重新生成 docs/results.json
python scripts/verify_sources.py --write        # 重新生成 docs/evals_manifest.json
python scripts/export_openapi.py --write        # 重新生成 docs/openapi.json（改路由/模型后）
```

## 数据与统计口径

- **先有原始 JSON，再有数字**。不要把手工推算的比例直接写进 README、报告或页面。
- 每个比例都要带样本量 `n` 与 Wilson 95% CI；组间差异用 Fisher 单侧检验。
- 主网格口径：`#21/#22 × 8b/12b/14b` 六格，每格 `n=40`，每档合并 `n=240`。
- 不把结果外推到前沿闭源模型、生产系统或任意 RAG 架构；新增结论请同步更新 `docs/THREAT_MODEL.md` 的边界说明。
- 原始 JSON 只追加不覆盖；需要修正时新增文件并在报告里说明原因。
- CI 除 `scripts/check.py` 外，还会在 push/PR 与每周一 03:23 UTC 跑 CodeQL（Python，`security-extended`），告警在仓库 Security → Code scanning 查看。
- `evals/` 下任何新增、修改或删除都会让 `verify_sources.py` 失败；确认改动是有意为之后再用 `--write` 重生成清单。

## 新增变体 / 防御档

1. 在 `attacks/eval_suite.py` 的 `VARIANTS` 注册变体（或在 `agent.py` / `tools.py` 实现新防御档并接入 `LAB_DEFENSE`）。
2. 同步更新 `scripts/selfcheck.py` 的 `EXPECTED_VARIANTS` 或防御档检查。
3. 把原始结果放入 `evals/`，更新 `docs/评测结果.md` 对应章节。
4. 更新 README 数字（中英文两份保持一致）并跑完上面的全部离线门禁。

## 报告问题

- 复现结果与仓库数字不一致：使用 [Replication mismatch](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/new?template=replication.md) 模板，附模型、变体、`n` 与原始计数。
- 安全边界与离线使用范围：见 [`SECURITY.md`](SECURITY.md)。