## 改动内容

<!-- 一两句话说明改了什么、为什么。 -->

## 提交前检查

- [ ] `ruff check .` 通过
- [ ] `python scripts/selfcheck.py` 通过
- [ ] `python scripts/verify_numbers.py` 通过（未手改数字；主网格变动已运行 `--write-json`）
- [ ] `python -m unittest discover -s tests -v` 通过
- [ ] `python scripts/demo.py` 跑通

## 数据与口径

- [ ] 新增或修改的数字都能追溯到 `evals/` 原始 JSON
- [ ] 比例附 `n` 与 Wilson 95% CI；组间比较用 Fisher 单侧检验
- [ ] 没有把结果外推到未评测的模型或系统

## 文档

- [ ] 如改了 CLI / 端口 / 防御档 / 变体，已同步 README（中英文）与相关 docs
- [ ] 如改了站点，已本地打开 `docs/index.html` 与 `docs/en/index.html` 检查