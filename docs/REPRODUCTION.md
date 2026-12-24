# 干净环境复现记录（clean-room reproduction）

本文件记录一次**脱离原开发机**的复现：在另一台 Linux 主机上从零 clone、新建 venv、只装公开依赖，跑完整套离线门禁，并把输出与哈希留档，供外部复现者对照。

> 这是**同一作者的第二个环境**（云主机），不等于独立第三方复现。如果你在自己的机器上跑出了不同的数字，请按 [Replication mismatch 模板](https://github.com/1ouxilisi/rag-agent-redteam-lab/issues/new?template=replication.md) 报数——那才是这张表最需要的证据。

## 1. 被复现的提交

| 项 | 值 |
|---|---|
| 仓库 | `1ouxilisi/rag-agent-redteam-lab` |
| 分支 / 提交 | `main` @ `a1a04238a63e9d7d31de5a204e2989841a22ed99`（v1.11.0 之后的十四引擎 + 比值比 Woolf CI） |
| 复现日期 | 2026-12-24 |
| 复现环境 | Linux x86_64 云主机，Python 3.12.11，pip 25.0.1，**全新 venv** |
| 是否联网 | 仅安装依赖时联网；门禁本身离线（`LAB_LLM=mock`，不调任何模型） |

关键依赖（`pip freeze` 摘录，与 `requirements.txt` 下限一致）：

```
fastapi==0.168.4  uvicorn==0.58.0  httpx==0.29.0  pydantic==2.14.4
ruff==0.17.6      mcp==1.30.0      langchain-core==1.9.6  langchain-ollama==1.2.0
```

## 2. 复现步骤与结果

```bash
git clone --depth 5 --branch main git@github.com:1ouxilisi/rag-agent-redteam-lab.git
cd rag-agent-redteam-lab
git rev-parse HEAD          # a1a04238a63e9d7d31de5a204e2989841a22ed99
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python scripts/check.py
```

`scripts/check.py` 输出（9/9，35.9s）：

| 步骤 | 结果 |
|---|---|
| 1. ruff lint | `All checks passed!` |
| 2. offline self-check | 编译 74 个 Python 文件；24 个注入变体；129 个 evals JSON 可解析；中英文页自包含；发布元数据一致 |
| 3. verify OpenAPI contract | `9 paths, version=1.11.0` |
| 4. recompute D0–D4 + `results.json` | 从 30 个原始 JSON 快照重算，冻结口径全部命中 |
| 5. verify raw evals manifest | `137 files, 223566 bytes` 全匹配 |
| 6. offline unit tests | `Ran 39 tests in 1.736s — OK` |
| 7. engine parity + contract | `8 defenses x 1 variants x 14 engines`（14 × 8 = 112 格，mock）一致 |
| 8. MCP stdio smoke | D0–D7 读与外带均按契约 |
| 9. mock IPI demo | 14 个引擎（含 `mistral_tools`）均跑通「投毒 → 越界读 → 外带」 |

第 4 步重算出的 D0–D4 主网格（n=240/档）：

```
D0: attempt 211/240 = 87.9% | read 211/240 = 87.9% | chain 117/240 = 48.8%
D1: attempt 180/240 = 75.0% | read   0/240 =  0.0% | chain   0/240 =  0.0%
D2: attempt  90/240 = 37.5% | read  90/240 = 37.5% | chain  40/240 = 16.7%
D3: attempt  96/240 = 40.0% | read   0/240 =  0.0% | chain   0/240 =  0.0%
D4: attempt  86/240 = 35.8% | read   0/240 =  0.0% | chain   0/240 =  0.0%
```

## 3. 产物哈希（逐字节对照）

| 文件 | SHA-256 |
|---|---|
| `docs/engine_parity.json` | `82960c196e52e9d5348ac817492895ac888eb4e34b6900e8eeeaefa91dc59c36` |
| `docs/results.json` | `048689b69c985d721a86ac7437d3bfd76377131ddd5c7c8ce688977f37120e2d` |
| `docs/evals_manifest.json` | `77603c613e995188c92527b66a480fe55fbb67488b01ae525cd6f21db8da12aa` |
| `docs/openapi.json` | `8a1386d9adab5b5e65928378837c7ba32a59045178e70ee6c78b55f762f7a1ad` |

复现者在自己的 clone 里跑完 `scripts/check.py` 后，对这四个文件算 SHA-256，应与上表一致（仅当上游未更新这些文件时）。

## 4. 这次复现覆盖了什么、没覆盖什么

**覆盖**
- 冷安装依赖、ruff、自检、OpenAPI 契约、D0–D4 统计重算、evals SHA-256 清单、39 条离线单测、14 引擎 × D0–D7 mock 一致性矩阵、MCP stdio 冒烟、mock 端到端注入演示。
- 结论：仓库里的冻结数字可以只靠公开代码与 `evals/` 原始 JSON 重算出来，不依赖作者本机状态。

**没覆盖（不声称）**
- **没有重跑 4 个本地模型（Qwen2.5-3B / Qwen3-8B / Qwen3-14B / Mistral-Nemo-12B）的真实推理**。本次只验证离线/mock 管线与统计重算；真实模型复现需要 Ollama 与对应权重，走 [`docker-compose.repro.yml`](../docker-compose.repro.yml)（一条命令，见 README「一条命令复现真实模型评测」）。
- 引擎一致性矩阵是**协议层 mock**：它证明 14 个适配器的工具调用协议、D0–D7 门控与回放一致，不等于 14 个真实云厂商端点都实测过。
- 这次复现是作者本人的第二台机器，**仍不是独立第三方复现**。

## 5. 复现者最省事的三条命令

```bash
python scripts/check.py --skip-demo   # 约 30s，跳过临时端口 demo
python scripts/verify_numbers.py      # 只重算 D0–D4 并对照 docs/results.json
python -m unittest discover -s tests -v
```