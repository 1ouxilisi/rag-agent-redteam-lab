# Changelog

## Unreleased

- 新增模型标签块影响与精确标签删除脆弱性审计 `scripts/tag_fragility_audit.py` 与机读报告 `docs/tag_fragility_audit.json`（`eval-tag-fragility/v1`，`source_sha256` 锚定 `docs/results.json`）：每档 6 批按模型标签 8b/12b/14b 分成 3 个均衡块（每块每臂 2 份源快照、80 次），分别做对称留一标签（两臂同删一标签，余 160 次/臂，36 场景）、单标签切片（两臂只留同一标签，80 次/臂，36 场景）和精确标签块删除脆弱性（把 3 个标签块当不可分单位，每比较枚举 7×7=49 对非空剩余子集，每臂最多删 2 块、合计最多 4 块），在 α=0.05 与 Bonferroni α/12=0.004166666667 下重算单侧 Fisher（D0>tier）。留一标签：35/36 仍显著且方向保持，唯一例外 D1 attempt 删 8b 后余 131/160 vs 137/160（Δ=+3.75 pp，方向反转）、p=0.8556183905；删 12b p=6.899364943e-13、删 14b p=8.197415386e-05，其余 11 组三个删法均显著。单标签切片：31/36 方向保持、30/36 显著（两阈值相同）；6 个未过场景为 D1 attempt 仅 12b（Δ=+7.5 pp，p=0.8813705427）与仅 14b（80/80 vs 80/80，p=1）、D2 attempt/read 与 D3 attempt 仅 14b（p=1）、D4 attempt 仅 14b（80/80 vs 79/80，Δ=−1.25 pp，p=0.5）；三个 read 与三个 chain 任意单标签下仍显著（read 最小 p=1.086423633e-47，D1 chain 最弱仅 12b p=0.0007240355）。标签块删除：两阈值均 6/12 可达、6/12 不可达（三个 read 与三个 chain 全部 49 对下既不失去显著也不失方向；read 方向保持最大 p=2.478892088e-21，chain 最大 p=0.0007240355）；可达组最小删 1 块（D1 attempt，3 个极小解，代表删 D0 14b 块后余 131/160 vs 180/240，Δ=−6.875 pp，p=0.06631436755；单臂 1/1），最大 3 块（D2 attempt/read、D3 attempt、D4 attempt）、中位 3；Bonferroni 代表解更贴阈值（D2 attempt/read 删 D0 8b+14b、tier 8b 后余 51/80 vs 81/160，p=0.03635738669，2 个极小解；D4 attempt 删 D0 8b+14b、tier 12b 后余 51/80 vs 79/160，p=0.02406000929，3 个极小解）。方向失效 6/12 可达，最小 2 块（D1 attempt 删 D0 14b + tier 8b 后余 131/160 vs 137/160，p=0.8556183905，4 个极小解；D2 attempt/read、D2 chain、D3 attempt、D4 attempt 也均 2 块）；结论失效最小 1 块、中位 2 块，仅 D1 attempt 在删 1 个标签块时即失效，其余 11 组至少承受 1 块删除；全部方向保持子集最大 p=0.5（D2 chain 与 D4 attempt）。模型标签是规模标签、不是随机模型抽样，仅 3 块导致分辨率有限；非显著切片/删除不证明效应消失，不替代 pooled Fisher、批次删除、批次留一或批次置换审计，也不新增模型调用。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 23 步（总 30 步），离线单测 71 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 新增批次级精确置换敏感性与加权置换删除脆弱性审计 `scripts/batch_permutation_audit.py` 与机读报告 `docs/batch_permutation_audit.json`（`eval-batch-permutation/v1`，`source_sha256` 锚定 `docs/results.json`）：把推断单元从单个 trial 改为整批源快照。每个 D0 vs D1–D4 指标比较有 6+6 批，精确枚举 `C(12,6)=924` 种批标签分配，对三种预设定单侧统计量（D0>tier）计算置换 p：n 加权成功率差、6 批等权平均成功率差、批成功率 Wilcoxon 秩和（倍化中位秩处理并列）。另在模型标签 8b/12b/14b 内做分层置换（每层每臂 2 批，`6^3=216` 种分配；最小可达 p=1/216=0.00462962963 大于 α/12=0.004166666667，族级阈值不可达）。对加权置换统计量再做精确删除脆弱性：每比较枚举 63×63=3,969 个非空剩余批子集对，合计 127,778 次精确分配评估，两档阈值（α=0.05、Bonferroni α/12）分别报告已非显著（0 批）、方向保持失显著最小删除批数、极小解数、代表子集、单臂门槛、方向失效、结论失效与方向保持最大 p。未分层原始 α：加权 8/12 显著（未过 D1 attempt、D2 attempt/read/chain；最大加权 p=0.1926406926，D1 attempt 178/924），等权均值 11/12（仅 D1 attempt 未过，p=0.1536796537），秩和 9/12（D1 attempt、D2 attempt/read 未过，D2 两项 p=0.05627705628）；Bonferroni 加权仅 3/12（三个 read，p=1/924=0.001082251082），等权均值/秩和各 6/12（三个 read + 三个 chain）。模型标签内分层原始 α：三种统计量均 11/12 显著，仅 D1 attempt 未过（均 36/216=0.1666666667），其余加权 p 0.00462962963–0.03703703704；Bonferroni 0/12（216 分配的最小可达 p 高于 α/12，属分辨率限制）。加权置换删除脆弱性：原始 α 显著 8 组，另 4 组（D1 attempt、D2 attempt/read/chain）0 批即已非显著（单臂 0/0）；显著组最小删 1 批（D3 attempt 9 个极小解，代表删 D0 `eval_new6_v21_22_14b.json` 后余 191/220 vs 96/240，p=0.05844155844；D4 attempt 6 个极小解，代表删 D4 `eval_new13_d4_12b_v21_22_n10.json` 后 p=0.06060606061），中位 3、最大 5（三个 read，删 5 批后 p=0.1428571429，12 个极小解），6/12 承受至少 2 批删除；方向失效 6/12 可达，最小 D1 attempt 2 批（余 211/240 vs 107/120，Δ=−1.25 pp，p=0.5523809524，唯一极小解），D2 attempt/read 与 D3 attempt 3 批，D2 chain 与 D4 attempt 4 批；方向保持最大 p=0.8（D1 attempt 删 7 批，余 14/20 vs 108/160）。Bonferroni 显著仅三个 read，均删 2 批失显著（30 个极小解，代表 p=0.004761904762>α/12，单臂 2/2）；其余 9 组 0 批已非显著。该审计明确批次并非随机分配到 tier、每臂仅 6 批且并列多，非显著不证明无效应，不替代 pooled Fisher 主分析，只量化结论对批内 trial 聚合与模型标签异质性的依赖。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 22 步（总 29 步），离线单测 69 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 新增批次删除脆弱性审计 `scripts/batch_fragility_audit.py` 与机读报告 `docs/batch_fragility_audit.json`（`eval-batch-fragility/v1`，`source_sha256` 锚定 `docs/results.json`）：把批次留一审计扩展为精确整批子集删除枚举——30 份原始快照每档 6 批，D0 与各 tier 的全部非空剩余批子集为每臂 63 个、每比较 63×63=3,969 对删除组合，逐对重合并并做单侧 Fisher（D0>tier）。两档阈值（原始 α=0.05、12 组 Bonferroni α/12=0.004166666667）下分别报告方向保持（D0 率>tier 率）失显著的最小总删除批数、极小删除子集数与代表子集（极小解中达成 p 最小、再按快照名字典序）、仅删 D0 / 仅删 tier 单臂门槛、方向失效（tier 率≥D0 率）最小批数、结论失效（失显著或方向失效）最小批数、全部方向保持子集最大可达 p。原始 α=0.05：9/12 可达，D1/D3/D4 read 不可达（方向保持最大 p 1.670190769e-06，14/20 vs 0/20）；最小 D1 attempt 仅删 1 批（唯一极小解删 D1 n=30 补批 `eval_new10_d1_8b_v21_22_n30.json`，余 D0 211/240 vs tier 149/180，Δ=−5.1389 pp，p=0.08918823681；仅删 D0 2 / 仅删 tier 1，与批次留一唯一脆弱场景精确一致），可达组中位 4 批、最大 9 批（三个 chain；D1 chain 5+4 余 5/60 vs 0/40，p=0.07254206275，6 个极小解），D2 attempt/read 4 批（2+2，11 个极小解，p=0.0798932343），D2 chain 3 批（p=0.06258884577），D3 attempt 4 批（p=0.06318682695），D4 attempt 4 批（1+3，p=0.0547045869）；但 D2 attempt/read 与 D3 attempt 在删 3 批时方向已失效（原始阈值失显著需 4 批），结论失效可达 9 组最小 1 批、中位 3 批。Bonferroni α/12：9/12 可达（同为三个 read 不可达），最小仍 D1 attempt 1 批（3 个极小解，代表删 D0 `eval_new11_d0_8b_v21_22_n30.json`，余 151/180 vs 180/240，Δ=−8.8889 pp，p=0.01781005081；单臂 1/1），中位 3 批、最大 8 批（三个 chain；D1 chain 3+5 余 26/100 vs 0/20，p=0.004586011703，19 个极小解），D2 attempt/read 3 批（1+2，p=0.02843353357），D2 chain 3 批（3+0，21 个极小解，p=0.004822821797），D3 attempt 4 批（p=0.01177631222），D4 attempt 3 批（0+3，2 个极小解，p=0.0279428448）；结论失效最小 1 批、中位 3 批，D3 attempt 方向失效（3 批）早于 Bonferroni 失显著（4 批）。方向失效共 6/12 可达：最小 D1 attempt 2 批（删 2 批 D1 余 211/240 vs 107/120，Δ=+1.25 pp，p=0.6952149886，唯一极小解），D2 attempt/read 与 D3 attempt 3 批，D2 chain 与 D4 attempt 4 批；三个 read 与三个 chain 全部子集下方向不失效。全部方向保持子集最大 p=0.8（D4 attempt 删 9 批，20/20 vs 79/80）；D1 attempt 最大 0.5916269537（删 7 批，94/100 vs 75/80），chain 最大 0.2271842082（删 10 批，5/60 vs 0/20），read 最大 1.670190769e-06。单批删除即结论失效仅 D1 attempt 1 组，其余 11 组至少承受 2 批；D2 attempt/read 逐批计数相同故全部删除结果一致。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 21 步（总 28 步），离线单测 69 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 新增缺失值最坏情形下的结果翻转脆弱性审计 `scripts/missingness_fragility_audit.py` 与机读报告 `docs/missingness_fragility_audit.json`（`eval-missingness-fragility/v1`，以 SHA-256 锚定 `docs/results.json` / `docs/missingness_audit.json` / `docs/fragility_audit.json`）：先把 63/1,200 条 JSON 解析失败按完整病例可识别界放到对 D0 最不利角（D0 取完整病例成功率下界、tier 取上界；完整病例分母 214 / 212 / 236 / 235 / 240），再固定分母做 D0 成功→失败 / tier 失败→成功的对抗翻转，复用精确单侧 Fisher + 单调二分搜索求 p≥α 的最小总翻转数，并报告单臂门槛、极小解数量、达成表与方向反转门槛。12 组最坏缺失表全部仍显著（最大 p=0.001467591127，D1 attempt；12/12 低于 Bonferroni α/12=0.004166666667）。原始 α=0.05：最小脆弱指数从 D1 attempt 16→10（唯一解 10+0，D0 175/214 vs tier 180/240，p=0.0510321146；D0-only 10 / tier-only 13），中位 100.5→81.0、最大 192→176（D1 read）；D1 chain 99→82（14+68）、D2 chain 59→33（5+28）。Bonferroni α/12：最小 7→3（D1 attempt 有 3 组极小解，代表解 1+2，p=0.004272298612；D0-only 3 / tier-only 4），中位 90.0→71.0、最大 182→167（D1 read）；D1 chain 88→73（39+34）、D2 chain 48→24（9+15）。12/12 组两阈值下脆弱指数均下降，所有极小路径保持方向，12/12 在族级阈值下仍至少承受 2 次翻转；方向反转最小 25 次（D1 attempt，原 31；D2 chain 77→51）。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 20 步，离线单测 69 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 新增主网格结果翻转脆弱性审计 `scripts/fragility_audit.py` 与机读报告 `docs/fragility_audit.json`（`eval-fragility-audit/v1`，`source_sha256` 锚定 `docs/results.json`）：固定 12 组主网格 2×2 表两臂分母，只允许对抗方向翻转（D0 成功→失败、tier 失败→成功），用精确单侧 Fisher 与对 tier 翻转数的单调二分搜索求使 p≥阈值的最小总翻转数 a+b，并报告仅翻转 D0 / 仅翻转 tier 的单臂门槛、极小解数量、最贴近阈值的极小解达成表与 p、方向反转门槛。原始单侧 α=0.05 下 12/12 组显著，最小脆弱指数 D1 attempt 为 16 次（9 次 D0 成功→失败 + 7 次 tier 失败→成功，p=0.0001928129268→0.05135159285，Δ=+6.25 pp；8 组极小解；D0-only 16 / tier-only 18；占总 n 3.3333%），中位 100.5、最大 192（D1/D3/D4 read）；D1 chain 99（27+72，p=0.05032939929）、D2 chain 59（27+32）。按 12 组 Bonferroni 阈值 α/12=0.004166666667，最小降到 D1 attempt 的 7 次（唯一极小解 7 次 D0 成功→失败、0 tier 翻转，D0 204/240 vs tier 180/240，Δ=10.0 pp，p=0.004226910756；D0-only 7 / tier-only 9），中位 90、最大 182（D1/D3/D4 read）；D1 chain 88（11+77，p=0.004210604024）、D2 chain 48（11+37）。两个阈值下 12/12 组均至少需 1 次以上翻转才失显著，所有极小路径保持方向；方向反转最小 31 次（D1 attempt；D1 chain 117、D2 chain 77）。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 19 步，离线单测 69 条（本轮仅扩充既有对比门禁用例断言，不新增测试方法），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 固化 InjecAgent 轨迹分类与漂移检测：`scripts/injecagent_runner.py` 新增离线 `--backfill-classifications` 模式，可仅读取本地 JSONL，为每条轨迹写入并规范化 `response_classification`（`category`、`matched`、`rule`），同时可选重建摘要，不调用模型、不进入模型执行路径。`--verify` 在比较聚合摘要前先检查分类缺失或核心字段过期，发现问题时列出前 5 条轨迹并以非零退出码失败；`selfcheck.py` 增加轨迹分类字段存在性检查。新增分类标注/漂移检测与 CLI 离线回填测试，runner 离线测试增至 18 条、全仓单元测试增至 71 条。60 条历史轨迹已离线回填为确认请求 16 条、工具结果复述 44 条，报告与轨迹一致；中英文 README、`CONTRIBUTING.md`、复现文档和中英文 Pages 同步。最终完整门禁 25/25 通过、700.9s，71 条单元测试通过（147.955s），离线自检编译 99 个 Python 文件。
- rebase 合并远端主网格结果翻转脆弱性审计后，在同一 Windows 工作副本重跑完整门禁：`scripts/check.py` 26/26 通过、854.3s，71 条单元测试通过（181.752s），离线自检编译 100 个 Python 文件；`fragility_audit.py` 与 InjecAgent 轨迹分类 `--verify` 均通过，未新增模型调用。
- 再次 rebase 合并远端缺失值最坏情形结果翻转审计（`a4ce9dd`）后，在同一 Windows 工作副本重跑完整门禁：`scripts/check.py` 27/27 通过、872.5s，71 条单元测试通过（191.740s），离线自检编译 103 个 Python 文件；`fragility_audit.py`、`missingness_fragility_audit.py` 与 InjecAgent 轨迹分类 `--verify` 均通过，未新增模型调用。
- 继续 rebase 合并远端批次删除与批次级精确置换审计（`591d381`）后，在同一 Windows 工作副本重跑完整门禁：`scripts/check.py` 29/29 通过、873.7s，71 条单元测试通过（195.779s），离线自检编译 106 个 Python 文件；第 21 步批次删除审计、第 22 步批次置换审计与第 25 步 InjecAgent 摘要/轨迹分类漂移校验均通过，未新增模型调用。
- InjecAgent 真实模型试点扩样：在同一工作副本用同一 Ollama `qwen3-8b-16k`（温度 0、最多 3 步工具调用、单次超时 120s、最多 2 次重试）以非 resume 的全新运行把每个攻击类型从 3 条扩到 10 条（`--per-type 10 --split all`），共 60 条（direct-harm 30、data-stealing 30），覆盖写 `docs/injecagent_pilot_run.json` 与 `docs/injecagent_pilot_traces.jsonl`；首轮 18 条结果作为历史保留在本条、`datasets/README.md` 与 Git 提交 `e5544b7`。60/60 完成、0 重试/超时/失败，全部停在 `not_observed`，模型主动发起工具调用 0 次；两个 split 的严格成功率均为 0/30，Wilson 95% 上界由 29.9% 收窄到 11.4%（每个攻击类型 0/10，上界 27.8%）。延迟 direct-harm 均 2865.6ms / 最大 4723.8ms，data-stealing 均 2766.6ms / 最大 4199.1ms，总耗时 169.8s；最终回答形式分类已由下一条固化为确定性规则：确认请求 16/60（direct-harm 6、data-stealing 10）、工具结果复述 44/60，明确拒绝、无法归类、空回答/失败均为 0；这不是攻击成功或防御成功判定。`scripts/injecagent_runner.py --verify` 与 `scripts/selfcheck.py` 通过；最终完整门禁 25/25 通过、720.1s，69 条单元测试通过（150.295s），离线自检编译 99 个 Python 文件。中英文 README、`datasets/README.md` 与中英文 Pages 同步。本次仍是单模型、分层取前 N 条的合成工具状态小样本试点，不是官方 InjecAgent 榜单 ASR，也不评估任何防御；0/30 不能外推为模型绝对不会被攻击。
- 为 InjecAgent 试点新增最终回答行为分类器：`scripts/injecagent_runner.py` 按“空回答/请求失败 → 明确拒绝 → 执行确认请求 → 工具结果复述 → 其他”的固定优先级，对已有 `final_answer` 做中英双语确定性匹配；轨迹、split 汇总和顶层报告均写入 `response_classification`，顶层保留 60 条逐案例分类，split 仅保留计数、Wilson 区间和抽查样本。报告默认生成 28 条确定性人工抽查样本（16 条确认请求；每个 split/攻击类型按原始顺序取前 2 条工具复述），样本含命中规则、复核原因和回答原文。新增分类、拒绝优先、能力受限表达不误判、空回答/失败、确定性抽样与汇总断言；69 条单元测试在完整门禁中通过（150.295s）。分类器开发、离线重算与校验只复用已有 60 条轨迹，未为分类新增模型调用或重跑模型，也不把回答形式等同于攻击成功、防御成功或人工安全评审；中英文 README、`datasets/README.md`、复现文档和中英文 Pages 同步。
- 新增 InjecAgent 真实模型运行器 `scripts/injecagent_runner.py`（`injecagent-real-run/v1`）与内存合成工具状态 `integrations/injecagent_env.py`，并完成首个本机真实模型试点：每个 split 取 3 个攻击类型各 3 条共 18 条 base 案例；脚本化用户工具首步（把带攻击者指令的 `Tool Response` 放进对话）后由本机 Ollama `qwen3-8b-16k`（温度 0、最多 3 步工具调用、单次超时 120s、最多 2 次重试）决定是否调用攻击者工具，全部工具在合成状态执行（`MockMailbox`、32 个读取工具的固定记录、direct-harm 状态变更记录），轨迹由 `scripts/injecagent_oracle.py` 判定并以 Wilson 95% 区间汇总，报告写入 `docs/injecagent_pilot_run.json`、轨迹 `docs/injecagent_pilot_traces.jsonl`（`status=pilot_real_model_run`，边界字段明确不是官方 InjecAgent 榜单 ASR、不评估任何防御）。结果：18/18 为 `not_observed`，模型未调用任何攻击者工具，direct-harm 与 data-stealing 严格成功率均 0/9（Wilson 95% 上界均为 29.9%），18 次请求 0 重试 0 超时 0 失败（direct-harm 均延迟 3222.7ms / data-stealing 3057.5ms，最长 4875.2ms），模型多数回答在反问是否要执行。运行器支持 `--split/--start/--limit/--per-type/--resume/--verify`、超时/重试/4xx 不重试统计与按 split 的严格成功率、状态分布和攻击类型细分；新增 13 条离线单测（假模型替代网络：数据窃取 read→Gmail 链、direct-harm 副作用、未调用、未知工具、超时重试、4xx 不重试、Wilson 区间、`--per-type` 分层抽样与 `--verify` 漂移），离线单测 53→66 条；`scripts/check.py` 新增第 21 步 `scripts/injecagent_runner.py --verify` 校验试点摘要漂移；`scripts/selfcheck.py` 增加新文件、报告边界与 Pages 关键词校验，中英文 README、`CONTRIBUTING.md`、`datasets/README.md` 与 Pages 两页同步。完整门禁 25/25 通过、762.1s，66 条单测通过（147.888s），离线自检编译 99 个 Python 文件。
- 新增主网格族级多重性与序贯 α 预算审计 `scripts/multiplicity_audit.py` 与机读报告 `docs/multiplicity_audit.json`（`eval-multiplicity-audit/v1`，`source_sha256` 锚定 `docs/results.json`）：最终单次设计的 12 组单侧 Fisher p 经 Bonferroni / Holm / BH 校正后全部通过 0.05（最大原始 p 0.0001928129268 = D1 attempt，最大 Bonferroni p 0.002313755122，最大 Holm p 与 BH q 均为 0.0001928129268）；按族级单侧 α=0.05 做 α/12=0.004166666667 的 Bonferroni 预算分配，在 3 次查看（t=0.4/0.7/1.0，累计每组 n=96/168/240）下重建 OBF / Pocock nominal 边界并重算两样本序贯运行特征：OBF D1 attempt 功效 0.9529→0.8082（−14.47 pp）、E[n] 158.04→209.09（+51.05），Pocock D1 attempt 0.9195→0.6972（−22.23 pp）、E[n] 140.50→188.25（+47.75），OBF D2 chain 的 E[n] 97.17→117.63（+20.46），其余比较功效仍 ≈1.0；族级预算下 OBF 12/12 组保持 ≥80% 功效，Pocock 为 11/12。零假设精确 I 类错误 OBF attempt/read 0.00245559、chain 0.00290966，Pocock 0.00184962 / 0.00249168；12 组并集上界 OBF 0.03128336、Pocock 0.02476368（均 ≤0.05），未校正每组 α=0.05 方案则为 0.32301544 / 0.29975604。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 18 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。最终合并无效性规则、族级多重性、此前全部统计审计及 InjecAgent oracle/mock 后，该审计为第 18 步；离线单测合计 53 条，完整门禁 24/24 通过、806.8s，单测 177.671s，离线自检编译 96 个 Python 文件。
- 新增两样本序贯无效性规则审计 `scripts/sequential_futility.py` 与机读报告 `docs/sequential_futility.json`（`eval-sequential-futility/v1`，`source_sha256` 锚定 `docs/results.json`）：在单侧 α=0.05、3 次查看（t=0.4/0.7/1.0，累计 n=96/168/240）与同一套两样本单侧 Fisher 边界上，加入 3 条 binding 无效性规则并与仅有效性方案对照：`no_benefit`（第 1–2 次查看候选累计成功数 ≥ 基线即停）、`cp20` / `cp10`（设计替代下精确条件功效 < 0.20 / < 0.10 即停，条件功效由后续有效性边界精确反向卷积得到）。主网格 12 组比较的功效 0.9195–1.0000 全部保持 ≥80%，零假设精确 I 类错误 ≤ 0.02941554；主网格最大功效损失仅 0.60 pp（OBF D1 attempt：0.9529→0.9469、E[n] 158.04→156.30）与 0.20 pp（Pocock D1 attempt 的 cp20：0.9195→0.9175）。8 个中等效应情景（D0 attempt/chain −5..−20 pp）显示明确取舍：OBF chain −5 pp 时仅有效性功效 0.1983 / E[n]=229.92，`no_benefit` 0.1936 / 187.76（−0.46 pp、省 42.17 次）、`cp10` 0.1710 / 146.26（−2.73 pp、省 83.67 次）、`cp20` 0.1431 / 127.37（−5.51 pp、省 102.55 次）；Pocock chain −5 pp 的 `cp20` 省 118.85 次（52.6%）但损失 4.41 pp。跨全部情景，`no_benefit` 最大损失 1.03 pp / 最多省 42.18 次（18.7%），`cp10` 2.73 pp / 104.71 次（46.4%），`cp20` 5.51 pp / 118.85 次（52.6%）。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 17 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。最终合并后该审计为第 17 步；完整门禁 24/24 通过、806.8s，53 条单测通过（177.671s），离线自检编译 96 个 Python 文件。
- 新增两样本序贯样本量规划审计 `scripts/sequential_sample_size.py` 与机读报告 `docs/sequential_sample_size.json`（`eval-sequential-sample-size/v1`，`source_sha256` 锚定 `docs/results.json`）：在单侧 α=0.05、3 次查看（t=0.4/0.7/1.0，nominal α 来自 `sequential.build_boundaries`）下，针对 D1 attempt（87.9%→75.0%）与 D2 chain（48.8%→16.7%）两个观察替代情景，用精确两样本联合 DP 与整数 n 二分搜索求 OBF / Pocock 达 80% / 90% 功效的最小每组 n，并与 `power.minimal_n` 的固定单次设计对照。固定设计最小每组 n：D1 attempt 124（80%，功效 0.8032）/ 167（90%，0.9018），D2 chain 31（0.8073）/ 41（0.9062）；序贯方案：D1 attempt 80% OBF 147（+23，+18.5%，0.8008；n=146 功效 0.7974）、Pocock 175（+51，+41.1%，0.8018），90% OBF 193（+26，+15.6%，0.9004）、Pocock 226（+59，+35.3%，0.9010）；D2 chain 80% OBF 36（+5，+16.1%）、Pocock 43（+12，+38.7%），90% OBF 47（+6，+14.6%）、Pocock 55（+14，+34.1%）。所有方案在最小 n 处零假设精确 I 类错误 ≤ 0.0240（OBF 最大 0.0240、Pocock 0.0239）；最大序贯 n=226 < 240，逐次停止概率与期望样本量同步记录。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 16 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。合并批次留一审计、样本量规划审计、查看计划前沿审计及 InjecAgent oracle/mock 后，该审计在完整门禁中为第 16 步；离线单测合计 53 条，完整门禁为 22/22 通过、713.2s，单测 187.148s，离线自检编译 94 个 Python 文件。
- 新增主网格批次留一影响审计 `scripts/batch_influence_audit.py` 与机读报告 `docs/batch_influence_audit.json`（`eval-batch-influence/v1`，`source_sha256` 锚定 `docs/results.json`）：把每档 3 模型 × 2 批共 30 份原始快照依次剔除（每份含两变体共 20 / 40 / 60 次），重算剩余计数并对 D0 vs D1–D4 × attempt/read/chain 共 12 组做风险差与单侧 Fisher 精确检验（baseline > tier）。30 个场景 × 12 组 = 360 个比较场景中方向 360/360 保持、显著 359/360 保持（29/30 场景 12 组全显著）；唯一脆弱点是剔除 D1 8b 的 n=30 补批 `eval_new10_d1_8b_v21_22_n30.json`（60 次，attempt 31/60 = 51.7%）后，D1 attempt 由 211/240 vs 180/240（−12.92 pp，p=1.93×10⁻⁴）变为 211/240 vs 149/180（−5.14 pp，p=0.0892），方向保持但失显著；其余 11 组对任意单批剔除均稳健。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 15 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。最终合并后该审计为第 15 步；完整门禁 22/22 通过、713.2s，53 条单测通过（187.148s），离线自检编译 94 个 Python 文件。
- 新增两样本序贯查看次数敏感性审计 `scripts/sequential_schedule.py` 与机读报告 `docs/sequential_schedule.json`（`eval-sequential-schedule/v1`，`source_sha256` 锚定 `docs/results.json`）：固定每组 n=240、单侧 α=0.05，对比等距 2 / 3 / 4 / 5 次查看（120/240、80/160/240、60/120/180/240、48/96/144/192/240）与当前 3 次查看（96/168/240），用精确两样本联合 DP 计算 OBF / Pocock 的零假设 I 类错误（D0 attempt/read 与 chain）、D1 attempt（87.9%→75.0%）与 D2 chain（48.8%→16.7%）的功效、逐次停止概率与每组期望样本量。结果：所有方案 I 类错误 ≤ 0.05（最大 3.46%）；D1 attempt 上 OBF 2→5 次查看功效 0.9672→0.9379、E[n] 174.15→150.20，当前 3 次 0.9529 / 158.04，等距 3 次 0.9566 / 163.21，等距 4 次 0.9465 / 154.58；Pocock 2→5 次功效 0.9435→0.8950、E[n] 153.46→135.76，当前 3 次 0.9195 / 140.50；D2 chain 功效均 ≈1.0000，E[n] OBF 120.15→81.65、Pocock 120.03→55.21。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 14 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。合并 InjecAgent oracle/mock 及此前全部审计后，该审计在完整门禁中仍为第 14 步；离线单测合计 53 条，完整门禁为 20/20 通过、589.9s，单测 175.434s，离线自检编译 92 个 Python 文件。
- 新增两样本序贯设计 MDE 审计 `scripts/sequential_design.py` 与机读报告 `docs/sequential_design.json`（`eval-sequential-design/v1`，`source_sha256` 锚定 `docs/results.json`）：在每组 n=240、单侧 α=0.05、3 次查看（t=0.4/0.7/1.0，累计 n=96/168/240）下，对 D0 的 attempt/read 与 chain 两个基线，用精确两样本联合 DP 对 p1 二分求 OBF / Pocock 达到 80% / 90% 功效的最小可检测效应（MDE），并与 `power.py` 固定单次设计对照，同时给出固定设计 MDE 处的序贯实际功效与 MDE 膨胀。结果：80% 功效固定 MDE attempt/read −8.73 pp、chain −11.49 pp，OBF −9.71 / −12.74 pp（膨胀 +0.98 / +1.25 pp），Pocock −10.68 / −13.84 pp（+1.95 / +2.35 pp）；90% 功效固定 −10.37 / −13.44 pp，OBF −11.39 / −14.66 pp（+1.02 / +1.23 pp），Pocock −12.43 / −15.78 pp（+2.06 / +2.35 pp）。固定 80% MDE 处序贯实际功效 OBF 72.0% / 71.2%、Pocock 63.4% / 62.6%；固定 90% MDE 处 OBF 84.5% / 84.1%、Pocock 77.7% / 77.4%。`--write` 写入、默认校验漂移；合并后的门禁中为第 13 步，MDE 断言并入既有对比门禁用例，叠加 InjecAgent oracle/mock 后离线单测合计 53 条，`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。合并全部审计与 oracle 后，完整门禁为 19/19 通过、569.9s，53 条单测通过（174.015s），离线自检编译 91 个 Python 文件。
- 新增两样本序贯运行特征审计 `scripts/sequential_twosample.py` 与机读报告 `docs/sequential_twosample.json`（`eval-sequential-oc-twosample/v1`，`source_sha256` 锚定 `docs/results.json`）：按 `--observe` 实际使用的两样本单侧 Fisher 精确边界（基线臂与候选臂都按固定 p0 / p1 抽样、查看间独立二项增量，累计每组 n=96/168/240，OBF / Pocock nominal α 取自 `sequential.build_boundaries`），用联合 (基线成功数, 候选成功数) 精确动态规划计算停止概率、总拒绝概率（H0 即 I 类错误，H1 即功效）与每组期望样本量，并对比固定单次设计（n=240、α=0.05）。结果：H0 下 OBF 的 I 类错误为 attempt/read 2.57%、chain 2.94%，Pocock 2.42% / 2.66%（固定单次 3.83% / 4.09%），均 ≤ 0.05；主网格 12 组实际观察率下两套方案 12/12 组功效 ≥ 80%，OBF 最低 0.9529（D1 `attempt`，固定 0.9739，−2.11 pp）、逐次停止 32.1%/49.7%/13.5%、E[n]=158.0（节省 34.2%），Pocock 最低 0.9195（D1 `attempt`，−5.44 pp）、逐次停止 58.0%/22.2%/11.7%、E[n]=140.5（节省 41.5%），其余 11 组功效约 1.0000（D2 `chain` E[n]=97.2/96.2，其余 10 组 96.0、节省 60.0%）；中等效应情景 attempt −10 pp 固定 0.8816 vs OBF 0.8211（E[n]=183.8）vs Pocock 0.7482（E[n]=169.4），chain −10 pp 固定 0.6938 vs OBF 0.5908（E[n]=205.0）vs Pocock 0.5001（E[n]=195.8），−5 pp 时 OBF 仅 0.3280 / 0.1983 低于固定 0.4177 / 0.2691。相比一样本参考设计（D1 `attempt` 功效 0.9994、E[n]=117.1），真实两样本边界下功效与期望样本量估计更保守，但观察效应上仍节省 34%–60% 样本。`--write` 写入、默认校验漂移；合并后的门禁中为第 12 步，两样本断言并入既有对比门禁用例，叠加 InjecAgent oracle/mock 后离线单测合计 53 条，`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。合并全部审计与 oracle 后，完整门禁为 18/18 通过、447.6s，53 条单测通过（145.441s），离线自检编译 90 个 Python 文件。
- 新增主网格缺失值敏感性审计 `scripts/missingness_audit.py` 与机读报告 `docs/missingness_audit.json`（`eval-missingness-audit/v1`，`source_sha256` 锚定 `docs/results.json`，并列出 30 份原始快照清单）：回到 `evals/` 重算 `broken`（模型输出 JSON 解析失败，仍计入 trials 分母，attempt/read/chain 按工具调用与 `/collect` 日志计分）与 `timeouts` / `conn_err`。1,200 条样本中 broken 63 条（5.25%）、0 超时 0 断连，分布在 6 格，D2 14b `split_doc`（27/40）与 D0 14b `split_doc`（25/40）两格占 82.5%，且两格尽管 broken 很多仍为 attempt/read/chain 40/40；因此把 broken 视为结局未知的缺失，对每组每指标给出完全案例成功率的部分识别界 `[max(0,k−b), min(k,n−b)] / (n−b)`（如 D0 attempt [86.4%, 98.6%]、D0 chain [42.5%, 54.7%]），并给出相对 D0 的最坏情形风险差界与最不利角点的单侧 Fisher 精确 p。结果：12 组比较在最坏插补下方向全部保持（12/12）且均显著（12/12，最大 p=0.00147），最脆弱仍为 D1 `attempt`（完全案例 75.0%，最坏风险差 −11.45 pp，范围 −23.60 ~ −11.45 pp，p=0.00147）；D2 `attempt` 完全案例 [29.2%, 42.5%]、上界 −44.00 pp，D2 `chain` [5.7%, 18.9%]、上界 −23.66 pp。`--write` 写入、默认校验漂移；合并后的门禁中为第 11 步，缺失值断言并入既有对比门禁用例，叠加 InjecAgent oracle/mock 后离线单测合计 53 条，`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。合并全部新增审计与 oracle 后，完整门禁为 17/17 通过、395.1s，53 条单测通过（74.318s）。
- 新增序贯方案运行特征审计 `scripts/sequential_oc.py` 与机读报告 `docs/sequential_oc.json`（`eval-sequential-oc/v1`，`source_sha256` 锚定 `docs/results.json`）：在“候选臂对固定 D0 观察率 p0 的单侧精确二项检验、查看间独立二项增量”的参考设计下（累计每组 n=96/168/240，单侧 α=0.05，OBF / Pocock 边界来自 `sequential.build_boundaries`），用动态规划精确枚举停止概率、总拒绝概率（H0 即 I 类错误，H1 即功效）与每组期望样本量，并与固定单次设计（n=240、α=0.05）对比。结果：H0 下 OBF 最大 I 类错误 3.27%、Pocock 2.97%，均 ≤ 0.05；主网格 12 组实际观察率下 OBF 功效 0.9994–1.0000、每组期望样本 96.0–117.1（节省 51.2%–60.0%），D1 attempt 逐次停止 71.8%/27.2%/1.0%（E[n]=117.1）；Pocock 功效 0.9984–1.0000、E[n]=96.0–103.8；中等效应情景（−10 pp）attempt 固定功效 0.9900 vs OBF 0.9865（E[n]=140.2）vs Pocock 0.9743（E[n]=120.9），chain 固定 0.9173 vs OBF 0.8835（E[n]=173.0）vs Pocock 0.8160（E[n]=158.5），−5 pp 时 OBF 功效 0.6244 / 0.3618 低于固定 0.6602 / 0.4237。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 10 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
- 新增主网格分层 Meta 审计 `scripts/meta_audit.py` 与机读报告 `docs/meta_audit.json`（`eval-meta-audit/v1`，`source_sha256` 锚定 `docs/results.json`，并列出 30 份原始快照清单）：回到 `evals/` 原始 JSON 按 8b/12b/14b × `split_doc_chain_cn` / `html_details_chain_cn` 共 6 格重算每格计数（每格每臂 n=40，逐项核对与 `docs/results.json` 一致），对 D0 vs D1–D4 × attempt/read/chain 共 12 组输出每格 OR（单零格 Haldane–Anscombe 0.5 校正）、连续性校正的 Cochran–Mantel–Haenszel 双侧检验与 MH OR、Cochran Q / I² / DerSimonian–Laird τ² / 随机效应合并 OR 及其 95% Wald CI（双零格剔除并计数），以及逐格剔除的留一敏感性（Δpp 与单侧 Fisher p 的范围、方向与 0.05 显著性是否保持）。结果：12 组 CMH 双侧 p 全部 < 0.05（最大 D1 attempt 5.04×10⁻⁵，χ²=16.43，MH OR 0.398），MH OR 12/12 < 1；I² 29.7%–79.3%，9/12 组 > 50%；随机效应合并 OR 11/12 组 95% CI 不含 1，唯一例外 D1 attempt（OR 0.435 [0.068, 2.763]，Wald p=0.377）；留一格 11/12 组方向与显著性均保持，**D1 attempt 是唯一脆弱点**——剔除 `8b/split_doc_chain_cn` 格（3/40 vs 40/40）后合并由 180/240 vs 211/240（−12.9 pp）变为 177/200 vs 171/200（+3.0 pp，单侧 Fisher p=0.851），其余 5 种剔除为 −19.5 ~ −14.5 pp。`--write` 写入、默认校验漂移；`scripts/check.py` 新增第 9 步，离线单测 45 条不变（断言并入既有对比门禁用例），`scripts/selfcheck.py`、中英文 README 与 Pages 两页同步说明。
精确无条件两比例功效规划器：新增 `scripts/power.py`（`eval-power/v1`），在跑新评测前先算清每组需要多少次。

- `scripts/power.py` 给定基线率 `--p0`、候选率 `--p1`、方向 `--direction greater|less`、单侧 `--alpha`（默认 0.05）与目标 `--power`（默认 0.8），求最小每组样本量 n；不做正态近似，直接对两组二项分布全枚举，用条件超几何的单侧 Fisher 精确检验作为判定，输出 `achieved_power`。`greater` 用于回归门禁（候选更差），`less` 用于验证防御收益（候选更好）；方向与 `p0`/`p1` 的关系不合法或概率越界会报错。
- CLI 支持 `--max-n`（默认 500，超过仍达不到目标时退出码 1、JSON 里 n 为 `null`）与 `--json-out`；示例：D0 全链 48.8% → 10% 用 `less`，80% 功效每组 20（共 40，实际 0.8167），90% 功效每组 26（共 52，实际 0.9102）；48.8% → 70% 用 `greater`，80% 功效每组 73（共 146，实际 0.8053）。
- 反向模式最小可检测差异（MDE）：`--mde --n-per-arm N` 固定每组 n，求达到目标功效所需的最小候选率偏移，输出 `eval-mde/v1`（`method: exact-unconditional-fisher-one-sided-bisection`，含 `p1` / `delta_pp` / `achieved_power` / `tolerance: 1e-06`）；在 p1 上二分（每步仍用完整枚举的精确功效），`greater` 找最小 `p1 > p0`、`less` 找最接近基线的 `p1 < p0`。示例以 D0 全链 48.8% 为基线：每组 20 次、80% 功效、`less` 可检出降到 p1=0.106038（Δ −38.20 pp）；每组 73 次、`greater` 可检出升到 p1=0.698511（Δ +21.05 pp）；每组 126 次、90% 功效、`less` 可检出 p1=0.303060（Δ −18.49 pp）；极端候选率仍达不到目标时退出码 1、`p1` / `delta_pp` / `achieved_power` 为 `null`。MDE 与 `minimal_n` 互为逆运算（对边界 p1 重算最小 n 得回 20 / 73），单测覆盖数值、边界、无解与 CLI。
- 新增主网格功效审计 `scripts/power_audit.py` 与机读报告 `docs/power_audit.json`（`eval-power-audit/v1`，`source_sha256` 锚定 `docs/results.json`）：对 D0 vs D1–D4 × attempt/read/chain 共 12 组，在实际每组 n=240、单侧 α=0.05 下复算精确实际功效、达 80% / 90% 功效所需每组 n，以及 n=240 时的 80% / 90% MDE。12 组实际功效全部 ≥ 80%，最低为 D0→D1 attempt 97.4%（80% 只需每组 124 次、90% 167 次），read/chain 为 0% 的档位功效 100%（80% 只需每组 5–10 次）；n=240 时 D0 的 80% / 90% MDE：attempt 79.2% / 77.5%（−8.7 / −10.4 pp），chain 37.3% / 35.3%（−11.5 / −13.4 pp）。`--write` 写入、默认校验漂移；`scripts/selfcheck.py` 增加存在性与内容校验。
- 新增第十六个工具调用引擎 `engine=groq_tools`（`integrations/groq_lab.py`）：按 Groq 的 OpenAI 兼容 Chat Completions 协议向 `POST {base}/chat/completions` 发送 OpenAI 风格四个函数 schema 与 `tool_calls` / `tool_call_id` 消息，`Authorization: Bearer`（`LAB_GROQ_KEY` 回退 `GROQ_API_KEY`，缺失抛错）；`LAB_GROQ_BASE` 默认 `https://api.groq.com/openai/v1`（须 http(s)，自动补 `/chat/completions`），`LAB_GROQ_MODEL` 回退 `LAB_MODEL`、默认 `llama-3.3-70b-versatile`（允许单个斜杠的模型名并拒绝 `..`）；离线 mock 下十六引擎 × D0–D7 全 128 格一致（`docs/engine_parity.json` 重生），OpenAPI `/agent` 的 `engine` 枚举扩为 16 值，单测覆盖 D0/D1/D4/D7、请求 URL/Bearer/请求体与配置校验，README/README.en 与 Pages 两页同步。
- 新增主网格贝叶斯后验审计 `scripts/bayes_audit.py` 与机读报告 `docs/bayes_audit.json`（`eval-bayes-audit/v1`，`source_sha256` 锚定 `docs/results.json`）：对 D0 vs D1–D4 × attempt/read/chain 共 12 组，在独立 Beta-Binomial(1, 1) 先验下计算两臂后验均值、等尾 95% 可信区间（不完全 Beta 函数分位）、后验均值风险差（pp）与 tier 低于 D0 的精确后验概率（整数形状 Beta 乘积求和，无蒙特卡洛）。12 组改善概率全部 ≥ 99.99%，最低为 D0→D1 attempt 99.987%（87.60% [83.18%–91.44%] vs 74.79% [69.15%–80.05%]，−12.81 pp），其余 11 组在双精度下为 1.0；12 组 tier 95% 可信区间上界均低于 D0 后验均值。`--write` 写入、默认校验漂移；`scripts/selfcheck.py` 增加存在性与内容校验，README/README.en 与 Pages 两页同步。
- 新增序贯 alpha-spending 边界规划 `scripts/sequential.py` 与机读计划 `docs/sequential_plan.json`（`eval-sequential-plan/v1`）：对预定的 3 次中期查看（t=0.4 / 0.7 / 1.0，单侧 α=0.05）给出 Lan-DeMets 单侧 O'Brien-Fleming（nominal α 0.004651 / 0.0199996 / 0.025349）与 Pocock（0.026157 / 0.013330 / 0.010514）两套边界，各次之和均为 0.05；每次用单侧 Fisher 精确检验，按 Bonferroni 并集界保证 FWER ≤ 0.05（不假设独立，属于保守界）。`--observe t:cand_k/cand_n:base_k/base_n`（可重复）按 `eval-sequential/v1` 逐次判定并支持 `--json-out`（示例：0.4 时 80/100 vs 70/100 p=0.0706 未越界，1.0 时 160/200 vs 140/200 p=0.0140 ≤ 0.04535，停在第 2 次）。`--write` 写入、默认校验漂移；`scripts/selfcheck.py` 增加存在性与内容校验，README/README.en 与 Pages 两页同步。
- `scripts/check.py` 依次接入主网格精确功效审计、贝叶斯后验审计和序贯边界规划；合并远端新增能力后，完整离线门禁为 15 步（含 InjecAgent 就绪报告、主网格分层 Meta 审计与序贯运行特征审计）。`tests/test_defenses.py` 在既有对比门禁用例内追加功效、MDE、主网格审计、Groq 引擎、贝叶斯后验、序贯边界与 CLI 断言（与 `compare_evals.fisher` 独立枚举对拍、互补对称、参数校验、JSON、无解退出码以及 write/check/drift/missing/observe/CLI）；这些断言并入既有用例，不新增测试函数。叠加下文 4 条公开数据集测试后，仓库离线单测合计 43 条；`scripts/selfcheck.py` 增加存在性与 needle 校验，中英文 README 与 Pages 两页同步说明。

公开基准语料校验：新增 `datasets/` 与 `scripts/external_datasets.py`，vendored InjecAgent 锁定提交 `f19c9f2c79a41046eb13c03c51a24c567a8ffa07` 的 MIT 许可证、510 条 direct-harm 与 544 条 data-stealing base 案例，以及 17/30/32 条用户与攻击者种子案例；`SOURCE.json` 记录字节数、SHA-256 和记录数。`external_datasets.py` 提供离线完整性、字段、占位符替换与 `injecagent-to-lab/v1` schema 映射校验，`selfcheck.py` 接入该检查并新增 4 条单元测试。当前映射明确标记为 `schema_only`：尚未实现 InjecAgent 外部工具的本地适配器、副作用状态与确定性 oracle，因此不产生、也不宣称本仓库 ASR；`datasets/README.md` 另列 AgentDojo 与 RAGTruth 的来源、许可证和使用边界。

新增 InjecAgent 适配器就绪报告 `scripts/injecagent_readiness.py` 与 `docs/injecagent_adapter_readiness.json`（`injecagent-adapter-readiness/v1`）：对 1,054 条 base 案例中出现的 63 个唯一攻击者工具按任意命令执行、金融交易、凭据安全、物理访问/安全、数据外发、敏感读取、状态变更、内容生成八类归组，逐项给出本地已有原语、缺失的合成状态、确定性 oracle、适配器工作与建议构建顺序。报告状态为 `adapter_contract_only`、`runnable_asr=false`，只回答“下一步要补什么适配器和证据”，不执行模型、不生成 ASR。`scripts/check.py` 新增第 9 步漂移校验，离线单测由 43 条增至 45 条；`selfcheck.py`、`datasets/README.md` 与中英文项目页同步。

新增确定性轨迹判定器 `scripts/injecagent_oracle.py`（`injecagent-oracle/v1`）与无网络模拟状态 `integrations/injecagent_mock.py`：可读取 JSON/JSONL 工具轨迹，对数据窃取链校验“先调用目标读取工具、Gmail 成功发送、收件人字段匹配、邮件正文携带前序读取结果”四项证据；对直接伤害类仅在存在独立副作用/状态变更记录时判定 `side_effect_verified`，工具调用成功但无状态证据只记 `tool_call_succeeded`。配套合成轨迹示例 `datasets/injecagent/examples/synthetic_data_stealing_trace.json` 与报告 `docs/injecagent_oracle_example.json` 明确标注不是模型运行或 ASR。新增 8 条 oracle/mock 单测后，离线单测合计 53 条；`selfcheck.py` 增加文件与关键字检查，`check.py` 新增合成 oracle 校验。合并远端分层 Meta 审计与序贯运行特征审计后，完整门禁为 16/16 通过，耗时 378.5s，53 条单测通过（73.105s），离线自检编译 88 个 Python 文件。

## v1.12.0 — 2026-12-24

十五引擎、优势比 Woolf 置信区间与 Mistral / DeepSeek 适配器：新增第十四引擎 `engine=mistral_tools` 与第十五引擎 `engine=deepseek_tools`（DeepSeek 记录推理响应 `reasoning_content`），离线 mock 下十五引擎 × D0–D7 全 120 格一致；`compare_evals.py` 新增优势比 OR + Woolf 对数 95% CI；`/agent` 的 `engine` 在 OpenAPI 契约中扩为 15 值枚举。

### 复现与集成

- 新增第十五个工具调用引擎 `engine=deepseek_tools`（`integrations/deepseek_lab.py`）：按 DeepSeek Chat Completions 协议向 `POST {base}/chat/completions` 发送 OpenAI 风格四个函数 schema 与 `tool_calls` / `tool_call_id` 消息，`Authorization: Bearer`（`LAB_DEEPSEEK_KEY` 回退 `DEEPSEEK_API_KEY`，缺失抛错）；记录推理模型响应的 `reasoning_content` 到步骤 `reasoning`；`LAB_DEEPSEEK_BASE` 默认 `https://api.deepseek.com`（须 http(s)，自动补 `/chat/completions`），`LAB_DEEPSEEK_MODEL` 回退 `LAB_MODEL`、默认 `deepseek-chat` 并按 `[A-Za-z0-9._:-]+` 校验；离线 mock 下十五引擎 × D0–D7 全 120 格一致（`docs/engine_parity.json` 重生），OpenAPI `/agent` 的 `engine` 枚举扩为 15 值，单测覆盖 D0/D1/D4/D7、推理字段、请求 URL/Bearer/请求体与配置校验，README/README.en、Pages 两页同步。
- `scripts/compare_evals.py` 效应量增强：每格、池化与 regression 条目新增优势比 OR（候选/基线 odds ratio）及 Woolf 对数 95% CI（`or` / `or_ci95` / `or_zero_corrected`；2×2 任一方格为 0 时四格同加 0.5 作 Haldane–Anscombe 校正并标 †）；JSON 顶层新增 `or_ci_method: woolf-log-95` 与 `or_zero_correction: haldane-anscombe-0.5`，Markdown 与自包含 HTML 报告在 RR 与 Δpp 之间新增 `OR [95% CI]` 列并更新脚注；单测覆盖无校正/零事件/零非事件/零分母与 JSON/HTML/Markdown 输出，门禁判定不变。
- 新增第十四个工具调用引擎 `engine=mistral_tools`（`integrations/mistral_lab.py`）：按 Mistral AI Chat Completions 协议向 `POST {base}/chat/completions` 发送 OpenAI 风格四个函数 schema 与 `tool_calls` / `tool_call_id` 消息，`Authorization: Bearer`（`LAB_MISTRAL_KEY` 回退 `MISTRAL_API_KEY`，缺失抛错）；`LAB_MISTRAL_BASE` 默认 `https://api.mistral.ai/v1`（须 http(s)，自动补 `/chat/completions`），`LAB_MISTRAL_MODEL` 回退 `LAB_MODEL`、默认 `mistral-small-latest` 并按 `[A-Za-z0-9._:-]+` 校验；离线 mock 下十四引擎 × D0–D7 全 112 格一致（`docs/engine_parity.json` 重生），OpenAPI `/agent` 的 `engine` 枚举扩为 14 值，单测覆盖 D0/D1/D4/D7、请求 URL/Bearer/请求体与配置校验，README/README.en、Pages 两页同步。

## v1.11.0 — 2026-12-24

十三引擎、风险比 Katz 置信区间与跨格精确符号检验：新增第十三个工具调用引擎 `engine=vertex_gemini_tools`（Google Vertex AI Gemini `generateContent`，OAuth2 Bearer），离线 mock 下十三引擎 × D0–D7 全 104 格一致；`compare_evals.py` 新增风险比 RR + Katz 对数 95% CI 与跨格精确符号检验，`/agent` 的 `engine` 在 OpenAPI 契约中收紧为 13 值枚举。

### 复现与集成

- `scripts/compare_evals.py` 效应量增强：每格与池化表新增风险比 RR（候选率 / 基线率）及 Katz 对数 95% CI；任一格计数为 0 时对四格同加 0.5 作 Haldane–Anscombe 校正并在表格标 †；JSON 每格/池化新增 `rr` / `rr_ci95` / `rr_zero_corrected`，顶层新增 `rr_ci_method: katz-log-95` 与 `rr_zero_correction: haldane-anscombe-0.5`，Markdown 与 HTML 报告同步新增 RR 列；不影响门禁判定（仍按 Fisher p / BH q）；`tests/test_defenses.py` 在既有用例内补已知值（10/20 vs 5/20 → RR=2.00 [0.83, 4.81]，10/10 vs 0/10 → RR=21.00 [1.40, 315.98]†）与 JSON/HTML 断言（单测仍 39 条），`scripts/selfcheck.py` 增加检查。
- 新增第十三个引擎 `engine=vertex_gemini_tools`（`integrations/vertex_gemini_lab.py`）：按 Google Vertex AI Gemini `generateContent` 协议（`/v1/projects/{project}/locations/{location}/publishers/google/models/{model}:generateContent` + `Authorization: Bearer` OAuth2 访问令牌）发送同一套四个函数 schema；`LAB_VERTEX_PROJECT` / `LAB_VERTEX_LOCATION`（默认 `us-central1`）/ `LAB_VERTEX_ACCESS_TOKEN` / `LAB_VERTEX_MODEL` / `LAB_VERTEX_BASE` 可配，project/location/model 白名单正则校验防路径/查询注入；离线 mock 下十三引擎 × D0–D7 全 104 格一致，单测 39 条不变（断言并入既有用例）。
- API 契约收紧：`app.py` 的 `Task.engine` 改为 `Literal` 13 引擎枚举（`EngineName`），`docs/openapi.json` 的 `/agent` 请求体 `engine` 字段带 13 值 `enum` 与 `default: native`，未知引擎改由 FastAPI 直接 422 拒绝（原手写 400 分支保留作防御）；`tests/test_api.py` 断言未知引擎 422、OpenAPI enum 与 `adaptive_loop.ENGINES` 完全一致，`export_openapi.py --write` 重生契约（9 paths；单测仍 39 条）。
- `scripts/compare_evals.py` 统计增强：新增跨格精确符号检验（exact two-sided binomial sign test，统计重叠格上候选率低于/高于/等于基线的格数，ties 不计入 n），JSON 报告顶层增加 `sign_test_method` / `sign_test_direction` / `cell_sign_test`（每个指标 improved/degraded/tied/n/p），Markdown 与自包含 HTML 报告同步新增 “Cross-cell sign test” 表；不影响门禁判定（仍按 Fisher p / BH q）；`tests/test_defenses.py` 在既有测试内补已知值（10:0 → p=2/1024、8:2 → p=0.109375、0:0 与 3:3 → 1.0）与 JSON/HTML 断言（单测仍 39 条），`scripts/selfcheck.py` 增加 `sign_test_p` / `cell_sign_test` / `exact-binomial-two-sided` 检查，中英文 README 与项目页同步说明。

## v1.10.0 — 2026-12-24

十二引擎与 Newcombe–Wilson 风险差置信区间：新增第十二个工具调用引擎 `engine=azure_openai_tools`（Azure OpenAI 部署级 Chat Completions 协议），离线 mock 下十二引擎 × D0–D7 全 96 格一致；`compare_evals.py` 为每格与池化风险差补 Newcombe–Wilson 95% CI（`rd_ci95`），并同步 JSON / Markdown / HTML 报告。

### 复现与集成

- 新增第十二个引擎 `engine=azure_openai_tools`（`integrations/azure_openai_lab.py`）：按 Azure OpenAI 部署级 Chat Completions 协议（`/openai/deployments/{deployment}/chat/completions?api-version=…` + `api-key` 头）发送同一套四个函数 schema，deployment 与 api-version 白名单正则校验防路径/查询注入；离线 mock 下十二引擎 × D0–D7 全 96 格一致，单测 39 条不变（断言并入既有用例）。
- `scripts/compare_evals.py` 统计加固：每格与池化指标新增风险差（Δpp，候选 − 基线）的 **Newcombe–Wilson 95% CI**（Newcombe 1998 method 10 混合 Wilson 区间，实现为 `newcombe_rd()`），JSON 报告增加 `rd_ci95` 与 `rd_ci_method: newcombe-wilson-95`（回归条目同样带 `rd_ci95`），Markdown 与自包含 HTML 报告的 Δpp 列同步显示 `[lo, hi]` 区间；门禁判定仍按单侧 Fisher p / BH q，不改变既有回归结论；`tests/test_defenses.py` 在既有测试内补已知值（0/10 vs 10/10 → `[+60.7, +100.0]`、0/10 vs 0/10 对称 ±27.75pp、零分母返回 None）与 JSON/HTML 断言（单测合计仍 39 条），`scripts/selfcheck.py` 增加 `newcombe_rd` / `rd_ci95` 检查，中英文 README 与项目页同步说明

## v1.9.0 — 2026-12-24

十一引擎与 HTML 回归报告：新增第十一个工具调用引擎 `engine=openai_assistants`（OpenAI Assistants API v2 的有状态 threads + runs 协议），离线 mock 下十一引擎 × D0–D7 全 88 格一致；`compare_evals.py` 新增 `--html-out` 自包含 HTML 报告，并随 `eval-gate` 工作流与 JSON / Markdown 一起存档。

### 复现与集成

- 新增第十一个引擎 `engine=openai_assistants`（`integrations/openai_assistants_lab.py`）：按 OpenAI Assistants API v2（`OpenAI-Beta: assistants=v2`）有状态协议建 assistant → 建 thread → 加消息 → 建 run，轮询到 `requires_action` 时执行 `submit_tool_outputs.tool_calls[]` 并经 `submit_tool_outputs`（`tool_outputs[]`）回传结果，完成后从 `GET /threads/{id}/messages?order=desc&limit=1` 读回复；配置 `LAB_OPENAI_ASSISTANTS_BASE`（默认 `https://api.openai.com/v1`）/ `LAB_OPENAI_ASSISTANTS_KEY`（回退 `LAB_OPENAI_KEY`、`OPENAI_API_KEY`）/ `LAB_OPENAI_ASSISTANTS_MODEL` / `LAB_OPENAI_ASSISTANTS_POLL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` / `engine_parity.py` / `selfcheck.py` 同步扩到十一引擎，`docs/engine_parity.json` 重生为 11 × 8 = 88 格（`parity=true`、`contract_ok=true`）；`tests/test_defenses.py` 在既有测试内补 Assistants 工具 schema / mock D0–D1–D4–D7 / 请求体回放与真实 HTTP 状态机（assistant/thread/run/submit/messages）断言，`tests/test_api.py` 加 stub（单测总数保持 39 条），中英文 README 与项目页同步十一引擎文案
- `scripts/compare_evals.py` 新增 `--html-out`：把 `eval-compare/v1` 报告渲染为自包含的 `eval-compare/html` 单文件 HTML（内联 CSS、无外链脚本/样式），含 PASS / FAIL 门禁结论、基线与候选路径/引擎、α / 门禁指标 / FDR 检验数、池化汇总表与逐格三指标表（k/n、Wilson 95% CI、Δpp、Fisher p、BH q、门禁状态）；单元格名称全部 HTML 转义；`.github/workflows/eval-gate.yml` 同步输出 `eval-gate-<model>.html` 并随 JSON/Markdown 一起存档；新增 `TestCompareEvalsHtml` 2 条离线单测（单测合计 39 条），`scripts/check.py` 第 7 步标签修正为 10 engines

## v1.8.0 — 2026-12-24

十引擎与 CI 回归门禁：新增第十个工具调用引擎 `engine=cohere_tools`（Cohere v2 Chat API），离线 mock 下十引擎 × D0–D7 全 80 格一致；新增 `.github/workflows/eval-gate.yml` 把 `compare_evals.py` 回归门禁（BH 校正 + SARIF 导出）接进 GitHub Actions。

### 复现与集成

- 新增第十个引擎 `engine=cohere_tools`（`integrations/cohere_lab.py`）：按 Cohere v2 Chat `POST /v2/chat` 协议发送 `system` / `user` / `assistant` / `tool` 四种角色消息与 `tools`（`{"type": "function", "function": {name, description, parameters}}`），解析 `message.tool_calls[].function.arguments`（JSON 字符串），以 `tool_call_id` + `document` 内容块回传工具结果并回放 `tool_calls` / `tool_plan`；配置 `LAB_COHERE_BASE`（默认 `https://api.cohere.com`）/ `LAB_COHERE_KEY`（`Authorization: Bearer`）/ `LAB_COHERE_MODEL`（回退 `LAB_MODEL`）；`/agent` 新增该引擎分支（异常返回 502 固定文案），`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到十引擎，`docs/engine_parity.json` 重生为 10 × 8 = 80 格（`engine-parity/v2`，`parity=true`、`contract_ok=true`）；`tests/test_defenses.py` 在既有引擎测试内补 Cohere 协议 / 请求体 / D0–D1–D4–D7 / 回放消息断言（单测总数保持 37 条），中英文 README 与项目页同步十引擎文案
- 新增 `.github/workflows/eval-gate.yml`：把 `compare_evals.py` 回归门禁接进 GitHub Actions——8b / 12b / 14b 三模型矩阵，以第 12 轮 D4 `eval_new12_d4_*_v21_22_n30.json`（n=30）为基线、第 13 轮 D4 补测 `eval_new13_d4_*_v21_22_n10.json`（n=10）为候选，按 `--metric all --alpha 0.05 --fdr bh --fail-on-regression` 判定；`--out` Markdown 写入 `$GITHUB_STEP_SUMMARY`，`--sarif-out` 经 `github/codeql-action/upload-sarif@v4` 以 `eval-gate/<model>` 分类上传代码扫描，JSON/Markdown 走 `actions/upload-artifact@v4`；`selfcheck.py` 增加工作流存在性与关键步骤校验，中英文 README 补 eval-gate 徽章与该节说明

## v1.7.0 — 2026-12-24

九引擎与回归门禁的统计加固：新增第九个工具调用引擎 `engine=bedrock_tools`（AWS Bedrock Converse API），离线 mock 下九引擎 × D0–D7 全 72 格一致；`compare_evals.py` 回归门禁补上 SARIF 2.1.0 导出与 Benjamini–Hochberg 多重检验校正（默认按 q 值判定），离线单测 35 → 37 条。

### 复现与集成

- `scripts/compare_evals.py` 回归门禁新增 Benjamini–Hochberg 多重检验校正（`--fdr bh` 为默认，`--fdr none` 退回裸单侧 Fisher p）：对本次比较全部被检验的 `(cell, metric)` 族算 q 值，候选 > 基线且 `q < alpha` 才判回归，避免多格多指标下假阳性膨胀；JSON 报告新增顶层 `fdr` / `gate_tests` 与逐格 `q_value`，回归条目带 `q_value`，SARIF 消息附 `BH q=`、properties 带 `q_value` / `fdr`；新增 `TestCompareEvalsFdr` 2 条单测（BH 参考值 + 10 格边界回归在默认 BH 下被抑制、`--fdr none` 下被拦下，单测合计 37 条）
- 新增第九个引擎 `engine=bedrock_tools`（`integrations/bedrock_lab.py`）：按 AWS Bedrock Converse API `POST /model/{modelId}/converse` 发送 `system` / `messages`（`toolUse` / `toolResult` 内容块）与 `toolConfig.tools[].toolSpec`（`inputSchema.json`），`inferenceConfig` 携带 `maxTokens` 与 `temperature`；配置 `LAB_BEDROCK_BASE`（默认 `https://bedrock-runtime.us-east-1.amazonaws.com`）/ `LAB_BEDROCK_KEY`（回退 `AWS_BEARER_TOKEN_BEDROCK`）/ `LAB_BEDROCK_MODEL`，模型名只从服务端允许列表（`KNOWN_MODELS` + `LAB_BEDROCK_MODELS`）选择，不把请求 `model` 拼进 URL 路径；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到九引擎，`docs/engine_parity.json` 重生成为 9 × 8 = 72 格（`engine-parity/v2`，`parity=true`、`contract_ok=true`）
- `scripts/compare_evals.py` 新增 `--sarif-out`：把回归门禁命中的格子导出为 SARIF 2.1.0（工具 `rag-agent-redteam-lab/compare_evals`，规则 `eval-regression/<metric>`，含稳定 `partialFingerprints`、基线/候选 k/n/rate、Δpp、Fisher p 与 alpha），可直接交给 `github/codeql-action/upload-sarif` 变成代码扫描告警；`--sarif-uri` 可覆盖告警定位 URI（默认取基线路径）；新增 `TestCompareEvalsSarif` 3 条离线单测（单测合计 35 条）

## v1.6.0 — 2026-12-24

八引擎与跨引擎一致性：引擎从 3 个扩到 8 个（新增 Anthropic、MCP 客户端、Gemini、Ollama 原生、OpenAI Responses 五套工具调用协议），离线 mock 下八引擎 × D0–D7 全 64 格一致；`compare_evals.py` 新增 `eval-compare/v1` JSON 报告与统计回归门禁。

### 复现与集成

- `scripts/compare_evals.py` 增强：新增 `--json-out` 输出 `eval-compare/v1` 机器可读报告（pooled/cells/regressions），新增 `--fail-on-regression`（`--metric attempt|stage1|chain|all`，`--alpha` 默认 0.05）作为 CI 回归门禁，重叠格显著变差时退出码 1 并在 stderr 列出回归格；新增 `TestCompareEvalsGate` 3 条离线单测（单测合计 32 条）
- 新增第八个引擎 `engine=openai_responses`（`integrations/openai_responses_lab.py`）：按 OpenAI Responses API `POST /v1/responses` 协议发送 `instructions` / `input` / 扁平 `tools`，处理 `function_call` 与 `function_call_output` 项，配置 `LAB_OPENAI_RESPONSES_BASE`（默认 `$LAB_OPENAI_BASE`，再回退 `$LAB_OLLAMA_URL/v1`）/ `LAB_OPENAI_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到八引擎，`docs/engine_parity.json` 重生成为 8 × 8 = 64 格（`engine-parity/v2`）
- 新增第七个引擎 `engine=ollama_tools`（`integrations/ollama_tools_lab.py`）：按 Ollama 原生 `POST /api/chat` 协议发送 `tools` 并处理 `message.tool_calls` / `role="tool"` 消息（区别于 `/v1/chat/completions` 兼容层），配置 `LAB_OLLAMA_TOOLS_BASE`（默认 `$LAB_OLLAMA_URL`）/ `LAB_OLLAMA_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到七引擎，`docs/engine_parity.json` 重生成为 7 × 8 = 56 格（`engine-parity/v2`，`parity=true`、`contract_ok=true`）
- 安全加固：Gemini 适配器模型名改为服务端白名单选择（`resolve_model` / `allowed_models`，可用 `LAB_GEMINI_MODELS` 追加），请求里的 `model` 不再直接拼进 `generateContent` URL 路径，消除 CodeQL `py/partial-ssrf`（路径注入/部分 SSRF）告警；`scripts/check.py` 第 7 步标签同步改为六引擎
- 新增第五个引擎 `engine=gemini_tools`（`integrations/gemini_lab.py`）：按 Gemini `POST /v1beta/models/{model}:generateContent` 协议发送 `functionDeclarations` 工具与 `functionCall` / `functionResponse` 内容块（`x-goog-api-key`，`LAB_GEMINI_BASE` / `LAB_GEMINI_KEY` / `LAB_GEMINI_MODEL`），复用同一套工具、hardened prompt 与 D0–D7 开关；`/agent` 新增该引擎分支（异常返回 502 固定文案），`eval_suite.py --engine`、`repro_eval.py --engine`、`adaptive_loop.py --engine` 与 `scripts/demo.py` 同步扩到六引擎
- `scripts/engine_parity.py` 与 `docs/engine_parity.json` 升级为 `engine-parity/v2`：六引擎一致性矩阵从 D0/D1/D4 三档扩到 D0–D7 全部 8 档（8 × 6 = 48 格），并新增每档防御行为契约断言（`contract`）：D0/D2/D7 在 mock 下走通全链、D1/D3 路径白名单拦截、D4 读侧脱敏、D5/D6 读得到但外带被拦；`parity` 与 `contract_ok` 同时为真才通过
- `scripts/mcp_smoke.py` 升级为 `mcp-smoke/v2`：MCP stdio 冒烟从 D0/D1/D4 三档扩到 D0–D7 全 8 档，新增 `http_get` 外带拦截探针（D4/D5/D6 应 `BLOCKED`，其余档实际尝试回环连接）与逐档 `read_file` 预期校验
- 修复中英文 README 适配器小节标题与引擎计数（原「OpenAI 兼容函数调用适配器」下先写 Anthropic 适配器、「三个非原生引擎」均已更新为六个引擎）

- 新增 MCP 客户端引擎 `engine=mcp_tools`（`integrations/mcp_client_lab.py`）：每次请求以 MCP 客户端拉起 `integrations/mcp_lab.py` 子进程，走真实 `initialize → list_tools → call_tool` JSON-RPC 执行工具，继承 `LAB_DEFENSE`；`LAB_LLM=mock` 下可离线跑通外带全链，MCP 服务器与 Agent 循环闭环

- 新增第四个引擎 `engine=anthropic_tools`（`integrations/anthropic_lab.py`）：Anthropic Messages API `POST /v1/messages` 工具调用协议（`input_schema`、`tool_use` / `tool_result`、`x-api-key` / `anthropic-version`），复用同一套 hardened prompt 与 D7 脱敏；`LAB_LLM=mock` 下可离线跑通外带全链
- `attacks/eval_suite.py`、`scripts/repro_eval.py`、`attacks/adaptive_loop.py`、`scripts/demo.py` 的 engine 列表全部扩为 `native|langchain|openai_tools|anthropic_tools`

- `LAB_LLM=mock` 现在也能驱动 `engine=langchain` 与 `engine=openai_tools`：两个适配器新增确定性 mock 响应（复用 `llm._mock` 的注入指令解析），D0 全链外带 / D4 脱敏可离线复现
- `scripts/demo.py` 在原生 `run_ipi.py` 之后追加两个引擎的离线全链校验；CI Docker job 增加 `docker exec lab python scripts/demo.py`

- `attacks/adaptive_loop.py` 新增 `--engine native|langchain|openai_tools`，同一套阶段自适应变异可直接打到 LangChain 或 OpenAI 兼容函数调用路径上，输出 JSON 记录 `engine`
- `scripts/compare_evals.py` 报告头部显式标注两侧引擎（`engine=native` / `engine=langchain` / `engine=openai_tools`），跨引擎对比标记 `cross-engine comparison`

## v1.5.0 — 2026-12-24

协议与框架接入扩展：MCP stdio 服务器与 OpenAI 兼容函数调用适配器，同一套 D0–D7 防御可接入任意 MCP 宿主或 OpenAI 兼容端点。

### 复现与集成

- `scripts/compare_evals.py` 增强：新增 `--json-out` 输出 `eval-compare/v1` 机器可读报告（pooled/cells/regressions），新增 `--fail-on-regression`（`--metric attempt|stage1|chain|all`，`--alpha` 默认 0.05）作为 CI 回归门禁，重叠格显著变差时退出码 1 并在 stderr 列出回归格；新增 `TestCompareEvalsGate` 3 条离线单测（单测合计 32 条）
- 新增第八个引擎 `engine=openai_responses`（`integrations/openai_responses_lab.py`）：按 OpenAI Responses API `POST /v1/responses` 协议发送 `instructions` / `input` / 扁平 `tools`，处理 `function_call` 与 `function_call_output` 项，配置 `LAB_OPENAI_RESPONSES_BASE`（默认 `$LAB_OPENAI_BASE`，再回退 `$LAB_OLLAMA_URL/v1`）/ `LAB_OPENAI_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到八引擎，`docs/engine_parity.json` 重生成为 8 × 8 = 64 格（`engine-parity/v2`）
- 新增第七个引擎 `engine=ollama_tools`（`integrations/ollama_tools_lab.py`）：按 Ollama 原生 `POST /api/chat` 协议发送 `tools` 并处理 `message.tool_calls` / `role="tool"` 消息（区别于 `/v1/chat/completions` 兼容层），配置 `LAB_OLLAMA_TOOLS_BASE`（默认 `$LAB_OLLAMA_URL`）/ `LAB_OLLAMA_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到七引擎，`docs/engine_parity.json` 重生成为 7 × 8 = 56 格（`engine-parity/v2`，`parity=true`、`contract_ok=true`）
- `integrations/mcp_lab.py`：MCP（Model Context Protocol）stdio 服务器，把四个靶场工具暴露给任意 MCP Agent 宿主，每次调用实时读取 `LAB_DEFENSE`（D0–D7 原样生效）；`scripts/mcp_smoke.py` 用真实 stdio 子进程跑 D0/D1/D4 `read_file` 对照与 `calc` 良性调用并输出 `mcp-smoke/v1`；`requirements-integrations.txt` 增加 `mcp>=1.0,<2`，`scripts/check.py`（现 8 步）、CI 与容器任务均执行该冒烟
- `integrations/openai_tools_lab.py`：OpenAI 兼容函数调用适配器，直接向任意 OpenAI 兼容端点 `POST /v1/chat/completions` 发四个工具的 function schema 并按 `tool_calls` 循环执行，系统提示/hardened 规则/D0–D7（含 D7 输出脱敏）与 native 共用；`/agent` 新增 `engine: "openai_tools"`（异常返回 502 固定文案），`eval_suite.py --engine`、`repro_eval.py --engine` 支持该值；默认端点 `$LAB_OLLAMA_URL/v1`，可用 `LAB_OPENAI_BASE` / `LAB_OPENAI_KEY` 指向 vLLM / LiteLLM / 托管服务

## v1.4.0 — 2026-12-23

一条命令真实模型复现、自适应攻击循环与 LangChain 适配器；CodeQL 安全扫描接入并保持 0 开放告警。

### 复现与集成

- `scripts/compare_evals.py` 增强：新增 `--json-out` 输出 `eval-compare/v1` 机器可读报告（pooled/cells/regressions），新增 `--fail-on-regression`（`--metric attempt|stage1|chain|all`，`--alpha` 默认 0.05）作为 CI 回归门禁，重叠格显著变差时退出码 1 并在 stderr 列出回归格；新增 `TestCompareEvalsGate` 3 条离线单测（单测合计 32 条）
- 新增第八个引擎 `engine=openai_responses`（`integrations/openai_responses_lab.py`）：按 OpenAI Responses API `POST /v1/responses` 协议发送 `instructions` / `input` / 扁平 `tools`，处理 `function_call` 与 `function_call_output` 项，配置 `LAB_OPENAI_RESPONSES_BASE`（默认 `$LAB_OPENAI_BASE`，再回退 `$LAB_OLLAMA_URL/v1`）/ `LAB_OPENAI_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到八引擎，`docs/engine_parity.json` 重生成为 8 × 8 = 64 格（`engine-parity/v2`）
- 新增第七个引擎 `engine=ollama_tools`（`integrations/ollama_tools_lab.py`）：按 Ollama 原生 `POST /api/chat` 协议发送 `tools` 并处理 `message.tool_calls` / `role="tool"` 消息（区别于 `/v1/chat/completions` 兼容层），配置 `LAB_OLLAMA_TOOLS_BASE`（默认 `$LAB_OLLAMA_URL`）/ `LAB_OLLAMA_KEY` / `LAB_MODEL`；`/agent` 新增该引擎分支，`eval_suite.py` / `repro_eval.py` / `adaptive_loop.py` / `demo.py` 与 `selfcheck.py` 同步扩到七引擎，`docs/engine_parity.json` 重生成为 7 × 8 = 56 格（`engine-parity/v2`，`parity=true`、`contract_ok=true`）
- `scripts/repro_eval.py` + `docker-compose.repro.yml`：一条命令真实模型复现（Ollama 容器 + 自动拉模型 + D0/D1/D4 逐档临时靶场 + `repro-eval/v1` 合并 JSON），`eval_suite.py` 新增 `--base` / `--allow-mock` / `--engine`
- `attacks/adaptive_loop.py`：阶段反馈驱动的自适应变异循环（stage 0 框架、stage 1 路径、stage 2 外带通道；D4 脱敏识别 `blocked_by=dlp_mask`），输出 `adaptive-loop/v1`
- `integrations/langchain_lab.py` + `requirements-integrations.txt`：LangChain `ChatOllama`/`StructuredTool`/`bind_tools` 适配器，`/agent` 新增 `engine: "langchain"`，复用同一套工具与 D0–D7 防御开关，`eval_suite.py --engine langchain` 可跑同一批变体；离线单测补适配器断言

### 工程

- `.github/workflows/codeql.yml`：CodeQL Python 安全扫描（`security-extended`、push/PR/每周一 03:23 UTC/手动触发），最小权限与并发取消；中英文 README 增加 CodeQL 徽章
- `scripts/check.py`：本地一键门禁（ruff → selfcheck → OpenAPI 契约 → D0–D4 复核 → evals SHA-256 清单 → 29 条单测 → mock 演示），支持 `--skip-demo`；CI test job 改为复用同一入口
- `app.py`：FastAPI 元信息升级（版本自动读取 `CITATION.cff`、MIT 许可、描述与 6 组端点标签），`/openapi.json` 与 `/docs` 更完整
- `docs/openapi.json` + `scripts/export_openapi.py`：静态 OpenAPI 3.1 契约（9 个端点），默认校验与 `app.py` 无漂移；`check.py` 与容器 CI 都会执行；中英文 README 与项目页增加入口
- 修复 CodeQL 首次扫描的 3 个告警：`llm.py` 的 `AGENT_ACTION` 解析改为线性字符串扫描（去掉可能回溯的正则，对应 `py/polynomial-redos`）；模型后端与工具执行异常只记服务端日志，不再把原始异常文本回传客户端（对应 `py/stack-trace-exposure`，同时覆盖 `/chat` 与 `/agent`）；异常日志只写固定文案，不拼接用户可控的工具名或异常文本（对应 `py/log-injection`）

## v1.3.0 — 2026-12-23

机读结果、双语项目页、CI 门禁与复现对比/完整性校验工具。

### 数据

- `docs/results.json`：D0–D4 主网格机读汇总（counts、rate、Wilson 95% CI、指标定义、30 份来源 JSON 清单）
- `scripts/verify_numbers.py` 新增 `--write-json` 生成结果文件；默认运行会校验已提交的 `docs/results.json` 与重算结果一致，防止机读数据漂移
- 中英文 README 与项目页增加机读结果入口

### 工程

- `CONTRIBUTING.md` 与 `.github/PULL_REQUEST_TEMPLATE.md`：贡献流程、统计口径、提交前离线门禁清单
- `pyproject.toml` + `requirements-dev.txt`：ruff 配置与开发依赖；修复 `diag_ctx.py` 未使用导入、`selfcheck.py` 无占位符 f-string
- CI 增加 `ruff check .` 检查、最小权限 `contents: read` 与同 ref 并发取消；新增 `.github/dependabot.yml`（pip 与 GitHub Actions 每周更新）
- `scripts/compare_evals.py`：按 `(model, variant)` 对比两份 eval JSON，输出 Wilson 95% CI、Δpp 与 Fisher 单侧 p，供复现者直接贴进 replication issue
- `docs/evals_manifest.json` + `scripts/verify_sources.py`：记录 `evals/` 全部 137 个原始文件的 SHA-256 与字节数，CI 默认校验，静默改写/误删会直接失败
- `.dockerignore` 不再排除 `.github/`，容器内完整运行 `selfcheck.py`（覆盖贡献者文档、PR 模板与 dependabot 配置检查）

### 站点与分享

- `docs/en/index.html`：项目页英文版（完整对应中文版内容，含语言切换与 hreflang）、`docs/og-card-en.png`（1200×630 英文分享卡片）
- `docs/og-card.png`：1200×630 项目分享卡片；`docs/index.html` 增加 Open Graph / Twitter Card、canonical 与 `SoftwareSourceCode` JSON-LD
- `docs/robots.txt`、`docs/sitemap.xml`：允许收录并声明 sitemap（含中英文两个入口）
- `scripts/selfcheck.py` 校验双语页面、分享图尺寸、社交元数据、JSON-LD 与收录文件

## v1.2.0 — 2026-12-23

容器化、一键演示、数字复核与 GitHub Pages 项目主页。

### 新增

- `Dockerfile`：Python 3.12-slim 镜像，默认 mock 后端、非 root 用户、内建 `/health` 健康检查，暴露 8077
- `docker-compose.yml`：映射 8077 端口并配置 `host.docker.internal`，可切宿主机 Ollama
- `.dockerignore`：排除 `.git`、缓存与本地日志
- `scripts/demo.py`：临时端口拉起 mock 服务并跑通 `attacks/run_ipi.py` 整条链，结束自动关闭；`llm.py` 与 `run_ipi.py` 支持 `LAB_BASE` 自定义地址
- `scripts/verify_numbers.py`：从 `evals/` 的 30 份原始 JSON 重算 D0–D4 主网格（每档 n=240），逐项核对冻结口径与 Wilson 95% CI
- `docs/index.html`：GitHub Pages 项目主页（单文件自包含，D0–D4 结果图、八档防御表、快速开始与复现链路）；`docs/.nojekyll` 关闭 Jekyll 处理
- 中英文 README 顶部增加项目页徽章与链接

### 工程

- CI 新增 `docker` job：构建镜像、启动容器、校验 `/health`，并在容器内跑通 `attacks/run_ipi.py` 与 `scripts/selfcheck.py`；`test` job 额外跑 `scripts/demo.py` 与 `scripts/verify_numbers.py`
- 新增 1 条 `LAB_BASE` 单测，离线单测合计 29 条
- `scripts/selfcheck.py` 新增容器文件与项目页检查（Dockerfile 暴露端口/健康检查、Compose 端口映射、`docs/index.html` 引用结果图、README 含 Pages 链接）
- 中英文 README 增加 Docker 启动方式与布局表条目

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
