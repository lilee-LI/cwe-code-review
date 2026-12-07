# Offline Eval & RSI Evolution Workbench

本目录保留在研发/实验机上，**不打入交付给公司内部 Agent 的 `skill/cwe-code-review/` 包内**。

[R13 更换开发材料的两轮盲测](benchmarks/rsi_r13/REPORT.md)区分了初次发现、复核、正式报告和实测修复。它使用 Defects4J 和 JETO-Bench，并保留了独立的正常代码对照。

[R12 发现与复核实验](benchmarks/rsi_r12/REPORT.md)把常规业务与性能分开读，逐项对照原始提名、独立复核、真实报告和行为测试。主实验、改进源码组包后的复测、已见问题的开发实验分别统计。[匿名评分口径](benchmarks/rsi_r12/GRADING.md)与[可复验材料](benchmarks/rsi_r12/README.md)也保存在此处。

[R11 公开 PR 复核保留率](benchmarks/rsi_r11/REPORT.md)按机制追踪发现、复核和最终报告。四个新 PR 的主实验与针对已知失败的行为验证分别统计。[逐项归因](benchmarks/rsi_r11/audit.json)可区分未提名、复核删除和补丁拦截。

[R10 跨文件对照](benchmarks/rsi_r10/REPORT.md)使用四个独立 Java MR 和两个固定版本的公开 PR。可查看首次模型意见、未完成状态、相同回复的工程重放及单独的补证记录。

[DeepSeek 默认模型复测](benchmarks/rsi_r10/deepseek/REPORT.md)单独记录 `deepseek-v4.1-flash[1m]` 的首轮意见、实际通过的业务测试及事后复核。

[R9 验证记录](benchmarks/rsi_r9/REPORT.md) 提供冻结输入、Claude 逐例回执、独立 Git 检查和正常业务测试。评分器单列未完成会话，未标注行号显示为 `null`。定位命中率按有标注的问题计算。缺少核心指标或存在未完成会话时，自动晋升不通过。

## 1. 6 维自动化评测 (`eval/metrics_scorer.py`)

对开发集 / Holdout 集（严禁接触最终 200 Java + 200 C/C++ 盲测集）计算：
- **Precision / Recall / F1**（按语言 Java/C/C++ 与模式 MR/Stock 分桶）
- **CWE Exact Accuracy & Hierarchy-Aware Accuracy**
- **Localization Precision**（文件、符号、行号容差、Span IoU）
- **Comment Completeness Score**（CWE、定位、成因、触发样例、影响、修复建议、补丁完整度）
- **Static Patch Apply & Hazard-Cleared Rate**

## 2. 3 级离线 RSI 自进化闭环 (`rsi/`)

1. 运行 `error_attribution.py` 将失败样本自动归因到 8 类根因并产出 `DRAFT` 记忆/规则提案。
2. 经 `playbook_promoter.py` 执行两重硬门禁：
   - **反过拟合卫生校验**：严禁记忆条目包含具体仓库路径、文件名:行号、CVE 编号或题号字面量。
   - **Pareto Holdout Gate**：要求在独立 Holdout 集上至少 1 项核心指标净提升，且所有 5 项指标（F1 / CWE Exact / Loc Line / Comment / Repair Rate）零退化超过 `epsilon`。
3. 门禁通过后，原子晋升写入 `skill/cwe-code-review/memory/*.json`，形成下一版可直接交付的增强 Skill。
