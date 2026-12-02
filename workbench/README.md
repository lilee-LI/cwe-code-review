# Offline Eval & RSI Evolution Workbench

本目录保留在研发/实验机上，**不打入交付给公司内部 Agent 的 `skill/cwe-code-review/` 包内**。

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
