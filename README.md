# CWE Code Review — Java & C/C++ (MR + Stock) Skill & RSI Workbench

本项目是基于 `gaussdb-bug-digger` 实战经验重构的新一代代码安全与缺陷检视工程，面向 **Java 与 C/C++** 完整 Git 仓库，同时覆盖 **MR 增量 Diff Review** 与 **存量代码 Review**，在**无运行时沙箱**约束下交付为可插拔进入公司内部 Agent 的自包含 Skill。

## 仓库结构

- **`skill/cwe-code-review/`**：唯一交付物。纯 Python 3 标准库确定性工具 + 结构化 MITRE CWE 库 + 语言不变量卡 + 离线编译态 ACE 记忆 + 渐进披露 Prompt 协议。
- **`workbench/`**：离线 6 维评测台与 3 级 RSI（Error Attribution + Anti-Overfit Hygiene + Pareto Holdout Gate）自进化工作台。
- **`tests/`**：端到端自动化验证测试（覆盖合成 Java / C++ Git 仓库 MR 与 Stock 流程、内存级补丁校验、Markdown/JSON 输出与 RSI 门禁）。

## 快速运行测试

```powershell
python -m unittest discover -s D:\lxm\code\cwe-code-review\tests -v
```
