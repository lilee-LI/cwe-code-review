# CWE Code Review — Java & C/C++ (MR + Stock) Skill & RSI Workbench

本项目是基于 `gaussdb-bug-digger` 实战经验重构的新一代代码安全与缺陷检视工程，面向 **Java 与 C/C++** 完整 Git 仓库，同时覆盖 **MR 增量 Diff Review** 与 **存量代码 Review**，在**无运行时沙箱**约束下交付为可插拔进入公司内部 Agent 的自包含 Skill。

## 仓库结构

- **`skill/cwe-code-review/`**：唯一交付物。纯 Python 3 标准库确定性工具 + 结构化 MITRE CWE 库 + 语言不变量卡 + 离线编译态 ACE 记忆 + 渐进披露 Prompt 协议。
- **`workbench/`**：离线 6 维评测台与 3 级 RSI（Error Attribution + Anti-Overfit Hygiene + Pareto Holdout Gate）自进化工作台。
- `tests/` 覆盖 Java、C/C++ 审查流程、Git 补丁校验、Markdown/JSON/SARIF 输出和 RSI 评分门槛。

## 当前验证结果

[换训练材料后的业务与性能盲测](workbench/benchmarks/rsi_r13/REPORT.md)记录两轮默认模型对照、复核为何低估真实开销、原样补丁的行为验证，以及可以单独试用的实验包。

[R12 跨文件业务与性能的逐步验证](workbench/benchmarks/rsi_r12/REPORT.md)使用默认 DeepSeek 模型，在三个此前未测的公开 PR 和三个带行为对照的 Java 仓库上分别记录发现、确认及正式交付。可查看[实际发送的源码](workbench/benchmarks/rsi_r12/inputs)、[带未完成状态的用户报告](workbench/benchmarks/rsi_r12/release_reports)及[经过解包验收的 Skill](workbench/benchmarks/rsi_r12/dist/cwe-code-review.skill)。

[R11 四个新公开 PR 的实际保留率](workbench/benchmarks/rsi_r11/REPORT.md)比较同一默认 DeepSeek 模型对同一批候选的两版复核。共同发现命中 3/15 项，旧版正式保留 1/3，实验提示保留 0/3，默认提示未替换。[本轮 Skill](workbench/benchmarks/rsi_r11/dist/cwe-code-review.skill)加入跨文件补证、实测计数冲突检查和经过 Git 核验的精确行编辑。

[R10 跨文件业务与性能审查](workbench/benchmarks/rsi_r10/REPORT.md) 记录 Java 重载解析、实际发送的源码、独立 MR 盲评及补丁行为复验。首次 Claude 成绩、相同回复的工程重放和 Codex 定向补证分别统计。

[默认 DeepSeek 模型的实测与新版 Skill](workbench/benchmarks/rsi_r10/deepseek/REPORT.md)包括同模型对照、公开 PR 和可重跑的 Java 补丁测试。

[R9 工程验收与 Claude 对照实验](workbench/benchmarks/rsi_r9/REPORT.md) 分开记录审查范围、补丁可用性、真实 PR 参考意见命中和新业务样例得分。MR 按请求的提交生成源码快照，补丁在临时副本上用 Git 核验。核验和渲染需要 Python 标准库与 Git。旧的候选文件应重新运行核验，再使用新的渲染器。

## 快速运行测试

```powershell
cd D:\lxm\code\cwe-code-review
python -m unittest discover -s tests -v
```
