# R9 审查能力实测

2026-12-04。起点为 `e8fe3ee` 的 v6-clean。交付范围包含 Git 版本取证、补丁和意见发布校验、CWE 目录，以及工作台评分修正。通用提示词和记忆使用独立的晋升决定。

## Git 范围与证据

在独立编写的 26 个小型 Git 工程验收中，原版通过 **10/26**，第一版修复通过 **21/26**，最终工程版通过 **26/26**。逐行预期取自 Git 提交或明确指定的工作区。26 个案例的源码、索引和引用均未被改动。[输入、预期及复验方法](intake/README.md) · [基线结果](intake/baseline.json) · [最终结果](intake/candidate.json)

原版将历史提交应有的 `return 36` 读成当前提交的 `return 48`。现在，基于提交的 MR 将指定 head 的普通 Git 文件复制到工作目录，取证、切片、补丁校验和渲染共用这份快照。无代码变化不扩大到全库，整文件删除保留旧行，错误引用和无效 stock 路径明确报错。外部补丁核对新增行与工作区原文。快照保留在工作目录供复核，大仓库需要相应的磁盘空间。快照不展开符号链接和子模块。

## 可直接使用的补丁

独立验收冻结 R6、R7 的全部 28 个历史案例，重放 49 个原始候选。其中 16 个有补丁。以 Git 能否原样接受最终 JSON 中的补丁为准。[逐案输入和输出哈希](audit/paired_final.json) · [计分说明与命令](audit/README.md)

| 同一批输入 | v6-clean | R9 工程版 |
|---|---:|---:|
| 发布的补丁 | 16 | 12 |
| 发布后 Git 能应用 | 8 | 12 |
| 标记可应用但 Git 拒绝 | 8 | 0 |
| 原本有效的 8 份中按原字节保留 | 8 | 8 |

新增的 4 份可用补丁均能在所指行上唯一还原编辑内容。工具重新生成差异格式，在隔离副本上用 Git 实际应用，并比较改后文本。最终结果保存验证过的 diff。其余 4 份未交付。该回放不证明历史补丁修复了对应缺陷。

意见发布需要显式证伪结论、置信度和与当前候选内容对应的核验记录。根因、提供的汇点及片段均对照源码。缺少有效证据或可用单文件补丁的候选在 JSON 中保留原因，报告标记未完成。同文件、同 CWE 的独立代码修改可分别交付。

## Claude 盲测与提示词决定

第一轮用独立人员新写的 8 个正常业务案例。开发和保留各 4 个。每个条件、每个案例均新开一个无工具 Claude Code 会话，16/16 完成，回执模型均为 `claude-opus-5-5`。两组共享原版 Skill 的源码切片、语言规则与 CWE 目录，变量只是在证伪阶段增加业务约定和反证要求。宿主保存结果并执行核验和渲染。四个正例中，两组逐项意见所述的机制均与独立标注一致。原始标签和参考修复通过[业务测试复验](fixture_validation.json)。[冻结方案](PROTOCOL.md) · [模型回执](receipts/) · [逐例结果](semantic_results.json)

| 第一轮两组成绩相同 | 开发集 | 新保留集 |
|---|---:|---:|
| 命中正例、负例误报 | 2/2，0/2 | 2/2，0/2 |
| 根因行命中 | 2/2 | 2/2 |
| 主 CWE 精确命中 | 2/2 | 1/2 |
| 补丁通过业务断言 | 2/2 | 2/2 |

四个真实模型补丁在每一组中分别通过 240、157、276、85 个正常业务输入。使用新工程版对相同回执重放，结论一致。新旧提示在五项指标全部持平，未达到 Pareto 晋升门槛。代码类别选错的那个例子，两个条件都看对了按位运算问题，原提示实验共享的旧目录没有参考类别 CWE-480。这里没有用新目录事后给模型改分。

第二轮单独考察跨方法的发现步骤，沿用已知真实 PR 做开发验证，另设全新保留集。[第二轮方案与结果](../rsi_r9b/REPORT.md)

## 公开样例与真实 PR

重新调用 Claude 审查以前跑过的三个公开开发样例。新调用把功能需求、实际变更范围、完整带行号的改动 Java 文件和 Skill 指引交给 Claude，宿主执行 Stage 0、核验和渲染。旧试跑允许模型自己读文件、运行脚本，因此两次的原始会话不构成严格对照。[旧试跑材料](../public_review_20261204/REPORT.md) · [本次产物](public/)

- [NIST Juliet 1.3](https://samate.nist.gov/SARD/test-suites/111) 的 Java 条件赋值正例依然定位第 8 行，主分类由旧试跑的 CWE-571 改为 [MITRE CWE-481](https://cwe.mitre.org/data/definitions/481.html)。对应正确版本保持零意见。本轮按 MITRE 补全 CWE-481 及其父类 [CWE-480](https://cwe.mitre.org/data/definitions/480.html)。这是一次已知问题回归。
- [ReviewBench 的 Java 月历 PR](https://github.com/scorbo2/ext-sn-statistics/pull/15) 有 4 个改动文件、23 个切片、0 条静态提示。工程版将其排入深度审查。按[上游固定标注](https://github.com/review-bench/ReviewBench/blob/86b8fd643e7bbcf41d1cdddd54cc450a420075d1/golden/scorbo2_ext-sn-statistics_15-05bd0901.json)和预先选定的功能、性能范围，正式报告仍命中 **0/4**。只交付了空月历切换月份可能触发空指针的一条意见，与上游负例相近，继续保留争议，不予加分。未运行桌面 GUI。

可继续引入的外部包有两种用途。[Defects4J](https://github.com/rjust/defects4j) 提供 Java 缺陷版本、修复版本及修复前失败、修复后通过的测试，适合检查真实仓库的修复行为。[CloudAEye C/C++ benchmark](https://github.com/CloudAEye/c_cpp_benchmark) 提供 C/C++ 代码审查样本，可扩大真实变更上的评审范围。这两个包未计入本轮成绩。

## 复验

从工程根目录运行下列命令。重新评分使用保存的首次回执，不调用模型。带 `--test-fixes` 会实际编译并运行经过审阅的合成业务补丁，需要 C11、C++17 和 JDK。可通过 `CC`、`CXX`、`JAVAC`、`JAVA` 指定工具链。

```sh
python -m unittest discover -s tests -v
python -m unittest discover -s workbench/benchmarks/rsi_r9/audit -v
python workbench/benchmarks/rsi_r9/intake/conformance.py --skill skill/cwe-code-review
python workbench/benchmarks/rsi_r9/oracle.py
python workbench/benchmarks/rsi_r9/score_ab.py --test-fixes --output replay.json
```

需要重新调用 Claude 时，用 `ab.py --split dev --out <新目录>` 和 `--split holdout`。首次结果留作比较。历史归档及其本地 Git 对象是 R6/R7 重放的额外依赖，详情见审计说明。工作台现在把未完成的会话单列，缺少行标注时输出 `null`，拒绝用模型预测补造真值。历史报表仍保留原口径。
