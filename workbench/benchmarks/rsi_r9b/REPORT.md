# 跨方法发现提示的独立对照

**决定保留原发现提示。** 2026-12-04，候选提示在已知真实 PR 上没有增加参考命中，在全新保留集上的五项指标也全部持平。没有将案例名称、标注或提示补入交付 Skill 的记忆库。[事先约定的条件](PROTOCOL.md)

## 开发 PR

使用与 [R9 工程版回执](../rsi_r9/public/R01/receipt.json)相同的 4 个改动 Java 文件、行号、变更范围、目录和输出格式。只向模型增加 [跨方法发现指引](discovery_candidate.md)。两份回执均为 `claude-opus-5-5`。按[上游固定标注](https://github.com/review-bench/ReviewBench/blob/86b8fd643e7bbcf41d1cdddd54cc450a420075d1/golden/scorbo2_ext-sn-statistics_15-05bd0901.json)和先前冻结的功能、性能范围，两版均命中 **0/4**。两版都仅报告了空月历切换月份时的空指针风险。这条意见与上游负例接近，继续单列分歧。[候选正式报告](public/R01/REVIEW_COMMENTS.md)

## 新保留集

四个独立编写的正常业务组件覆盖 Java、C++ 的跨方法状态和重复工作。两正两负。案例文件和私有评分标签在请求 Claude 前冻结。8/8 单案例会话完成，全部使用同一个回执模型。模型没有工具和标签，宿主使用相同的 R9 工程脚本处理两个条件。人工核对意见机制，再用根因行、主 CWE 与独立业务测试逐项计分。[首次回执](receipts/) · [逐例分数和修复验证](semantic_results.json)

| 保留集指标 | 原发现提示 | 候选发现提示 |
|---|---:|---:|
| 命中正例、干净对照误报 | 2/2，0/2 | 2/2，0/2 |
| 独立标注行命中 | 2/2 | 2/2 |
| 主 CWE 精确命中 | 1/2 | 1/2 |
| 通过 Git 和业务断言的补丁 | 2/2 | 2/2 |

两组均识别出重复查询消耗额度，以及重计后重复累计的机制。前者报告为 CWE-400，参考标注为 CWE-407。保留了该差异。两组对每个问题给出的补丁分别通过 439 和 879 条正常调用序列。[整套原始标签和参考修复](fixture_validation.json)由 3,848 条序列、24,660 次操作独立复核。一次小样本对照无法估计大型工程的缺陷召回率。

## 离线复验

从工程根目录执行。行为评分需要 C++17 和 JDK。重新生成模型回执会产生独立抽样，分数可能变化。

```sh
python workbench/benchmarks/rsi_r9b/oracle.py
python workbench/benchmarks/rsi_r9/score_ab.py --suite workbench/benchmarks/rsi_r9b --receipts workbench/benchmarks/rsi_r9b/receipts --release-only --test-fixes --output replay-r9b.json
```
