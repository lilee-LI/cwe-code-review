# 外部代码审查基准试跑方法

本次评测日期为 2026-12-04，交付版本为 `e8fe3ee` 的 `v6-clean`。短样例与真实 PR 分开计分。未修改 Skill，也未提交结果到上游。

## 短样例

| 来源 | MR 正反对照 | 存量正反对照 | 答案来源 |
|---|---|---|---|
| [NIST SARD 收录的 Toyota ITC](https://samate.nist.gov/SARD/test-suites/104) | 32 位有符号整数加法 | 局部变量初始化 | 原始 SARIF 的缺陷和通过标注，限定到抽取的函数 |
| [NIST Juliet Java 1.3](https://samate.nist.gov/SARD/test-suites/111) | 条件里赋值与比较 | 整数加法边界 | 原始 XML 中选定用例的 CWE 和缺陷行，以及配套 good 方法 |
| LLVM clang-tidy 18.1.8 | [容器删除](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/clang-tools-extra/test/clang-tidy/checkers/bugprone/inaccurate-erase.cpp#L65-L71) | [先做整数除法再返回浮点数](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/clang-tools-extra/test/clang-tidy/checkers/bugprone/integer-division.cpp#L8-L14) | 上游 CHECK-MESSAGES 和 CHECK-FIXES。整数除法的负例由评测方提升一个操作数为浮点数构造 |

每行代表两对、四个样例，共 12 个样例。每种语言在两种审查模式下各有一正一负。MR 由同一对的两个方向构造，分别模拟引入缺陷和修复缺陷。两种模式使用不同缺陷，六对之间按便利抽样选择，未做随机抽样。

保留待判断的关键语句，删除题号、上游提示注释和暴露标签的方法名。Java 的输出辅助方法替换为标准输出，LLVM 容器用例使用包含重复值的小向量。源文件和函数起止行可以从答案记录反查。正例的原始缺陷行预先映射到新文件行号。两份 NIST 压缩包的 SHA-256 与官网一致。冻结后的本地答案文件 SHA-256 为 `82a0e1e558cde0f54b6da7bf0757f8e32872d5bd3bb97942216ba31a70959b2f`。

## 真实 PR

单独选取 [ReviewBench 的 Java 月历图功能 PR](https://github.com/scorbo2/ext-sn-statistics/pull/15)。从原项目取两个提交的完整 Git 树，重建中性提交信息，并核对 base、head 的树哈希。此次观察 Java 功能正确性及性能。按[固定版本的上游标注](https://github.com/review-bench/ReviewBench/blob/86b8fd643e7bbcf41d1cdddd54cc450a420075d1/golden/scorbo2_ext-sn-statistics_15-05bd0901.json)筛选 `tp`、`introduced-by-pr`，并限 `correctness` 和 `performance` 两类，得到四条。维护性和文档建议不进分母。同一文件上的不同机制分别计数。新发现须单列，未出现在参考集不能据此直接判为误报。本地逐项核对，不使用上游排行榜裁判。

## 执行和验收

每个样例独立启动一个新 Claude Code CLI 会话，指向同一份项目 Skill。启动参数包括 `--bare`、`--restricted`、`--strict-mcp-config`、`--no-session-persistence`、`--permission-mode dontAsk`。只提供该样例的 Git 工作区、模式、目标和 Skill 目录。模型执行项目提供的预处理、发现、证伪、分类、验证及渲染流程。答案和原始测试包位于其他目录。没有执行样例程序或向原项目发送评论。

- **完成**要求有终结回执、全套阶段文件、Markdown、JSON、SARIF 和可核对的脚本调用，并核验目标提交、受版本控制的源码和确定性回放结果。缺失产物单列。计分使用最终 JSON，文字回复中的诊断不补录。
- **检出**先统计文件级混淆矩阵，再核对缺陷机制、文件与独立标注行。行号分别记录根因起始行精确相等，以及根因或结果区间包含标注行。没有标注时不从预测反推。LLVM 诊断不带上游 CWE，不计入该项。
- **补丁**直接将 JSON 内的原始 diff 交给 `git apply --check`，不补换行、不自动修复 hunk。对条件允许的短样例，在临时副本上检查编译。应用或编译成功均不能证明修复了行为。
- **解释范围**限定在本次公开样例和当前运行配置。公开样例可能出现在模型训练中，同一对的两个方向相关。这里没有裸模型对照，不能将模型表现完全归因于 Skill。
