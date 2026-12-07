# R10 跨文件业务与性能审查

2026-12-04。已交付 Java 调用取证、MR 源码交接、候选去留记录和补丁核验修复。[可用 Skill 包](dist/cwe-code-review.skill)内 33 个文件逐一与交付源码比对，并从解包目录成功运行了一个跨文件 MR。[包校验](dist/validation.json)

**候选业务审查指引未晋升，记忆库未写入新规则。** 四个新合成 MR 的 Claude 首轮确实多找到了一个问题线索，但两版正式报告都未命中两个参考问题。[预先冻结的规则](PROTOCOL.md) · [晋升判定](decision.json) · [首轮逐案对照查看器](review.html)

## 已进入交付 Skill 的改动

- Java 切片按接收方、实参声明和参数数目匹配仓内方法。常见直接调用可继续跟到下一层。已知月历的旧切片展开 `countWords(String)`，现可展开 `countWords(List<Note>)` 和 `countWords(List<Note>, Query)`。缺少宿主源码的调用显式保留为未解析。它是有界的源码导航，不具备 Java 编译器的完整类型推断或运行时派发能力。C 和 C++ 继续使用原切片逻辑。
- Stage 0 的 MR 源码包包括带行号的改动代码、基线删除行及选中的相关定义。索引记录提交、实际字节摘要、摘录范围和预算下未发送的部分。委派给模型时核对实际传输摘要。需要字段或重载的完整实现时，`review_context.py --expand` 从同一提交取整份相关文件并另存新包。七个案例的 14 份已发送或已为请求准备好的源码包，都能从交付版重新生成相同的字节。[逐例校验](engineering.json)
- 渲染器接收原始候选后，逐项记录确认、证伪和待取证的原因，缺失 ID 明确标为未完整。待查或已证伪项不要求附补丁，单项的这类意见不会再使同一报告的有效补丁丢失。已确认意见仍须通过原有源码及 Git 补丁校验。
- 37 项项目测试、2 项历史归档测试和原有 26 项 Git 范围验收全部通过。[Git 范围回归](intake_regression.json) 还检查了空变更、历史提交、未提交修改以及只删除文件时的行为。

交付版默认给单个 MR 上下文 192 KiB。两版评测统一使用 384 KiB，旅行应用实验组的源码输入为 313,714 字节。更大的 MR 可以分段阅读或提高预算。另有两项离线运行器测试核验额度错误、停止重复请求和已有阶段的摘要复用。

## 首次 Claude 盲评

独立作者为排练、比赛、展览和物流编写了四个多文件 MR，两正两负。两版分别开新会话发现和复核，16/16 次调用有完整模型回执，均为 `claude-opus-5-5`。基线使用旧 Skill 和全部改动代码，实验组再获得更新的调用上下文和候选指引。模型看不到独立标注、行为测试或其结果。模型回复完整与整份报告完成分别统计。[首轮评分](holdout/scored/README.md)

| 四个合成 MR | 基线 | 实验组 |
|---|---:|---:|
| 发现阶段命中参考线索 | 1/2 | 2/2 |
| 发现阶段准确说出具体机制 | 0/2 | 2/2 |
| 首轮正式交付参考问题 | 0/2 | 0/2 |
| 整份审查完整 | 2/4 | 0/4 |
| 两个正常对照中完整且无误报 | 1/2 | 0/2 |

有些会话缺少决定产品展示范围的约定，有些在宿主核验时退出。没有交付意见的未完成对照不算通过。基线与实验组的初始归档分别是 [baseline.zip](baseline.zip) 和 [candidate.zip](candidate.zip)。`candidate.zip` 含未晋升指引，只用于还原实验。当前可用版本是上方的 `.skill` 包。

## 用相同模型回复重放发布流程

首次运行中，模型曾给待查项的 `solution` 返回一段文字，核验器按对象读取导致整批中断。两组都用修复后的宿主重放，没有重新询问模型。八份判定及其源码输入摘要均与原记录一致，两组现在都能生成 4/4 份 JSON。实验组交付了一条原先丢失的意见，指出物流报表为每个启用站点重新遍历全部到货记录。独立人员把正式补丁应用到原 head 并重新编译，**675/675 项断言通过**。根因行准确，主分类 CWE-400 与参考 CWE-407 不完全一致。同份报告的其他候选仍待核实。[按原回复重放的评分](holdout/scored/REPROCESSING.md)

## 补读源码能解决什么

另做一组事后诊断。用程序从待查候选的根因或汇点映射到相关源码，未使用参考标签来选文件。当时用于 Opus 的线路在最小请求上返回额度错误，两名没有对话历史的独立 Codex 评审员只读同一批请求，处理原先 7 个待查项。结果是 **新增确认 1 个、证伪 3 个、仍待查 3 个**。新确认的排练场地问题区分了“没有修改记录”和“明确取消实体场地”。修复经编译通过 **578/578 项断言**。物流补丁是 Claude 先前确认的，合并时保持原样。

两个独立参考机制都有了能通过测试的补丁，只有一份整份报告完整，两个正常对照均有一项产品约定未决。两条主 CWE 也都未精确命中。这是对已知候选的辅助判断，不能算作 Claude 首轮召回或独立发现能力。[独立验证记录](separate_codex/validation/README.md)

## 业界公开 PR

从固定版本的 [ReviewBench](https://github.com/review-bench/ReviewBench) 选了两个未在这个工程中由模型审过的 Java PR，分别是[旅行计划应用的笔记功能](https://github.com/AY2526S2-CS2103T-W14-3/tp/pull/152)和 [Jenkins Gitea 插件的状态映射](https://github.com/jenkinsci/gitea-plugin/pull/141)。按完整上游源码树和冻结的 4 条功能或性能参考意见打分。发现阶段基线命中 3/4，实验组命中 2/4，但只有三份发现阶段回执，四份最终报告都缺失，正式召回不可比较。旅行应用的基线另发现保存、加载可能改变笔记显示顺序，在原模型的 62 组往返中证实了 28 次变序，未计入参考分母。[逐项公开评分](public/scored/README.md)

六个新案例共计划 24 次模型调用，19 次完成。本轮另试已知月历作开发对照，两组都没有返回新的发现。首次失败记录保留了退出码，未保留每次的服务端正文。之后一条最小请求确认网关返回 **HTTP 403，账户额度不足**。没有将服务失败改记为零缺陷，或将不同模型的回复补入 Claude 成绩。[服务状态记录](provider_status.json)

北京时间 17:04 单独核对了两条线路。19 次历史成功回执都标识为 `claude-opus-5-5`，未保存当时的网关域名。相同评测参数在当前进程环境走 `api123.icu`，复验仍为 403。显式加载用户 Claude 设置里的另一组网关、凭据和模型配置后，通过火山引擎北京网关成功返回 `OK`，回执标识为 `deepseek-v4.1-flash[1m]`。此前的额度结论只适用于返回 403 的线路，无法推断另一账户的余额。两次均未发送评测材料。

## 复验

用户随后指定默认模型 `deepseek-v4.1-flash[1m]`。在用户自己的网关上从头运行了独立的 R10 对照，[该模型的成绩、补丁测试及定向复核](deepseek/REPORT.md)单列。上文 Opus 的回执及晋升判定保持原样。

从工程根目录运行。工程验收和下列评分命令不调用模型。合成 Git 工程由 `holdout/suite.py prepare` 生成，公开工程按 [public/README.md](public/README.md) 复建。归档回执、分数和补丁行为证据可直接查看。

```sh
python -m unittest discover -s tests -v
python -m unittest discover -s workbench/benchmarks/rsi_r9/audit -v
python workbench/benchmarks/rsi_r10/holdout/suite.py prepare
python workbench/benchmarks/rsi_r10/holdout/scored/grade_reprocessing.py --output replay-check.json
python workbench/benchmarks/rsi_r10/decision.py
```

当前运行器使用 Claude CLI 和指定的 DeepSeek 默认模型。旧 Opus 归档可离线重放。要恢复同模型试验，须使用同一网关、模型、提示和源码摘要，从该模型的归档另起目录。以下命令可能产生新的调用。

```sh
python workbench/benchmarks/rsi_r10/trial.py --manifest workbench/benchmarks/rsi_r10/public/manifest.json --resume-from workbench/benchmarks/rsi_r10/deepseek/receipts --out public-resume --workers 1
```
