# cwe-code-review Skill 使用说明

`cwe-code-review` 支持 Java、C 和 C++ 的 MR 与存量代码检视。运行时需要 Python 3 和 Git，Python 侧只使用标准库。Git 用于读取提交快照，并在临时副本上核验交付补丁。构建和业务测试的结论需要另行验证。

## 目录结构

```text
cwe-code-review/
├── SKILL.md                  # 主入口与调度协议（<150行）
├── references/
│   ├── workflows/            # MR / 存量 双模式工作流
│   ├── stages/               # 发现 / 对抗证伪 / CWE+意见 / 无沙箱补丁 阶段规范
│   └── lang/                 # Java / C++ 语言不变量与防误报先验
├── configs/
│   ├── cwe_catalog.json      # MITRE CWE-1000/699 结构化词库与混淆对辨析规则
│   ├── cards_java.json       # Java 安全与缺陷不变量卡
│   ├── cards_cpp.json        # C/C++ 安全与缺陷不变量卡
│   └── hazard_rules.json     # 零依赖静态预筛正则规则
├── memory/                   # 离线 RSI 编译沉淀的 ACE Playbook 记忆表
└── scripts/                  # 审查工具和共享模块，stage0_prepare.py 负责准备输入
```

## 快速接入公司内部 Agent

将整个 `cwe-code-review/` 目录放入内部 Agent 的 skills 目录后，按以下方式触发：

- **MR 检视**：
  ```text
  使用 cwe-code-review 对仓库 D:\path\to\repo 执行 MR 代码检视（base: main, head: HEAD），输出 REVIEW_COMMENTS.md、review_result.json（可选 --out-sarif review_result.sarif）。
  ```
- **存量代码检视**：
  ```text
  使用 cwe-code-review 对仓库 D:\path\to\repo 的 src/main/java 模块执行存量代码检视，输出 REVIEW_COMMENTS.md 和 review_result.json。
  ```
- **一键 Stage 0 预处理 + 抑制规则**：
  - `scripts/stage0_prepare.py` 可单条命令串联 Intake、全仓语义记忆（含 Stock 跨文件护栏发现）、同名仓关键 Callee 代码内联切片、静态预筛与中英文 BM25 先验检索，并输出 `routing_tier` 与分阶段耗时遥测。
  - 支持在被检视仓库根目录配置 `.cwe-review-ignore.json`（按 `file`/`cwe`/`line`/`symbol` 抑制）或在代码行添加 `cwe-ignore: CWE-xxx` / `cwe-ignore: ALL` 行内抑制注释。

## 交付输出说明

普通业务逻辑和性能 MR 可在 Stage 0 加 `--ordinary-paths`。按[发现指引](references/stages/ordinary-discovery.md)分别发送业务、性能两份源码，同时核对改动行覆盖。若改动的是跨文件返回值，使用主 [SKILL.md](SKILL.md) 中的返回值调用方工具补读真实调用处。复核会分别记录已确认且有可用修复的意见、已确认但修复待改的候选，以及仍缺依据的观察。补丁可以修在已变更的调用方；它需要匹配受审源码并通过独立的触发与正常对照。[复核与修复证据](references/stages/ordinary-evidence.md)说明了所需记录、适用条件和静态验证的边界。

1. `REVIEW_COMMENTS.md`：中文 Markdown 检视意见列表，每条意见固定包含：
   - **CWE 缺陷分类**（主 Base CWE + 父级类别 + 因果链）
   - **缺陷定位**（文件路径、函数/方法名、根因代码行与汇点代码行 + 带行号源码）
   - **缺陷原因**（根因机制、传播链路、具体触发反例、潜在影响）
   - **解决方案**（修复指导、Git 在临时副本中实际应用过的单文件补丁，以及静态复扫结果）
2. `review_result.json`：由 `reduce_and_render.py` 统一生成的结构化 JSON（含稳定 `fingerprint`、`suppressed_count` 与 Stage 0 遥测），可直接对接自动化评测。
3. `review_result.sarif`（通过 `--out-sarif` 生成）：标准 SARIF 2.1.0 报告，可直接接入 GitHub Code Scanning / SonarQube / 内部安全平台。

## 跨文件 MR 的证据交接

Stage 0 生成同一提交下的编号源码包 `02d_review_context.txt` 和逐段索引 `02d_review_context.json`。委派审查时发送源码正文，并按索引核对提交、实际字节摘要及未发送的区段。可用 `--context-bytes` 调整预算。Java 会按可识别的接收方、实参类型和参数数目匹配仓内声明，最多附上四个直接调用和两个第二层实现。复杂表达式、运行时派发和外部依赖仍可能无法确定。C 和 C++ 沿用原有切片方式。

待核实的问题如果依赖已引用文件中的重载、字段或初始化逻辑，可补读该文件。以下命令在原工作目录下另存一份证据，保持首次输入不变。

```sh
python scripts/review_context.py --repo <REPO> --work-dir <WORK> --expand <RELATIVE_FILE>
```

将发现阶段的 JSON 通过渲染器的 `--raw-candidates` 传入，可在 `candidate_history` 中逐项核对去留。未确认的候选不需要修复补丁。其他意见仍须通过原有源码定位和 Git 补丁核验才能发布。
