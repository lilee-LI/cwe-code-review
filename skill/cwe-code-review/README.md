# cwe-code-review Skill 使用说明

`cwe-code-review` 是一个面向 **Java 与 C/C++** 的自包含白盒代码检视 Skill，同时支持 **MR 增量 Diff 检视** 与 **存量代码检视**。全部脚本仅依赖 **Python 3 标准库**，无需 Docker、数据库或外部编译沙箱即可直接嵌入公司内部 Agent 使用。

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
└── scripts/                  # 9 个纯 Python 标准库 CLI 确定性引擎（含 stage0_prepare.py 一键编排）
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

1. `REVIEW_COMMENTS.md`：中文 Markdown 检视意见列表，每条意见固定包含：
   - **CWE 缺陷分类**（主 Base CWE + 父级类别 + 因果链）
   - **缺陷定位**（文件路径、函数/方法名、根因代码行与汇点代码行 + 带行号源码）
   - **缺陷原因**（根因机制、传播链路、具体触发反例、潜在影响）
   - **解决方案**（修复原则 + 经过内存级 `git apply` 与静态复扫校验的最小补丁）
2. `review_result.json`：由 `reduce_and_render.py` 统一生成的结构化 JSON（含稳定 `fingerprint`、`suppressed_count` 与 Stage 0 遥测），可直接对接自动化评测。
3. `review_result.sarif`（通过 `--out-sarif` 生成）：标准 SARIF 2.1.0 报告，可直接接入 GitHub Code Scanning / SonarQube / 内部安全平台。
