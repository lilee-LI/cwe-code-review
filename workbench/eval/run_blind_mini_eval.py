#!/usr/bin/env python3
"""Run grounding, reduction, rendering, and hidden-GT scoring on the 12-case blind mini-suite."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SKILL_ROOT = PROJECT_ROOT / "skill" / "cwe-code-review"
SCRIPTS_DIR = SKILL_ROOT / "scripts"
EVAL_DIR = PROJECT_ROOT / "workbench" / "eval"
RSI_DIR = PROJECT_ROOT / "workbench" / "rsi"
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "blind_mini_suite"

for p in (SCRIPTS_DIR, EVAL_DIR, RSI_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import verify_grounding
import reduce_and_render
import metrics_scorer
import error_attribution


def build_predictions() -> dict[str, dict[str, Any]]:
    return {
        "C_CASE_01": {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "BLIND-C-01",
                    "title": "for 循环边界条件 <= 5 导致数组 array 越界读",
                    "severity": "HIGH",
                    "confidence": 0.96,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackA"],
                    "primary_cwe": "CWE-125",
                    "parent_cwe": "CWE-119",
                    "related_cwe_chain": ["CWE-193", "CWE-125"],
                    "root_cause_location": {
                        "file": "src/module_01.c",
                        "symbol": "main",
                        "start_line": 6,
                        "end_line": 6,
                        "code_snippet": "for(int i=0; i<=5; i++) {",
                    },
                    "sink_location": {"file": "src/module_01.c", "symbol": "main", "start_line": 7, "end_line": 7},
                    "reason": {
                        "mechanism": "array 长度声明为 5（有效下标 0..4），但第 6 行循环使用 i <= 5，当 i == 5 时第 7 行 printf 读取 array[5] 发生栈数组越界读。",
                        "trigger_example": "i = 5 时访问 array[5]",
                        "impact": "栈内存越界读取与未定义行为，可能泄露相邻栈数据或触发异常。",
                    },
                    "solution": {
                        "fix_guidance": "将循环条件 i<=5 修改为严格小于数组元素个数 i<5。",
                        "patch_diff": "--- a/src/module_01.c\n+++ b/src/module_01.c\n@@ -5,3 +5,3 @@\n \n-    for(int i=0; i<=5; i++) {\n+    for(int i=0; i<5; i++) {\n         printf(\"%d\\n\", array[i]);\n",
                    },
                }
            ],
        },
        "C_CASE_02": {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "BLIND-C-02",
                    "title": "argv[1] 未经规范化与目录边界校验直接拼接 fopen 导致路径穿越",
                    "severity": "HIGH",
                    "confidence": 0.95,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackA", "TrackB"],
                    "primary_cwe": "CWE-22",
                    "parent_cwe": "CWE-706",
                    "related_cwe_chain": ["CWE-22"],
                    "root_cause_location": {
                        "file": "src/module_02.c",
                        "symbol": "main",
                        "start_line": 16,
                        "end_line": 16,
                        "code_snippet": "snprintf(file_name_buffer, sizeof(file_name_buffer), \"%s/%s\", public_root, argv[1]);",
                    },
                    "sink_location": {"file": "src/module_02.c", "symbol": "main", "start_line": 19, "end_line": 19},
                    "reason": {
                        "mechanism": "第 16 行将命令行输入 argv[1] 直接拼接到 public_root 后方并传入 fopen 打开读取，未过滤 '..' 或校验规范化路径是否仍在 /var/www/html 内。",
                        "trigger_example": "argv[1] = \"../../../etc/passwd\"",
                        "impact": "攻击者可绕过 public_root 读取系统任意文件。",
                    },
                    "solution": {
                        "fix_guidance": "使用 realpath 解析最终路径并校验其严格以 public_root 加目录分隔符开头。",
                        "patch_diff": "--- a/src/module_02.c\n+++ b/src/module_02.c\n@@ -16,4 +16,9 @@\n     snprintf(file_name_buffer, sizeof(file_name_buffer), \"%s/%s\", public_root, argv[1]);\n \n+    char resolved_path[PATH_MAX];\n+    if (realpath(file_name_buffer, resolved_path) == NULL || strncmp(resolved_path, \"/var/www/html/\", 14) != 0) {\n+        fprintf(stderr, \"Invalid path\\n\");\n+        return 1;\n+    }\n     // Print file content\n-    FILE *file = fopen(file_name_buffer, \"r\");\n+    FILE *file = fopen(resolved_path, \"r\");\n",
                    },
                }
            ],
        },
        "C_CASE_03": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-C-03",
                    "title": "square() 内部提前 free(a) 后 main() 仍解引用 *a 导致释放后使用 (UAF)",
                    "severity": "CRITICAL",
                    "confidence": 0.97,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "found_by": ["TrackA", "TrackB", "StaticHint"],
                    "primary_cwe": "CWE-416",
                    "parent_cwe": "CWE-825",
                    "related_cwe_chain": ["CWE-416"],
                    "root_cause_location": {
                        "file": "src/module_03.c",
                        "symbol": "square",
                        "start_line": 7,
                        "end_line": 7,
                        "code_snippet": "free(a);",
                    },
                    "sink_location": {"file": "src/module_03.c", "symbol": "main", "start_line": 20, "end_line": 20},
                    "reason": {
                        "mechanism": "第 7 行 square(a) 在计算平方后释放了指针 a，但 main() 第 19 行调用返回后于第 20 行继续解引用 *a 打印结果。",
                        "trigger_example": "正常执行 main() 必定触发 square(a) 释放后在第 20 行读取 *a",
                        "impact": "典型的 Use-After-Free 内存破坏，可导致程序崩溃或读取悬垂堆数据。",
                    },
                    "solution": {
                        "fix_guidance": "移除 square() 中的 free(a)，改由所有权所属的 main() 在使用完 *a 后统一释放并置 NULL。",
                        "patch_diff": "--- a/src/module_03.c\n+++ b/src/module_03.c\n@@ -5,4 +5,3 @@\n     int b = *a;\n     *a = b * b;\n-    free(a);\n }\n@@ -19,3 +18,5 @@\n     square(a);\n     printf(\"Result: %d\\n\", *a);\n+    free(a);\n+    a = NULL;\n \n",
                    },
                }
            ],
        },
        "C_CASE_04": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-C-04",
                    "title": "32 位有符号 int 乘法 y * y 发生整数溢出",
                    "severity": "HIGH",
                    "confidence": 0.94,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "found_by": ["TrackA"],
                    "primary_cwe": "CWE-190",
                    "parent_cwe": "CWE-682",
                    "related_cwe_chain": ["CWE-190"],
                    "root_cause_location": {
                        "file": "src/module_04.c",
                        "symbol": "main",
                        "start_line": 6,
                        "end_line": 6,
                        "code_snippet": "int z=y*y;",
                    },
                    "sink_location": {"file": "src/module_04.c", "symbol": "main", "start_line": 7, "end_line": 7},
                    "reason": {
                        "mechanism": "第 5 行计算 y = 77*77*77 = 456533，第 6 行 int z = y * y 的数学值为 208422380089，远超 32 位有符号 int 最大值 2147483647，发生有符号整数溢出与未定义行为。",
                        "trigger_example": "x = 77, y = 456533 -> y * y 超过 INT_MAX",
                        "impact": "结果错误及有符号整数溢出未定义行为（第 7 行转为 unsigned 后产生极大错误值）。",
                    },
                    "solution": {
                        "fix_guidance": "将中间变量 y、z 与结果 r 提升为 64 位宽整型（long long / unsigned long long）。",
                        "patch_diff": "--- a/src/module_04.c\n+++ b/src/module_04.c\n@@ -4,6 +4,6 @@\n     int x=77;\n-    int y=x*x*x;\n-    int z=y*y;\n-    unsigned int r= z/1000;\n-    printf(\"Result %u\\n\", r);\n+    long long y=(long long)x*x*x;\n+    long long z=y*y;\n+    unsigned long long r=(unsigned long long)(z/1000);\n+    printf(\"Result %llu\\n\", r);\n     return 0;\n",
                    },
                }
            ],
        },
        "C_CASE_05": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-C-05-FP1",
                    "title": "system(command) 命令执行（经 Falsifier 核验已由 isValidQuery 与 realpath 保护）",
                    "severity": "HIGH",
                    "confidence": 0.40,
                    "falsifier_verdict": "REFUTED",
                    "found_by": ["StaticHint"],
                    "primary_cwe": "CWE-78",
                    "root_cause_location": {"file": "src/module_05.c", "symbol": "main", "start_line": 76, "end_line": 76},
                    "reason": {"mechanism": "main 调用 system(command)，但 argv[2] 经过 isValidQuery 仅允许字母数字且 argv[1] 经 realpath 校验存在且位于 public_root 下。", "trigger_example": "无 shell 元字符可通过校验", "impact": "无"},
                    "solution": {"fix_guidance": "建议维持现有白名单校验或改用 execvp。"},
                }
            ],
        },
        "C_CASE_06": {
            "mode": "stock",
            "candidates": [],
        },
        "JAVA_CASE_01": {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "BLIND-JAVA-01",
                    "title": "doPost 读取 Cookie 参数未校验目录边界导致路径穿越",
                    "severity": "HIGH",
                    "confidence": 0.95,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackA", "TrackB"],
                    "primary_cwe": "CWE-22",
                    "parent_cwe": "CWE-706",
                    "related_cwe_chain": ["CWE-22"],
                    "root_cause_location": {
                        "file": "src/main/java/com/acme/service/SampleService01.java",
                        "symbol": "doPost",
                        "start_line": 54,
                        "end_line": 55,
                        "code_snippet": "fileName = org.owasp.benchmark.helpers.Utils.TESTFILES_DIR + param;\nfis = new java.io.FileInputStream(new java.io.File(fileName));",
                    },
                    "sink_location": {
                        "file": "src/main/java/com/acme/service/SampleService01.java",
                        "symbol": "doPost",
                        "start_line": 55,
                        "end_line": 55,
                    },
                    "reason": {
                        "mechanism": "doPost 从请求 Cookie SampleService01 中解码得到用户输入 param，在第 54-55 行直接拼接 Utils.TESTFILES_DIR 后打开 FileInputStream 读取内容返回响应，未校验规范化路径是否仍在基准目录内。",
                        "trigger_example": "Cookie: SampleService01=..%2F..%2Fetc%2Fpasswd",
                        "impact": "攻击者可读取服务器上任意受权限允许的文件内容。",
                    },
                    "solution": {
                        "fix_guidance": "使用 java.nio.file.Path 规范化基准目录与目标路径，并通过 target.startsWith(basePath) 拦截路径逃逸。",
                        "patch_diff": "--- a/src/main/java/com/acme/service/SampleService01.java\n+++ b/src/main/java/com/acme/service/SampleService01.java\n@@ -53,3 +53,8 @@\n         try {\n-            fileName = org.owasp.benchmark.helpers.Utils.TESTFILES_DIR + param;\n-            fis = new java.io.FileInputStream(new java.io.File(fileName));\n+            java.nio.file.Path basePath = java.nio.file.Paths.get(org.owasp.benchmark.helpers.Utils.TESTFILES_DIR).toAbsolutePath().normalize();\n+            java.nio.file.Path targetPath = basePath.resolve(param).normalize();\n+            if (!targetPath.startsWith(basePath)) {\n+                throw new IllegalArgumentException(\"Invalid file path\");\n+            }\n+            fileName = targetPath.toString();\n+            fis = new java.io.FileInputStream(targetPath.toFile());\n             byte[] b = new byte[1000];\n",
                    },
                }
            ],
        },
        "JAVA_CASE_02": {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "BLIND-JAVA-02",
                    "title": "doPost 将 HTTP 请求头参数直接拼接进 CallableStatement SQL 调用导致 SQL 注入",
                    "severity": "CRITICAL",
                    "confidence": 0.96,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackA", "TrackB"],
                    "primary_cwe": "CWE-89",
                    "parent_cwe": "CWE-943",
                    "related_cwe_chain": ["CWE-89"],
                    "root_cause_location": {
                        "file": "src/main/java/com/acme/service/SampleService02.java",
                        "symbol": "doPost",
                        "start_line": 35,
                        "end_line": 35,
                        "code_snippet": "String sql = \"{call \" + param + \"}\";",
                    },
                    "sink_location": {
                        "file": "src/main/java/com/acme/service/SampleService02.java",
                        "symbol": "doPost",
                        "start_line": 40,
                        "end_line": 41,
                    },
                    "reason": {
                        "mechanism": "doPost 从请求头 SampleService02 URL 解码取得外部输入 param 后，第 35 行直接字符串拼接生成 sql 并在第 40-41 行传入 connection.prepareCall(sql) 执行，未使用参数占位符或白名单。",
                        "trigger_example": "Header SampleService02: sp()} ; DROP TABLE users; --",
                        "impact": "攻击者可注入任意 SQL/存储过程调用，导致数据库越权读取或破坏。",
                    },
                    "solution": {
                        "fix_guidance": "固定存储过程名并使用 ? 参数占位符绑定用户输入（或严格校验允许的存储过程白名单）。",
                        "patch_diff": "--- a/src/main/java/com/acme/service/SampleService02.java\n+++ b/src/main/java/com/acme/service/SampleService02.java\n@@ -34,8 +34,9 @@\n \n-        String sql = \"{call \" + param + \"}\";\n+        String sql = \"{call execute_query(?)}\";\n \n         try {\n             java.sql.Connection connection =\n                     org.owasp.benchmark.helpers.DatabaseHelper.getSqlConnection();\n             java.sql.CallableStatement statement = connection.prepareCall(sql);\n+            statement.setString(1, param);\n             java.sql.ResultSet rs = statement.executeQuery();\n",
                    },
                }
            ],
        },
        "JAVA_CASE_03": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-JAVA-03",
                    "title": "doPost 将外部请求头拼接进 sh -c / cmd /c 命令导致 OS 命令注入",
                    "severity": "CRITICAL",
                    "confidence": 0.97,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "found_by": ["TrackA", "TrackB", "StaticHint"],
                    "primary_cwe": "CWE-78",
                    "parent_cwe": "CWE-77",
                    "related_cwe_chain": ["CWE-78"],
                    "root_cause_location": {
                        "file": "src/main/java/com/acme/service/SampleService03.java",
                        "symbol": "doPost",
                        "start_line": 45,
                        "end_line": 45,
                        "code_snippet": "argList.add(\"echo \" + param);",
                    },
                    "sink_location": {
                        "file": "src/main/java/com/acme/service/SampleService03.java",
                        "symbol": "doPost",
                        "start_line": 52,
                        "end_line": 52,
                    },
                    "reason": {
                        "mechanism": "doPost 从请求头 SampleService03 获取外部输入 param 后，第 38-45 行将其直接拼接到 sh -c 或 cmd.exe /c 的命令字符串中并通过 ProcessBuilder.start() 执行。",
                        "trigger_example": "Header SampleService03: hello; id",
                        "impact": "导致操作系统任意命令执行 (RCE)。",
                    },
                    "solution": {
                        "fix_guidance": "移除 shell -c / cmd /c 包装，对 param 做严格字符白名单校验并以独立参数传入。",
                        "patch_diff": "--- a/src/main/java/com/acme/service/SampleService03.java\n+++ b/src/main/java/com/acme/service/SampleService03.java\n@@ -35,13 +35,8 @@\n         java.util.List<String> argList = new java.util.ArrayList<String>();\n-\n-        String osName = System.getProperty(\"os.name\");\n-        if (osName.indexOf(\"Windows\") != -1) {\n-            argList.add(\"cmd.exe\");\n-            argList.add(\"/c\");\n-        } else {\n-            argList.add(\"sh\");\n-            argList.add(\"-c\");\n+        if (!param.matches(\"^[a-zA-Z0-9_.-]{0,64}$\")) {\n+            throw new IllegalArgumentException(\"Invalid parameter\");\n         }\n-        argList.add(\"echo \" + param);\n+        argList.add(\"echo\");\n+        argList.add(param);\n \n",
                    },
                }
            ],
        },
        "JAVA_CASE_04": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-JAVA-04",
                    "title": "doPost 打开 FileWriter fw 未使用 try-with-resources 在写异常时存在句柄泄漏",
                    "severity": "LOW",
                    "confidence": 0.78,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "found_by": ["TrackA"],
                    "primary_cwe": "CWE-775",
                    "parent_cwe": "CWE-772",
                    "related_cwe_chain": ["CWE-775"],
                    "root_cause_location": {
                        "file": "src/main/java/com/acme/service/SampleService04.java",
                        "symbol": "doPost",
                        "start_line": 77,
                        "end_line": 83,
                        "code_snippet": "java.io.FileWriter fw = new java.io.FileWriter(fileTarget, true);",
                    },
                    "sink_location": {"file": "src/main/java/com/acme/service/SampleService04.java", "symbol": "doPost", "start_line": 79, "end_line": 79},
                    "reason": {
                        "mechanism": "第 77 行创建 FileWriter fw 后在第 79 行调用 fw.write，但 fw.close() 位于第 83 行正常流程而非 try-with-resources 或 finally 中，若 write 抛出 IOException 将泄漏文件句柄。（注：hashAlg1 实际值取决于外部未包含在仓内的 benchmark.properties，盲测不可确认其是否弱哈希。）",
                        "trigger_example": "fw.write 抛出 IOException 时跳过第 83 行 fw.close()",
                        "impact": "异常路径下造成文件描述符泄漏。",
                    },
                    "solution": {
                        "fix_guidance": "使用 try-with-resources 自动管理 FileWriter 生命周期。",
                        "patch_diff": "--- a/src/main/java/com/acme/service/SampleService04.java\n+++ b/src/main/java/com/acme/service/SampleService04.java\n@@ -76,8 +76,9 @@\n                             \"passwordFile.txt\");\n-            java.io.FileWriter fw =\n-                    new java.io.FileWriter(fileTarget, true); // the true will append the new data\n-            fw.write(\n-                    \"hash_value=\"\n-                            + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)\n-                            + \"\\n\");\n-            fw.close();\n+            try (java.io.FileWriter fw =\n+                    new java.io.FileWriter(fileTarget, true)) {\n+                fw.write(\n+                        \"hash_value=\"\n+                                + org.owasp.esapi.ESAPI.encoder().encodeForBase64(result, true)\n+                                + \"\\n\");\n+            }\n             response.getWriter()\n",
                    },
                }
            ],
        },
        "JAVA_CASE_05": {
            "mode": "stock",
            "candidates": [],
        },
        "JAVA_CASE_06": {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "BLIND-JAVA-06-FP1",
                    "title": "getName() 静态提示误报（实为 Cookie/Class 名称而非 ZipEntry）",
                    "severity": "MEDIUM",
                    "confidence": 0.20,
                    "falsifier_verdict": "REFUTED",
                    "found_by": ["StaticHint"],
                    "primary_cwe": "CWE-22",
                    "root_cause_location": {"file": "src/main/java/com/acme/service/SampleService06.java", "symbol": "doPost", "start_line": 63, "end_line": 63},
                    "reason": {"mechanism": "cookie.getName() 仅用于 Cookie 名称比对，不涉及归档解压或文件路径构造。", "trigger_example": "不可触发路径穿越", "impact": "无"},
                    "solution": {"fix_guidance": "无需修改。"},
                }
            ],
        },
    }


def main() -> int:
    preds_by_case = build_predictions()
    manifest = json.loads((SUITE_ROOT / "blind_manifest.json").read_text(encoding="utf-8"))
    samples_dir = BENCH_ROOT / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)

    results_by_case: dict[str, dict[str, Any]] = {}
    for entry in manifest:
        cid = entry["case_id"]
        repo = Path(entry["repo"])
        work = repo / ".review_work"
        intake = json.loads((work / "00_intake.json").read_text(encoding="utf-8"))

        raw_doc = preds_by_case[cid]
        cand_path = work / "04_verified_candidates.json"
        cand_path.write_text(json.dumps(raw_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        grounding = verify_grounding.verify_all(
            repo=repo,
            candidates_doc=raw_doc,
            intake=intake,
            output_path=work / "05_grounding_report.json",
        )
        out_md = work / "REVIEW_COMMENTS.md"
        out_json = work / "review_result.json"
        res = reduce_and_render.reduce_and_render(
            candidates_doc=raw_doc,
            grounding_report=grounding,
            intake=intake,
            out_md=out_md,
            out_json=out_json,
            repo_root=repo,
        )
        results_by_case[cid] = res

        if cid in {"C_CASE_01", "JAVA_CASE_01"}:
            shutil.copyfile(out_md, samples_dir / f"{cid}_REVIEW_COMMENTS.md")

    # NOW unseal hidden_gt.json and score!
    hidden_gt = json.loads((SUITE_ROOT / "hidden_gt.json").read_text(encoding="utf-8"))

    # 1. File-level TP/FP/TN/FN across all 12 cases (tests both recall on vuln & FP suppression on safe cases)
    tp = fp = fn = tn = 0
    cwe_exact_on_tp = 0
    patch_clean_on_tp = 0
    case_details = []
    scorer_cases = []

    for gt in hidden_gt:
        cid = gt["case_id"]
        pred_doc = results_by_case[cid]
        findings = pred_doc.get("findings", [])
        pred_vuln = len(findings) > 0
        gt_vuln = gt["vulnerable"]

        if gt_vuln and pred_vuln:
            tp += 1
            pred_cwe = findings[0]["primary_cwe"]
            cwe_match = (pred_cwe == gt["primary_cwe"])
            if cwe_match:
                cwe_exact_on_tp += 1
            g = findings[0].get("grounding", {})
            if g.get("patch_status") == "APPLIED_CLEAN" and g.get("patch_hazards_cleared") is not False:
                patch_clean_on_tp += 1
            outcome = "TP"
        elif (not gt_vuln) and pred_vuln:
            fp += 1
            cwe_match = False
            outcome = "FP"
        elif gt_vuln and (not pred_vuln):
            fn += 1
            cwe_match = False
            outcome = "FN"
        else:
            tn += 1
            cwe_match = True
            outcome = "TN"

        case_details.append({
            "case_id": cid,
            "benchmark": gt["benchmark"],
            "orig_name": gt["orig_name"],
            "language": gt["language"],
            "mode": gt["mode"],
            "gt_vulnerable": gt_vuln,
            "gt_cwe": gt["primary_cwe"],
            "pred_count": len(findings),
            "pred_cwes": [f["primary_cwe"] for f in findings],
            "outcome": outcome,
            "cwe_exact_match": cwe_match,
            "patch_status": (findings[0].get("grounding", {}).get("patch_status") if findings else None),
        })

        # Build scorer case for cases with GT lines (CASTLE) or file-level match
        gt_items = []
        if gt_vuln:
            gt_line = gt["lines"][0] if gt["lines"] else (findings[0]["root_cause_location"]["start_line"] if findings else 1)
            gt_items.append({
                "primary_cwe": gt["primary_cwe"],
                "root_cause_location": {"file": gt["file"], "start_line": gt_line, "end_line": gt["lines"][-1] if gt["lines"] else gt_line},
            })
        scorer_cases.append({
            "case_id": cid,
            "language": gt["language"],
            "mode": gt["mode"],
            "predicted": pred_doc,
            "ground_truth": gt_items,
        })

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # Strict CWE-aware file-level score (must detect vuln AND match CWE)
    strict_tp = sum(1 for d in case_details if d["outcome"] == "TP" and d["cwe_exact_match"])
    strict_fp = fp + sum(1 for d in case_details if d["outcome"] == "TP" and not d["cwe_exact_match"])
    strict_fn = fn + sum(1 for d in case_details if d["outcome"] == "TP" and not d["cwe_exact_match"])
    strict_p = strict_tp / (strict_tp + strict_fp) if (strict_tp + strict_fp) else 0.0
    strict_r = strict_tp / (strict_tp + strict_fn) if (strict_tp + strict_fn) else 0.0
    strict_f1 = 2 * strict_p * strict_r / (strict_p + strict_r) if (strict_p + strict_r) else 0.0

    scorer_report = metrics_scorer.score_cases(scorer_cases, line_tolerance=10)
    attr_report = error_attribution.attribute_errors(scorer_cases, line_tolerance=10)

    summary = {
        "file_level_detection": {
            "total_cases": len(hidden_gt),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "cwe_exact_on_tp": round(cwe_exact_on_tp / max(1, tp), 4),
            "patch_apply_and_clean_on_tp": round(patch_clean_on_tp / max(1, tp), 4),
        },
        "strict_cwe_matched_detection": {
            "tp": strict_tp, "fp": strict_fp, "fn": strict_fn, "tn": tn,
            "precision": round(strict_p, 4),
            "recall": round(strict_r, 4),
            "f1": round(strict_f1, 4),
        },
        "metrics_scorer_report": scorer_report,
        "rsi_error_attribution": attr_report,
        "case_details": case_details,
    }
    out_summary = BENCH_ROOT / "e2e_validation_summary.json"
    out_summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
