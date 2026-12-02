import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SKILL_ROOT = PROJECT_ROOT / "skill" / "cwe-code-review"
SCRIPTS_DIR = SKILL_ROOT / "scripts"
CONFIGS_DIR = SKILL_ROOT / "configs"
MEMORY_DIR = SKILL_ROOT / "memory"
WORKBENCH_DIR = PROJECT_ROOT / "workbench"

for p in (SCRIPTS_DIR, WORKBENCH_DIR / "eval", WORKBENCH_DIR / "rsi"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import inspect_repo
import build_repo_memory
import build_context_slice
import static_prefilter
import memory_retrieve
import cwe_lookup
import verify_grounding
import reduce_and_render
import metrics_scorer
import error_attribution
import playbook_promoter


def _git(repo: Path, *args: str) -> None:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")


class TestConfigsAndStdlibPurity(unittest.TestCase):
    def test_configs_and_memory_integrity(self) -> None:
        catalog = json.loads((CONFIGS_DIR / "cwe_catalog.json").read_text(encoding="utf-8"))
        cwes = catalog["cwes"]
        cwe_ids = {c["cwe_id"] for c in cwes}
        self.assertGreaterEqual(len(cwes), 60)
        self.assertGreaterEqual(len(catalog["confusion_pairs"]), 25)

        for card_file in ("cards_java.json", "cards_cpp.json"):
            doc = json.loads((CONFIGS_DIR / card_file).read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(doc["cards"]), 12)
            for card in doc["cards"]:
                for cid in card["candidate_cwes"]:
                    self.assertIn(cid, cwe_ids, f"{cid} missing from cwe_catalog.json in {card_file}")

        rules_doc = json.loads((CONFIGS_DIR / "hazard_rules.json").read_text(encoding="utf-8"))
        for rule in rules_doc["rules"]:
            re.compile(rule["pattern"])
            for np in rule.get("negative_patterns", []):
                re.compile(np)
            for cid in rule["cwe_hints"]:
                self.assertIn(cid, cwe_ids, f"{cid} missing from cwe_catalog.json in {rule['rule_id']}")

        for mem_file in MEMORY_DIR.glob("*.json"):
            doc = json.loads(mem_file.read_text(encoding="utf-8"))
            for entry in doc["entries"]:
                ok, errs = playbook_promoter.check_anti_overfit_hygiene(entry)
                self.assertTrue(ok, f"{mem_file.name} entry failed hygiene: {errs}")
                for cid in entry.get("cwe_ids", []):
                    self.assertIn(cid, cwe_ids, f"{cid} missing from cwe_catalog.json in {mem_file.name}")

    def test_scripts_use_stdlib_only_and_skill_md_concise(self) -> None:
        skill_lines = (SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8").splitlines()
        self.assertLess(len(skill_lines), 150)

        allowed_local = {p.stem for p in SCRIPTS_DIR.glob("*.py")}
        stdlib = sys.stdlib_module_names
        for script in SCRIPTS_DIR.glob("*.py"):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(top in stdlib or top in allowed_local, f"Non-stdlib import {top} in {script.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(top in stdlib or top in allowed_local, f"Non-stdlib import {top} in {script.name}")


class TestEndToEndPipelines(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="cwe_review_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _init_git_repo(self, name: str) -> Path:
        repo = self.tmp_dir / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init")
        return repo

    def test_java_mr_and_stock_pipeline(self) -> None:
        repo = self._init_git_repo("java_repo")
        (repo / "pom.xml").write_text("<project><artifactId>demo</artifactId><dependencies><dependency>org.springframework.boot</dependency></dependencies></project>\n", encoding="utf-8")
        util_dir = repo / "src" / "main" / "java" / "com" / "demo" / "security"
        ctrl_dir = repo / "src" / "main" / "java" / "com" / "demo" / "web"
        util_dir.mkdir(parents=True)
        ctrl_dir.mkdir(parents=True)

        (util_dir / "SecurityUtils.java").write_text(
            "package com.demo.security;\n"
            "public class SecurityUtils {\n"
            "    public static String sanitizeHtml(String raw) {\n"
            "        return raw == null ? \"\" : raw.replace(\"<\", \"&lt;\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (ctrl_dir / "LegacyDao.java").write_text(
            "package com.demo.web;\n"
            "import java.sql.*;\n"
            "public class LegacyDao {\n"
            "    public ResultSet findSafe(Connection conn, String id) throws SQLException {\n"
            "        PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM items WHERE id = ?\");\n"
            "        ps.setString(1, id);\n"
            "        return ps.executeQuery();\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "initial commit")

        # MR commit introducing Path Traversal (CWE-22) and SQLi (CWE-89)
        target_java = ctrl_dir / "FileAndOrderController.java"
        target_java.write_text(
            "package com.demo.web;\n"
            "import java.io.File;\n"
            "import java.io.IOException;\n"
            "import java.nio.file.Files;\n"
            "import java.nio.file.Path;\n"
            "import java.sql.Connection;\n"
            "import java.sql.ResultSet;\n"
            "import java.sql.SQLException;\n"
            "import java.sql.Statement;\n"
            "public class FileAndOrderController {\n"
            "    public byte[] downloadReport(File baseDir, String fileName) throws IOException {\n"
            "        File target = new File(baseDir, fileName);\n"
            "        return Files.readAllBytes(target.toPath());\n"
            "    }\n"
            "    public ResultSet findOrder(Connection conn, String orderId) throws SQLException {\n"
            "        Statement stmt = conn.createStatement();\n"
            "        return stmt.executeQuery(\"SELECT * FROM orders WHERE id = '\" + orderId + \"'\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "add controller")

        work = repo / ".review_work"
        intake = inspect_repo.inspect_repository(repo, mode="mr", work_dir=work)
        self.assertEqual(intake["mode"], "mr")
        self.assertIn("java", intake["languages"])
        self.assertIn("spring-boot", intake["frameworks"])
        self.assertEqual(len(intake["target_files"]), 1)

        repo_mem = build_repo_memory.build_repo_memory(repo, work / "00_intake.json", work)
        validator_names = {v["symbol"] for v in repo_mem["sanitizers_and_validators"]}
        self.assertIn("sanitizeHtml", validator_names)

        slices = build_context_slice.build_context_slices(repo, intake, work)
        self.assertGreaterEqual(slices["slice_count"], 2)
        slice_txt = (work / slices["slices"][0]["slice_path"]).read_text(encoding="utf-8")
        self.assertIn("0011 |", slice_txt)

        hints = static_prefilter.run_static_prefilter(repo, intake, work_dir=work)
        hint_cwes = {c for h in hints["hints"] for c in h["cwe_hints"]}
        self.assertIn("CWE-22", hint_cwes)
        self.assertIn("CWE-89", hint_cwes)

        mem_res = memory_retrieve.retrieve_memory("java", query="path traversal new File", cwe="CWE-22")
        self.assertGreaterEqual(len(mem_res["positive_patterns"]), 1)
        cwe_res = cwe_lookup.lookup_cwe("java", query="path traversal outside base directory")
        self.assertEqual(cwe_res["candidates"][0]["cwe_id"], "CWE-22")

        rel = "src/main/java/com/demo/web/FileAndOrderController.java"
        patch_cwe22 = (
            f"--- a/{rel}\n"
            f"+++ b/{rel}\n"
            "@@ -11,3 +11,7 @@\n"
            "     public byte[] downloadReport(File baseDir, String fileName) throws IOException {\n"
            "-        File target = new File(baseDir, fileName);\n"
            "-        return Files.readAllBytes(target.toPath());\n"
            "+        Path basePath = baseDir.toPath().toAbsolutePath().normalize();\n"
            "+        Path target = basePath.resolve(fileName).normalize();\n"
            "+        if (!target.startsWith(basePath)) {\n"
            "+            throw new IllegalArgumentException(\"Invalid path\");\n"
            "+        }\n"
            "+        return Files.readAllBytes(target);\n"
            "     }\n"
        )
        candidates_doc = {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "CAND-JAVA-1",
                    "title": "downloadReport 存在路径穿越漏洞",
                    "severity": "HIGH",
                    "confidence": 0.92,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackA", "TrackB"],
                    "primary_cwe": "CWE-22",
                    "parent_cwe": "CWE-706",
                    "related_cwe_chain": ["CWE-22"],
                    "root_cause_location": {
                        "file": rel,
                        "symbol": "downloadReport",
                        "start_line": 12,
                        "end_line": 12,
                        "code_snippet": "File target = new File(baseDir, fileName);",
                    },
                    "sink_location": {
                        "file": rel,
                        "symbol": "downloadReport",
                        "start_line": 13,
                        "end_line": 13,
                    },
                    "reason": {
                        "mechanism": "downloadReport 直接使用用户可控的 fileName 拼接 baseDir 构造 File 并调用 Files.readAllBytes，未校验规范化路径是否仍在 baseDir 内。",
                        "trigger_example": "fileName = \"../../etc/passwd\"",
                        "impact": "攻击者可读取服务器上任意可读文件内容。",
                    },
                    "solution": {
                        "fix_guidance": "使用 Path.normalize().startsWith(basePath) 校验路径规范化后仍位于 baseDir 之内。",
                        "patch_diff": patch_cwe22,
                    },
                },
                {
                    "candidate_id": "CAND-JAVA-BAD-LANG",
                    "title": "错误语言 CWE 测试项",
                    "severity": "HIGH",
                    "confidence": 0.90,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "primary_cwe": "CWE-416",  # C/C++ only -> must fail grounding
                    "root_cause_location": {"file": rel, "symbol": "findOrder", "start_line": 16, "end_line": 16},
                    "reason": {"mechanism": "findOrder 使用了 Statement 对象并执行字符串拼接。", "trigger_example": "1' OR '1'='1", "impact": "SQLi"},
                    "solution": {"fix_guidance": "改用 PreparedStatement 参数化查询。"},
                },
                {
                    "candidate_id": "CAND-JAVA-BAD-LINE",
                    "title": "幻觉行号测试项",
                    "severity": "MEDIUM",
                    "confidence": 0.90,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "primary_cwe": "CWE-89",
                    "root_cause_location": {"file": rel, "symbol": "findOrder", "start_line": 999, "end_line": 999},
                    "reason": {"mechanism": "findOrder 拼接 orderId 到 SQL 语句中。", "trigger_example": "1' OR '1'='1", "impact": "SQLi"},
                    "solution": {"fix_guidance": "改用 PreparedStatement 参数化查询。"},
                },
                {
                    "candidate_id": "CAND-JAVA-PREEXISTING",
                    "title": "无关存量测试项",
                    "severity": "LOW",
                    "confidence": 0.85,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "PRE_EXISTING_UNRELATED",
                    "primary_cwe": "CWE-772",
                    "root_cause_location": {
                        "file": "src/main/java/com/demo/web/LegacyDao.java",
                        "symbol": "findSafe",
                        "start_line": 5,
                        "end_line": 5,
                    },
                    "reason": {"mechanism": "findSafe 返回的 PreparedStatement 未在方法内关闭。", "trigger_example": "频繁调用", "impact": "连接泄漏"},
                    "solution": {"fix_guidance": "改用调用方 try-with-resources 关闭资源。"},
                },
            ],
        }

        grounding = verify_grounding.verify_all(repo, candidates_doc, intake)
        by_cid = {r["candidate_id"]: r for r in grounding["results"]}
        self.assertTrue(by_cid["CAND-JAVA-1"]["grounding_passed"], by_cid["CAND-JAVA-1"])
        self.assertEqual(by_cid["CAND-JAVA-1"]["patch_status"], "APPLIED_CLEAN")
        self.assertTrue(by_cid["CAND-JAVA-1"]["patch_hazards_cleared"])
        self.assertFalse(by_cid["CAND-JAVA-BAD-LANG"]["grounding_passed"])
        self.assertFalse(by_cid["CAND-JAVA-BAD-LINE"]["grounding_passed"])

        out_md = work / "REVIEW_COMMENTS.md"
        out_json = work / "review_result.json"
        reduced = reduce_and_render.reduce_and_render(
            candidates_doc, grounding, intake, out_md=out_md, out_json=out_json, repo_root=repo
        )
        self.assertEqual(reduced["summary"]["confirmed_count"], 1)
        self.assertEqual(reduced["summary"]["filtered_count"], 3)

        md_text = out_md.read_text(encoding="utf-8")
        for section in ("CWE 缺陷分类", "缺陷定位", "缺陷原因", "解决方案"):
            self.assertIn(section, md_text)
        self.assertIn("CWE-22", md_text)

        # Stock mode check on same repo
        stock_intake = inspect_repo.inspect_repository(repo, mode="stock", work_dir=work / "stock")
        self.assertEqual(stock_intake["mode"], "stock")
        stock_slices = build_context_slice.build_context_slices(repo, stock_intake, work / "stock")
        self.assertGreaterEqual(len(stock_slices["coverage_manifest"]), 3)

    def test_cpp_mr_pipeline(self) -> None:
        repo = self._init_git_repo("cpp_repo")
        (repo / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\nproject(pkt)\n", encoding="utf-8")
        src_dir = repo / "src"
        src_dir.mkdir()
        (src_dir / "mem_helper.hpp").write_text(
            "#pragma once\n#include <memory>\nstruct ScopedLock { ~ScopedLock() {} };\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "base cpp")

        pkt_cpp = src_dir / "packet_parser.cpp"
        pkt_cpp.write_text(
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "\n"
            "int parse_items(const uint8_t *src, size_t count, size_t item_sz) {\n"
            "    char *buf = (char *)malloc(count * item_sz);\n"
            "    if (!buf) return -1;\n"
            "    memcpy(buf, src, count * item_sz);\n"
            "    free(buf);\n"
            "    return 0;\n"
            "}\n"
            "\n"
            "void log_safe(const char *msg) {\n"
            "    char out[64];\n"
            "    snprintf(out, sizeof(out), \"%s\", msg);\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "add parser")

        work = repo / ".review_work"
        intake = inspect_repo.inspect_repository(repo, mode="mr", work_dir=work)
        self.assertEqual(intake["mode"], "mr")
        self.assertIn("cpp", intake["languages"])

        hints = static_prefilter.run_static_prefilter(repo, intake, work_dir=work)
        self.assertTrue(any(h["rule_id"] == "CPP_ALLOC_ARITHMETIC" for h in hints["hints"]))

        rel = "src/packet_parser.cpp"
        patch_cpp = (
            f"--- a/{rel}\n"
            f"+++ b/{rel}\n"
            "@@ -6,3 +6,6 @@\n"
            " int parse_items(const uint8_t *src, size_t count, size_t item_sz) {\n"
            "-    char *buf = (char *)malloc(count * item_sz);\n"
            "+    if (item_sz != 0 && count > SIZE_MAX / item_sz) {\n"
            "+        return -1;\n"
            "+    }\n"
            "+    size_t total = count * item_sz;\n"
            "+    char *buf = (char *)malloc(total);\n"
            "     if (!buf) return -1;\n"
        )
        candidates_doc = {
            "mode": "mr",
            "candidates": [
                {
                    "candidate_id": "CAND-CPP-1",
                    "title": "parse_items 中 malloc 乘法整数溢出导致堆缓冲区溢出",
                    "severity": "CRITICAL",
                    "confidence": 0.94,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "mr_relation": "INTRODUCED_BY_DIFF",
                    "found_by": ["TrackB"],
                    "primary_cwe": "CWE-190",
                    "parent_cwe": "CWE-682",
                    "related_cwe_chain": ["CWE-190", "CWE-787"],
                    "root_cause_location": {
                        "file": rel,
                        "symbol": "parse_items",
                        "start_line": 7,
                        "end_line": 7,
                    },
                    "sink_location": {"file": rel, "symbol": "parse_items", "start_line": 9, "end_line": 9},
                    "reason": {
                        "mechanism": "parse_items 直接将 count * item_sz 传入 malloc 且无溢出检查，当乘法回绕为极小值后 memcpy 写入大量数据造成堆溢出。",
                        "trigger_example": "item_sz = 16, count = (SIZE_MAX / 16) + 2",
                        "impact": "堆缓冲区越界写（CWE-787），可导致进程崩溃或任意代码执行。",
                    },
                    "solution": {
                        "fix_guidance": "在乘法计算前校验 count > SIZE_MAX / item_sz 并提前返回错误。",
                        "patch_diff": patch_cpp,
                    },
                }
            ],
        }
        grounding = verify_grounding.verify_all(repo, candidates_doc, intake)
        self.assertTrue(grounding["results"][0]["grounding_passed"], grounding["results"][0])
        self.assertEqual(grounding["results"][0]["patch_status"], "APPLIED_CLEAN")

        out_md = work / "REVIEW_COMMENTS.md"
        out_json = work / "review_result.json"
        res = reduce_and_render.reduce_and_render(
            candidates_doc, grounding, intake, out_md=out_md, out_json=out_json, repo_root=repo
        )
        self.assertEqual(res["summary"]["confirmed_count"], 1)
        self.assertIn("CWE-190 -> CWE-787", out_md.read_text(encoding="utf-8"))

    def test_eval_scorer_and_rsi_gates(self) -> None:
        cases = [
            {
                "case_id": "C1",
                "language": "java",
                "mode": "mr",
                "predicted": {
                    "findings": [
                        {
                            "primary_cwe": "CWE-22",
                            "related_cwe_chain": ["CWE-22"],
                            "root_cause_location": {"file": "A.java", "symbol": "f", "start_line": 10, "end_line": 11},
                            "reason": {"mechanism": "A.java 中 f 未校验路径规范化边界。", "trigger_example": "../../a", "impact": "任意文件读"},
                            "solution": {"fix_guidance": "使用 normalize().startsWith() 校验。", "patch_diff": "@@ -10 +10 @@\n-x\n+y\n"},
                            "grounding": {"patch_status": "APPLIED_CLEAN", "patch_hazards_cleared": True},
                        }
                    ],
                    "filtered_out": [],
                },
                "ground_truth": [
                    {"primary_cwe": "CWE-22", "root_cause_location": {"file": "A.java", "symbol": "f", "start_line": 10, "end_line": 11}}
                ],
            },
            {
                "case_id": "C2",
                "language": "cpp",
                "mode": "stock",
                "predicted": {"findings": [], "filtered_out": []},
                "ground_truth": [
                    {"primary_cwe": "CWE-416", "root_cause_location": {"file": "B.cpp", "symbol": "g", "start_line": 20, "end_line": 20}}
                ],
            },
        ]
        metrics = metrics_scorer.score_cases(cases)
        self.assertEqual(metrics["overall"]["tp"], 1)
        self.assertEqual(metrics["overall"]["fn"], 1)
        self.assertAlmostEqual(metrics["overall"]["f1"], 0.6667, places=3)
        self.assertEqual(metrics["overall"]["cwe_exact_acc"], 1.0)
        self.assertEqual(metrics["overall"]["repair_rate"], 1.0)

        attr = error_attribution.attribute_errors(cases)
        self.assertEqual(attr["error_counts"].get("FN_DISCOVERY"), 1)

        # Anti-overfit hygiene must reject drafts with CVE ID or file:line
        bad_ok, _ = playbook_promoter.check_anti_overfit_hygiene({
            "summary": "Fix CVE-2024-9999 in Foo.java:42",
        })
        self.assertFalse(bad_ok)

        # Pareto gate rejects regression even when another metric increases
        reg_gate = playbook_promoter.evaluate_pareto_gate(
            {"overall": {"f1": 0.80, "cwe_exact_acc": 0.80, "loc_line_acc": 0.80, "comment_score": 0.90, "repair_rate": 0.70}},
            {"overall": {"f1": 0.85, "cwe_exact_acc": 0.75, "loc_line_acc": 0.80, "comment_score": 0.90, "repair_rate": 0.70}},
        )
        self.assertFalse(reg_gate["gate_passed"])

        # Pareto gate passes on strict improvement with zero regression
        pass_gate = playbook_promoter.evaluate_pareto_gate(
            {"overall": {"f1": 0.80, "cwe_exact_acc": 0.80, "loc_line_acc": 0.80, "comment_score": 0.90, "repair_rate": 0.70}},
            {"overall": {"f1": 0.84, "cwe_exact_acc": 0.82, "loc_line_acc": 0.80, "comment_score": 0.90, "repair_rate": 0.75}},
        )
        self.assertTrue(pass_gate["gate_passed"])


if __name__ == "__main__":
    unittest.main()
