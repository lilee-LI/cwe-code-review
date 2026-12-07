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
import stage0_prepare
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

        # GT without symbol should yield loc_symbol_acc == None rather than 0.0
        no_sym_cases = [
            {
                "case_id": "NS1",
                "language": "java",
                "mode": "stock",
                "predicted": cases[0]["predicted"],
                "ground_truth": [{"primary_cwe": "CWE-22", "root_cause_location": {"file": "A.java", "start_line": 10, "end_line": 11}}],
            }
        ]
        ns_metrics = metrics_scorer.score_cases(no_sym_cases)
        self.assertIsNone(ns_metrics["overall"]["loc_symbol_acc"])

    def test_stage0_prepare_cross_file_memory_and_routing(self) -> None:
        repo = self._init_git_repo("stage0_repo")
        sec_dir = repo / "src" / "main" / "java" / "com" / "acme" / "security"
        app_dir = repo / "src" / "main" / "java" / "com" / "acme" / "app"
        sec_dir.mkdir(parents=True)
        app_dir.mkdir(parents=True)
        (sec_dir / "PathGuard.java").write_text(
            "package com.acme.security;\n"
            "public class PathGuard {\n"
            "    public static String sanitizePath(String raw) {\n"
            "        return raw.replace(\"..\", \"\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (app_dir / "Runner.java").write_text(
            "package com.acme.app;\n"
            "import com.acme.security.PathGuard;\n"
            "public class Runner {\n"
            "    public void run(String userArg) throws Exception {\n"
            "        String cleaned = PathGuard.sanitizePath(userArg);\n"
            "        Runtime.getRuntime().exec(cleaned);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@e.com", "commit", "-m", "init")

        work = repo / ".review_work"
        summary = stage0_prepare.run_stage0(
            repo=repo,
            mode="stock",
            targets=["src/main/java/com/acme/app/Runner.java"],
            work_dir=work,
        )
        self.assertEqual(summary["routing_tier"], "deep_audit")
        self.assertGreaterEqual(summary["inlined_callee_count"], 1)
        self.assertTrue((work / "00_stage0_summary.json").is_file())
        self.assertTrue((work / "02c_memory_priors.json").is_file())

        # Single-target stock mode must still capture cross-file sanitizer in 01_repo_memory.json
        mem = json.loads((work / "01_repo_memory.json").read_text(encoding="utf-8"))
        self.assertIn("sanitizePath", {v["symbol"] for v in mem["sanitizers_and_validators"]})

        # Callee body should be inlined in slice file
        slices_doc = json.loads((work / "02_context_slices.json").read_text(encoding="utf-8"))
        slice_txt = (work / slices_doc["slices"][0]["slice_path"]).read_text(encoding="utf-8")
        self.assertIn("--- Inlined Callee: src/main/java/com/acme/security/PathGuard.java:", slice_txt)
        self.assertIn("sanitizePath", slice_txt)

        # Pure benign utility file should route to fast_low_risk
        benign = repo / "src" / "main" / "java" / "com" / "acme" / "app" / "MathHelper.java"
        benign.write_text("package com.acme.app;\npublic class MathHelper { public int add(int a, int b) { return a + b; } }\n", encoding="utf-8")
        work2 = repo / ".review_work_fast"
        fast_sum = stage0_prepare.run_stage0(
            repo=repo,
            mode="stock",
            targets=["src/main/java/com/acme/app/MathHelper.java"],
            work_dir=work2,
        )
        self.assertEqual(fast_sum["routing_tier"], "fast_low_risk")

    def test_macro_cpp_and_large_stock_dynamic_slicing(self) -> None:
        cpp_sample = (
            "MY_EXPORT(int)\n"
            "copyData(char *dst, const char *src, size_t n) noexcept(true) {\n"
            "    memcpy(dst, src, n);\n"
            "    return 0;\n"
            "}\n"
        )
        spans = build_context_slice.extract_function_spans(cpp_sample, "cpp")
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0]["name"], "copyData")

        # Build >800 line C file with 5 risky functions + 4 zero-risk functions -> keep 5 risky (<=6), omit 4 zero-risk
        repo = self._init_git_repo("large_c_repo")
        parts: list[str] = []
        for idx in range(1, 6):
            body = "\n".join([f"    int v{k} = {k};" for k in range(100)])
            parts.append(f"void risky_{idx}(char *d, char *s) {{\n    strcpy(d, s);\n{body}\n}}\n")
        for idx in range(1, 5):
            body = "\n".join([f"    int z{k} = {k};" for k in range(100)])
            parts.append(f"int benign_{idx}(int x) {{\n{body}\n    return x + 1;\n}}\n")
        (repo / "big.c").write_text("\n".join(parts), encoding="utf-8")
        work = repo / ".review_work"
        intake = inspect_repo.inspect_repository(repo, mode="stock", targets=["big.c"], work_dir=work)
        manifest = build_context_slice.build_context_slices(repo, intake, work, max_slice_lines=120, max_stock_slices=6)
        self.assertEqual(manifest["slice_count"], 5)
        self.assertEqual(len(manifest["omitted_low_risk_slices"]), 4)
        self.assertTrue(all(s["risk_score"] > 0 for s in manifest["slices"]))

    def test_chinese_bm25_and_cwe_disambig_lookup(self) -> None:
        mem_hits = memory_retrieve.retrieve_memory("cpp", query="缓冲区越界写入 释放后解引用", top_k=5)
        dis_ids = [d["rule_id"] for d in mem_hits["cwe_disambiguation"]]
        self.assertTrue(len(dis_ids) >= 1)

        res_xss = cwe_lookup.lookup_cwe("java", query="HTML sanitizer regex XSS bypass")
        self.assertEqual(res_xss["candidates"][0]["cwe_id"], "CWE-79")
        self.assertIn("CWE-DIS-027", [d["rule_id"] for d in res_xss["disambiguation_rules"]])

    def test_verify_grounding_path_and_bounds_clearance(self) -> None:
        repo = self._init_git_repo("guard_clear_repo")
        c_file = repo / "path_and_copy.c"
        c_file.write_text(
            "#include <string.h>\n"
            "int open_item(const char *base, const char *name, char *out, char *end, const char *src, size_t n) {\n"
            "    char *p = concat_path_file(base, name);\n"
            "    if (out + n >= end) return -1;\n"
            "    memcpy(out, src, n);\n"
            "    return p != NULL ? 0 : -1;\n"
            "}\n",
            encoding="utf-8",
        )
        catalog = json.loads((CONFIGS_DIR / "cwe_catalog.json").read_text(encoding="utf-8"))
        cwe_by_id = {c["cwe_id"].upper(): c for c in catalog["cwes"]}
        rules = json.loads((CONFIGS_DIR / "hazard_rules.json").read_text(encoding="utf-8"))["rules"]

        cand_path = {
            "candidate_id": "G-PATH",
            "primary_cwe": "CWE-22",
            "related_cwe_chain": ["CWE-22"],
            "root_cause_location": {"file": "path_and_copy.c", "symbol": "open_item", "start_line": 3, "end_line": 3},
            "reason": {"mechanism": "concat_path_file 直接拼接未校验 name 参数的斜杠或上级目录穿越。", "trigger_example": "../x", "impact": "路径穿越"},
            "solution": {
                "fix_guidance": "在 concat_path_file 前拦截 '/' 与 '..'。",
                "patch_diff": "--- a/path_and_copy.c\n+++ b/path_and_copy.c\n@@ -2,3 +2,5 @@\n int open_item(const char *base, const char *name, char *out, char *end, const char *src, size_t n) {\n+    if (!name || strchr(name, '/') != NULL || strcmp(name, \"..\") == 0) {\n+        return -1;\n+    }\n     char *p = concat_path_file(base, name);\n",
            },
        }
        res_path = verify_grounding.verify_candidate(cand_path, repo, cwe_by_id, rules)
        self.assertTrue(res_path["grounding_passed"])
        self.assertTrue(res_path["patch_hazards_cleared"])

        cand_copy = {
            "candidate_id": "G-COPY",
            "primary_cwe": "CWE-787",
            "related_cwe_chain": ["CWE-787"],
            "root_cause_location": {"file": "path_and_copy.c", "symbol": "open_item", "start_line": 5, "end_line": 5},
            "reason": {"mechanism": "memcpy 未检查 n 是否小于源长度即执行拷贝。", "trigger_example": "n = 9999", "impact": "越界写"},
            "solution": {
                "fix_guidance": "在调用 memcpy 执行内存拷贝前先校 Length 上限，防止越界写。",
                "patch_diff": "--- a/path_and_copy.c\n+++ b/path_and_copy.c\n@@ -4,3 +4,5 @@\n     if (out + n >= end) return -1;\n+    if (n >= 64) {\n+        return -1;\n+    }\n     memcpy(out, src, n);\n",
            },
        }
        res_copy = verify_grounding.verify_candidate(cand_copy, repo, cwe_by_id, rules)
        self.assertTrue(res_copy["grounding_passed"])
        self.assertTrue(res_copy["patch_hazards_cleared"])

        cand_wrap_unfixed = {
            "candidate_id": "G-WRAP-UNFIXED",
            "primary_cwe": "CWE-190",
            "related_cwe_chain": ["CWE-190", "CWE-787"],
            "root_cause_location": {"file": "path_and_copy.c", "symbol": "open_item", "start_line": 4, "end_line": 4},
            "reason": {"mechanism": "out + n >= end 指针加法在 n 较大时存在未定义回绕风险。", "trigger_example": "n = SIZE_MAX", "impact": "越界写"},
            "solution": {
                "fix_guidance": "改用指针差值 (size_t)(end - out) <= n 比较长度，避免指针加法回绕。",
                "patch_diff": "--- a/path_and_copy.c\n+++ b/path_and_copy.c\n@@ -3,3 +3,5 @@\n     char *p = concat_path_file(base, name);\n+    if (out == NULL) {\n+        return -1;\n+    }\n     if (out + n >= end) return -1;\n",
            },
        }
        res_wrap_unfixed = verify_grounding.verify_candidate(cand_wrap_unfixed, repo, cwe_by_id, rules)
        self.assertTrue(res_wrap_unfixed["grounding_passed"])
        self.assertFalse(res_wrap_unfixed["patch_hazards_cleared"])

        cand_wrap_fixed = {
            "candidate_id": "G-WRAP-FIXED",
            "primary_cwe": "CWE-190",
            "related_cwe_chain": ["CWE-190", "CWE-787"],
            "root_cause_location": {"file": "path_and_copy.c", "symbol": "open_item", "start_line": 4, "end_line": 4},
            "reason": {"mechanism": "out + n >= end 指针加法在 n 较大时存在未定义回绕风险。", "trigger_example": "n = SIZE_MAX", "impact": "越界写"},
            "solution": {
                "fix_guidance": "改用指针差值 (size_t)(end - out) <= n 比较长度，避免指针加法回绕。",
                "patch_diff": "--- a/path_and_copy.c\n+++ b/path_and_copy.c\n@@ -3,3 +3,3 @@\n     char *p = concat_path_file(base, name);\n-    if (out + n >= end) return -1;\n+    if (out == NULL || end < out || (size_t)(end - out) <= n) return -1;\n     memcpy(out, src, n);\n",
            },
        }
        res_wrap_fixed = verify_grounding.verify_candidate(cand_wrap_fixed, repo, cwe_by_id, rules)
        self.assertTrue(res_wrap_fixed["grounding_passed"])
        self.assertTrue(res_wrap_fixed["patch_hazards_cleared"])

        java_zip = repo / "ZipExtractor.java"
        java_zip.write_text(
            "import java.io.*;\n"
            "import java.util.zip.ZipEntry;\n"
            "public class ZipExtractor {\n"
            "    public void extract(String baseDir, ZipEntry entry) throws IOException {\n"
            "        String entryName = entry.getName();\n"
            "        File destFile = new File(baseDir, entryName);\n"
            "        destFile.getParentFile().mkdirs();\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        cand_java_zip = {
            "candidate_id": "G-JAVA-ZIP",
            "primary_cwe": "CWE-22",
            "related_cwe_chain": ["CWE-22"],
            "root_cause_location": {"file": "ZipExtractor.java", "symbol": "extract", "start_line": 6, "end_line": 6},
            "reason": {"mechanism": "extract 未校验 ZipEntry.getName() 规范化路径是否逃逸出 baseDir 目录。", "trigger_example": "../../evil", "impact": "任意文件写入"},
            "solution": {
                "fix_guidance": "构造 destFile 后使用 getCanonicalPath().startsWith() 校验目标路径前缀，越界抛出 IOException。",
                "patch_diff": (
                    "--- a/ZipExtractor.java\n"
                    "+++ b/ZipExtractor.java\n"
                    "@@ -5,3 +5,7 @@\n"
                    "         String entryName = entry.getName();\n"
                    "         File destFile = new File(baseDir, entryName);\n"
                    "+        String rootCanonical = new File(baseDir).getCanonicalPath();\n"
                    "+        if (!destFile.getCanonicalPath().startsWith(rootCanonical + File.separator)) {\n"
                    "+            throw new IOException(\"Zip slip\");\n"
                    "+        }\n"
                    "         destFile.getParentFile().mkdirs();\n"
                ),
            },
        }
        res_java_zip = verify_grounding.verify_candidate(cand_java_zip, repo, cwe_by_id, rules)
        self.assertTrue(res_java_zip["grounding_passed"])
        self.assertTrue(res_java_zip["patch_hazards_cleared"])

    def test_reduce_sarif_and_repo_suppression(self) -> None:
        repo = self._init_git_repo("sarif_ignore_repo")
        (repo / "Demo.java").write_text(
            "public class Demo {\n"
            "    void a() {\n"
            "        // cwe-ignore: CWE-22\n"
            "        new java.io.File(x);\n"
            "    }\n"
            "    void b() { exec(y); }\n"
            "    void c() { sql(z); }\n"
            "}\n",
            encoding="utf-8",
        )
        (repo / ".cwe-review-ignore.json").write_text(
            json.dumps({"suppressions": [{"file": "Demo.java", "cwe": "CWE-78", "line": 6, "reason": "allowlisted CLI"}]}, ensure_ascii=False),
            encoding="utf-8",
        )
        work = repo / ".review_work"
        work.mkdir()
        cands_doc = {
            "mode": "stock",
            "candidates": [
                {
                    "candidate_id": "S1",
                    "title": "Path traversal",
                    "severity": "MEDIUM",
                    "confidence": 0.9,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "primary_cwe": "CWE-22",
                    "root_cause_location": {"file": "Demo.java", "symbol": "a", "start_line": 4, "end_line": 4},
                    "reason": {"mechanism": "Demo.java 中构造 File 未做规范化边界校验。", "trigger_example": "../a", "impact": "越权读"},
                    "solution": {"fix_guidance": "校验路径前缀"},
                },
                {
                    "candidate_id": "S2",
                    "title": "Cmd exec",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "primary_cwe": "CWE-78",
                    "root_cause_location": {"file": "Demo.java", "symbol": "b", "start_line": 6, "end_line": 6},
                    "reason": {"mechanism": "Demo.java 中调用 exec 执行未过滤外部参数。", "trigger_example": ";id", "impact": "RCE"},
                    "solution": {"fix_guidance": "参数白名单"},
                },
                {
                    "candidate_id": "S3",
                    "title": "SQL injection",
                    "severity": "CRITICAL",
                    "confidence": 0.95,
                    "falsifier_verdict": "CONFIRMED_STATIC",
                    "primary_cwe": "CWE-89",
                    "root_cause_location": {"file": "Demo.java", "symbol": "c", "start_line": 7, "end_line": 7},
                    "reason": {"mechanism": "Demo.java 中拼接 SQL 字符串未参数化查询。", "trigger_example": "' OR 1=1--", "impact": "数据泄露"},
                    "solution": {"fix_guidance": "改用 PreparedStatement"},
                },
            ],
        }
        sarif_path = work / "review_result.sarif"
        for c in cands_doc["candidates"]:
            # Fixture for the renderer only; patch verification is covered separately.
            c["solution"]["patch_diff"] = "--- a/Demo.java\n+++ b/Demo.java\n@@ -1 +1 @@\n-old\n+new\n"
        res = reduce_and_render.reduce_and_render(
            candidates_doc=cands_doc,
            # This test isolates suppression and SARIF after a successful verification.
            grounding_report={"results": [
                {"candidate_id": c["candidate_id"], "candidate_sha256": reduce_and_render.candidate_digest(c),
                 "grounding_passed": True, "patch_status": "APPLIED_CLEAN"} for c in cands_doc["candidates"]
            ]},
            intake={"mode": "stock", "languages": ["java"], "repo_root": repo.as_posix()},
            out_md=work / "REVIEW_COMMENTS.md",
            out_json=work / "review_result.json",
            out_sarif=sarif_path,
            repo_root=repo,
            stage0_summary={"routing_tier": "deep_audit", "slice_count": 1, "timings_ms": {"total": 12.3}},
        )
        self.assertEqual(res["summary"]["confirmed_count"], 1)
        self.assertEqual(res["summary"]["suppressed_count"], 2)
        self.assertEqual(len(res["findings"][0]["fingerprint"]), 16)
        self.assertEqual(res["telemetry"]["routing_tier"], "deep_audit")

        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "cwe-code-review")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CWE-89")
        self.assertEqual(sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"], res["findings"][0]["fingerprint"])

    def test_memory_retrieve_mode_filter(self) -> None:
        mem_dir = self.tmp_dir / "mem_mode_test"
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / "fp_suppression_java.json").write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "pattern_id": "MEM-TEST-MR-ONLY",
                            "language": "java",
                            "mode": "mr",
                            "cwe_ids": ["CWE-611"],
                            "tags": ["xml", "mr-security-fix"],
                            "summary": "MR only factory suppression",
                            "safe_idiom": "Only applies in MR mode.",
                            "status": "promoted",
                        },
                        {
                            "pattern_id": "MEM-TEST-GENERAL",
                            "language": "java",
                            "cwe_ids": ["CWE-611"],
                            "tags": ["xml", "disallow-doctype-decl"],
                            "summary": "General disallow-doctype-decl suppression",
                            "safe_idiom": "Applies in both mr and stock modes.",
                            "status": "promoted",
                        },
                    ]
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

        stock_res = memory_retrieve.retrieve_memory("java", query="xml disallow-doctype-decl", cwe="CWE-611", mode="stock", memory_dir=mem_dir)
        stock_ids = [e["pattern_id"] for e in stock_res["fp_suppression"]]
        self.assertEqual(stock_ids, ["MEM-TEST-GENERAL"])

        mr_res = memory_retrieve.retrieve_memory("java", query="xml disallow-doctype-decl", cwe="CWE-611", mode="mr", memory_dir=mem_dir)
        mr_ids = {e["pattern_id"] for e in mr_res["fp_suppression"]}
        self.assertEqual(mr_ids, {"MEM-TEST-MR-ONLY", "MEM-TEST-GENERAL"})

        all_res = memory_retrieve.retrieve_memory("java", query="xml disallow-doctype-decl", cwe="CWE-611", memory_dir=mem_dir)
        all_ids = {e["pattern_id"] for e in all_res["fp_suppression"]}
        self.assertEqual(all_ids, {"MEM-TEST-MR-ONLY", "MEM-TEST-GENERAL"})


if __name__ == "__main__":
    unittest.main()
