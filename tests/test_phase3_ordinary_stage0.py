from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skill" / "cwe-code-review" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import ordinary_perf_probes as opp
import ordinary_review_paths as orp
import stage0_prepare


def _git(repo: Path, *args: str) -> str:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=tester",
            "-c",
            "user.email=tester@example.invalid",
            "-c",
            "commit.gpgSign=false",
            *args,
        ],
        stderr=subprocess.DEVNULL,
    )
    return out.decode("utf-8").strip()


class Phase3OrdinaryStage0Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_java_perf_probes_positive_and_negative_controls(self) -> None:
        java_lines = [
            "import java.util.concurrent.*;",
            "import java.util.regex.*;",
            "class CacheService {",
            "    private final ConcurrentHashMap<String, Pattern> cache = new ConcurrentHashMap<>();",
            "    private final ConcurrentHashMap<String, Pattern> fast = new ConcurrentHashMap<>();",
            "    private static final Pattern HOISTED = Pattern.compile(\"^[a-z]+$\");",
            "    synchronized Pattern getMeta(String key) {",
            "        return lookupSync(key);",
            "    }",
            "    synchronized Pattern lookupSync(String key) {",
            "        return cache.get(key);",
            "    }",
            "    Pattern resolveHot(String key) {",
            "        return cache.computeIfAbsent(key, k -> Pattern.compile(k));",
            "    }",
            "    Pattern resolveFast(String key) {",
            "        Pattern hit = fast.get(key);",
            "        if (hit != null) return hit;",
            "        return fast.computeIfAbsent(key, k -> HOISTED);",
            "    }",
            "    int scanItems(java.util.List<String> items) {",
            "        int n = 0;",
            "        for (String item : items) {",
            "            Pattern p = Pattern.compile(item);",
            "            if (p.matcher(item).matches()) n++;",
            "        }",
            "        return n;",
            "    }",
            "    boolean cleanCheck(String s) {",
            "        return HOISTED.matcher(s).matches();",
            "    }",
            "}",
        ]
        # Mark lines in getMeta, resolveHot, resolveFast, scanItems, cleanCheck as changed
        changed = {7, 8, 10, 14, 17, 19, 24, 30}
        hits = opp.scan_file_perf_probes(java_lines, "java", "src/CacheService.java", changed, changed)
        by_rule = {}
        for h in hits:
            by_rule.setdefault(h["rule_id"], []).append(h)

        self.assertIn("JAVA_HOT_SYNCHRONIZED", by_rule)
        self.assertTrue(any(h["detail"] == "nested_or_redundant_synchronized" and h["symbol"] == "getMeta" for h in by_rule["JAVA_HOT_SYNCHRONIZED"]))
        self.assertTrue(any(h["detail"] == "synchronized_on_read_or_cache" and h["symbol"] == "lookupSync" for h in by_rule["JAVA_HOT_SYNCHRONIZED"]))

        compute_hits = by_rule.get("JAVA_CONCURRENT_MAP_COMPUTE_HOT", [])
        self.assertEqual([h["line"] for h in compute_hits], [14])  # line 19 guarded by fast.get() must NOT fire

        loop_hits = by_rule.get("JAVA_LOOP_INVARIANT_ALLOC_OR_COMPILE", [])
        self.assertEqual([h["line"] for h in loop_hits], [24])  # line 30 outside loop with HOISTED must NOT fire

    def test_cpp_perf_probes_positive_and_negative_controls(self) -> None:
        cpp_lines = [
            "#include <map>",
            "#include <mutex>",
            "#include <regex>",
            "#include <string>",
            "#include <vector>",
            "void badLoop(std::mutex& mtx, const std::vector<std::string>& items) {",
            "    std::vector<int> out;",
            "    for (const auto& s : items) {",
            "        std::lock_guard<std::mutex> guard(mtx);",
            "        std::regex re(s);",
            "        out.push_back(static_cast<int>(s.size()));",
            "    }",
            "}",
            "void cleanSingleLockAndReserved(std::mutex& mtx, const std::vector<std::string>& items) {",
            "    std::lock_guard<std::mutex> guard(mtx);",
            "    std::vector<int> out;",
            "    out.reserve(items.size());",
            "    for (const auto& s : items) {",
            "        out.push_back(static_cast<int>(s.size()));",
            "    }",
            "}",
            "int doubleLookup(std::map<int, int>& m, int k) {",
            "    if (m.count(k)) {",
            "        return m[k];",
            "    }",
            "    return 0;",
            "}",
            "int cleanSingleLookup(std::map<int, int>& m, int k) {",
            "    auto it = m.find(k);",
            "    if (it != m.end()) {",
            "        return it->second;",
            "    }",
            "    return 0;",
            "}",
        ]
        changed = {9, 10, 11, 15, 19, 23, 24, 29, 31}
        hits = opp.scan_file_perf_probes(cpp_lines, "cpp", "src/worker.cpp", changed, changed)
        by_rule = {}
        for h in hits:
            by_rule.setdefault(h["rule_id"], []).append(h)

        lock_hits = by_rule.get("CPP_LOCK_IN_LOOP_OR_NESTED", [])
        self.assertEqual([(h["line"], h["detail"]) for h in lock_hits], [(9, "lock_inside_loop")])

        alloc_hits = by_rule.get("CPP_LOOP_REALLOC_OR_COPY", [])
        self.assertEqual([(h["line"], h["detail"]) for h in alloc_hits], [(10, "regex_in_loop"), (11, "unreserved_push_in_loop")])

        map_hits = by_rule.get("CPP_ORDERED_MAP_DOUBLE_LOOKUP", [])
        self.assertEqual([(h["line"], h["detail"]) for h in map_hits], [(23, "double_container_lookup")])

    def test_contention_scoring_and_stage0_auto_wiring(self) -> None:
        self.assertGreater(orp.evidence_score("    synchronized Value getMeta(String k) {", "performance"), 0)
        self.assertGreater(orp.evidence_score("    return map.computeIfAbsent(k, x -> build(x));", "performance"), 0)

        repo = self.root / "repo"
        (repo / "src").mkdir(parents=True)
        _git(repo, "init", "-q")
        (repo / "src" / "Service.java").write_text(
            "package demo;\n"
            "import java.util.concurrent.ConcurrentHashMap;\n"
            "class Service {\n"
            "    private final ConcurrentHashMap<String, String> cache = new ConcurrentHashMap<>();\n"
            "    synchronized boolean isEnabled(String key) {\n"
            "        return cache.get(key) != null;\n"
            "    }\n"
            "    String resolve(String key) {\n"
            "        return cache.get(key);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (repo / "src" / "Caller.java").write_text(
            "package demo;\n"
            "class Caller {\n"
            "    int run(Service svc, String key) {\n"
            "        if (svc.isEnabled(key)) {\n"
            "            return 1;\n"
            "        }\n"
            "        return 0;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "base")
        base_sha = _git(repo, "rev-parse", "HEAD")

        (repo / "src" / "Service.java").write_text(
            "package demo;\n"
            "import java.util.concurrent.ConcurrentHashMap;\n"
            "class Service {\n"
            "    private final ConcurrentHashMap<String, String> cache = new ConcurrentHashMap<>();\n"
            "    synchronized boolean isEnabled(String key) {\n"
            "        return resolve(key) != null;\n"
            "    }\n"
            "    synchronized String resolve(String key) {\n"
            "        return cache.computeIfAbsent(key, k -> k.trim());\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "head")
        head_sha = _git(repo, "rev-parse", "HEAD")

        # 1. With ordinary_paths=True: base_commit recorded, perf_probes + return_consumers auto-wired
        work_ord = self.root / "work_ord"
        summary_ord = stage0_prepare.run_stage0(
            repo=repo,
            mode="mr",
            base=base_sha,
            head=head_sha,
            work_dir=work_ord,
            ordinary_paths=True,
        )
        intake = json.loads((work_ord / "00_intake.json").read_text(encoding="utf-8"))
        self.assertEqual(intake["base_commit"], base_sha)
        self.assertEqual(intake["head_commit"], head_sha)

        probes_path = work_ord / "ordinary_discovery" / "perf_probes.json"
        self.assertTrue(probes_path.is_file())
        probes_doc = json.loads(probes_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(probes_doc["probe_count"], 2)
        probe_rules = {p["rule_id"] for p in probes_doc["probes"]}
        self.assertIn("JAVA_HOT_SYNCHRONIZED", probe_rules)
        self.assertIn("JAVA_CONCURRENT_MAP_COMPUTE_HOT", probe_rules)
        self.assertEqual(summary_ord["ordinary_perf_probes"]["probe_count"], probes_doc["probe_count"])

        rc_src = work_ord / "return_consumers" / "source.txt"
        rc_idx_path = work_ord / "return_consumers" / "index.json"
        self.assertTrue(rc_src.is_file())
        self.assertTrue(rc_idx_path.is_file())
        rc_idx = json.loads(rc_idx_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(rc_idx["delivered_consumers"]), 1)
        self.assertIn("if (svc.isEnabled(key))", rc_src.read_text(encoding="utf-8"))
        self.assertEqual(summary_ord["ordinary_return_consumers"]["delivered_consumers"], len(rc_idx["delivered_consumers"]))

        # Performance discovery packet prioritizes synchronized/computeIfAbsent
        perf_pkt = (work_ord / "ordinary_discovery" / "performance.txt").read_text(encoding="utf-8")
        self.assertIn("computeIfAbsent", perf_pkt)

        # 2. With ordinary_paths=False (default security CWE path): NO perf_probes, NO return_consumers, NO security pollution
        work_sec = self.root / "work_sec"
        summary_sec = stage0_prepare.run_stage0(
            repo=repo,
            mode="mr",
            base=base_sha,
            head=head_sha,
            work_dir=work_sec,
            ordinary_paths=False,
        )
        self.assertFalse((work_sec / "ordinary_discovery" / "perf_probes.json").exists())
        self.assertFalse((work_sec / "return_consumers").exists())
        self.assertNotIn("ordinary_perf_probes", summary_sec)
        self.assertNotIn("ordinary_return_consumers", summary_sec)
        sec_hints = json.loads((work_sec / "02b_static_hints.json").read_text(encoding="utf-8"))
        self.assertFalse(any(h.get("source") == "ordinary_perf_probes" for h in sec_hints["hints"]))

    def test_diff_file_without_base_skips_return_consumers_gracefully(self) -> None:
        repo = self.root / "diff_repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "Demo.java").write_text("class Demo { int f() { return 1; } }\n", encoding="utf-8")
        _git(repo, "init", "-q")
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "init")
        (repo / "src" / "Demo.java").write_text(
            "import java.util.concurrent.ConcurrentHashMap;\n"
            "class Demo {\n"
            "    ConcurrentHashMap<String, String> m = new ConcurrentHashMap<>();\n"
            "    synchronized String f(String k) { return m.computeIfAbsent(k, x -> x); }\n"
            "}\n",
            encoding="utf-8",
        )
        diff_text = subprocess.check_output(["git", "-C", str(repo), "diff"], text=True)
        diff_file = self.root / "patch.diff"
        diff_file.write_text(diff_text, encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "second")
        head_sha = _git(repo, "rev-parse", "HEAD")

        work = self.root / "work_diff"
        summary = stage0_prepare.run_stage0(
            repo=repo,
            mode="mr",
            head=head_sha,
            diff_file=diff_file,
            work_dir=work,
            ordinary_paths=True,
        )
        self.assertEqual(summary["ordinary_return_consumers"], {"skipped": "no_pinned_commit_range"})
        self.assertTrue((work / "ordinary_discovery" / "perf_probes.json").is_file())


if __name__ == "__main__":
    unittest.main()
