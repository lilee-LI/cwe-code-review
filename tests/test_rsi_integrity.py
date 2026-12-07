import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skill/cwe-code-review"
for p in (SKILL / "scripts", ROOT / "workbench/eval", ROOT / "workbench/rsi"):
    sys.path.insert(0, str(p))

import cwe_lookup
import inspect_repo
import metrics_scorer
import playbook_promoter
import reduce_and_render
import run_claude_eval
import verify_grounding
from patch_check import verify_patch


class ReviewIntegrity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.src = self.repo / "Scale.c"
        self.original = b"int scale(int n) {\n    return 2*n;\n}\n"
        self.src.write_bytes(self.original)
        self.patch = "--- a/Scale.c\n+++ b/Scale.c\n@@ -1,3 +1,3 @@\n int scale(int n) {\n-    return 2*n;\n+    return 3*n;\n }\n"
        loc = {"file": "Scale.c", "symbol": "scale", "start_line": 2, "end_line": 2}
        self.c = {"candidate_id": "one", "falsifier_verdict": "CONFIRMED_STATIC", "confidence": 0.9,
                  "primary_cwe": "CWE-682", "root_cause_location": dict(loc, code_snippet="return 2*n;"),
                  "sink_location": loc, "reason": {"mechanism": "scale doubles a quantity although the contract specifies triples.",
                  "trigger_example": "scale(1) gives 2", "impact": "incorrect count"},
                  "solution": {"fix_guidance": "Apply the specified factor of three.", "patch_diff": self.patch}}

    def run_review(self, candidates, mode="stock"):
        doc = {"candidates": candidates}
        intake = {"mode": mode, "target_files": [{"path": "Scale.c", "changed_lines": [2]}]}
        ground = verify_grounding.verify_all(self.repo, doc, intake)
        result = reduce_and_render.reduce_and_render(doc, ground, intake, repo_root=self.repo)
        return ground, result

    def test_normalized_patch_is_what_markdown_and_json_deliver(self):
        # Broken counts and an omitted terminal LF. The actual edit and old lines are exact.
        self.c["solution"]["patch_diff"] = self.patch.replace("1,3", "1,8").rstrip("\n")
        ground, result = self.run_review([self.c])
        item, = result["findings"]
        self.assertEqual(result["review_status"], "complete")
        self.assertTrue(item["grounding"]["patch_normalized"])
        published = item["solution"]["patch_diff"]
        md = reduce_and_render.render_markdown([item], [], None, {})
        self.assertIn("```diff\n" + published + "```", md)
        self.assertEqual(ground["results"][0]["verified_patch_diff"], published)
        for patch, ok in [(published, True), (self.c["solution"]["patch_diff"], False)]:
            got = subprocess.run(["git", "-C", str(self.repo), "apply", "--check", "-"],
                                 input=patch.encode(), capture_output=True)
            self.assertEqual(got.returncode == 0, ok)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_patch_scope_content_and_presence(self):
        for diff in (self.patch.replace("Scale.c", "Other.c"), self.patch + self.patch,
                     self.patch.replace("-    return 2*n;", "-    return 8*n;"), "", self.patch.replace("1,3", "9,3")):
            with self.subTest(diff=diff):
                self.c["solution"]["patch_diff"] = diff
                g, r = self.run_review([self.c])
                self.assertFalse(g["results"][0]["grounding_passed"])
                self.assertFalse(r["findings"])
                self.assertEqual(r["review_status"], "incomplete")

    def test_crlf_and_eof_edits_preserve_original_bytes(self):
        self.src.write_bytes(self.original.replace(b"\n", b"\r\n"))
        verified, _, _, _ = verify_patch(self.src, "Scale.c", self.patch)
        check = subprocess.run(["git", "-C", str(self.repo), "apply", "--check", "-"], input=verified.encode(),
                               capture_output=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.src.write_bytes(b"one\ntwo")
        eof = "--- a/Scale.c\n+++ b/Scale.c\n@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n+three\n\\ No newline at end of file\n"
        self.assertEqual(verify_patch(self.src, "Scale.c", eof)[0], eof)
        self.assertEqual(self.src.read_bytes(), b"one\ntwo")

    def test_cross_file_sink_and_range(self):
        (self.repo / "Use.c").write_bytes(b"int main(void) { return 0; }\n")
        self.c["sink_location"] = {"file": "Use.c", "start_line": 1}
        self.assertTrue(self.run_review([self.c])[1]["findings"])
        for loc in ({"file": "Use.c", "start_line": 2}, {"file": "../Use.c", "start_line": 1},
                    {"file": "Use.c", "start_line": 1, "code_snippet": "wrong"}, {"file": "Use.c", "start_line": True}):
            self.c["sink_location"] = loc
            self.assertFalse(self.run_review([self.c])[1]["findings"])

    def test_missing_stale_and_duplicate_evidence_cannot_publish(self):
        doc = {"candidates": [self.c]}
        g = verify_grounding.verify_all(self.repo, doc)
        for report in [None, {"results": []}, {"results": g["results"] * 2}]:
            self.assertFalse(reduce_and_render.reduce_candidates(doc, report)[0])
        self.c["solution"]["patch_diff"] = self.patch.replace("3*n", "4*n")
        self.assertFalse(reduce_and_render.reduce_candidates(doc, g)[0])
        self.assertFalse(self.run_review([self.c, self.c])[1]["findings"])
        with self.assertRaises(ValueError):
            reduce_and_render.reduce_and_render({"candidates": []}, None)
        with self.assertRaises(ValueError):
            verify_grounding.verify_all(self.repo, {})

    def test_missing_verdict_confidence_and_mr_relation_stay_pending(self):
        for k in ("falsifier_verdict", "confidence"):
            c = dict(self.c)
            c.pop(k)
            self.assertEqual(self.run_review([c])[1]["review_status"], "incomplete")
        self.assertFalse(self.run_review([dict(self.c, confidence=float("nan"))])[1]["findings"])
        self.assertFalse(self.run_review([self.c], "mr")[1]["findings"])
        self.assertTrue(self.run_review([dict(self.c, mr_relation="INTRODUCED_BY_DIFF")], "mr")[1]["findings"])

    def test_two_independent_edits_in_one_file_survive(self):
        self.src.write_bytes(self.original + b"int next(int n) {\n    return 2*n;\n}\n")
        second = copy.deepcopy(self.c)
        second.update(candidate_id="two", root_cause_location={"file": "Scale.c", "symbol": "next", "start_line": 5})
        second["sink_location"] = second["root_cause_location"]
        second["solution"]["patch_diff"] = self.patch.replace("scale", "next").replace("1,3", "4,3")
        self.assertEqual(len(self.run_review([self.c, second, dict(self.c, candidate_id="duplicate")])[1]["findings"]), 2)

    def test_external_diff_uses_the_postimage(self):
        diff = self.repo / "change.diff"
        diff.write_bytes(self.patch.encode())
        with self.assertRaisesRegex(ValueError, "postimage mismatch"):
            inspect_repo.inspect_repository(self.repo, mode="mr", diff_file=diff)
        self.src.write_bytes(self.original.replace(b"2*n", b"3*n"))
        report = inspect_repo.inspect_repository(self.repo, mode="mr", diff_file=diff)
        self.assertEqual(report["target_files"][0]["changed_lines"], [2])
        self.assertIsNone(report["head_commit"])

    def test_taxonomy_lookup_in_supported_languages(self):
        for lang in ("java", "c", "cpp"):
            found = cwe_lookup.lookup_cwe(lang, query="assignment instead of comparison in boolean predicate")
            self.assertEqual(found["candidates"][0]["cwe_id"], "CWE-481")
            self.assertEqual(found["candidates"][0]["parent_cwe"], "CWE-480")

    def test_unannotated_locations_and_incomplete_sessions(self):
        doc = {"findings": [self.c]}
        cases = [{"case_id": "n", "ground_truth": [{"primary_cwe": "CWE-682", "root_cause_location": {"file": "Scale.c"}}],
                  "predicted": doc}]
        metrics = metrics_scorer.score_cases(cases)["overall"]
        self.assertEqual(metrics["tp"], 1)
        self.assertIsNone(metrics["loc_line_acc"])
        for cid in ("done", "absent", "partial", "failed"):
            d = self.repo / cid / ".review_work"
            d.mkdir(parents=True)
            if cid != "absent":
                (d / "review_result.json").write_text(json.dumps({"findings": [], "review_status": "incomplete" if cid == "partial" else "complete"}))
                (d / "REVIEW_COMMENTS.md").write_text("代码缺陷检视意见列表", encoding="utf-8")
            if cid == "failed":
                (d.parent / "run_meta.json").write_text('{"status":"TIMEOUT"}')
        ids = ["done", "absent", "partial", "failed"]
        gt = [{"case_id": i, "vulnerable": False, "file": "Scale.c", "primary_cwe": None, "language": "c", "mode": "stock"} for i in ids]
        scores = run_claude_eval.evaluate_run([{"case_id": i} for i in ids], gt, self.repo, SKILL)
        self.assertEqual((scores["file_level"]["tn"], scores["file_level"]["incomplete"]), (1, 3))
        self.assertIsNone(scores["overall"]["loc_line_acc"])

    def test_promotion_needs_observed_metrics_and_complete_delivery(self):
        base = dict.fromkeys(playbook_promoter.PARETO_OBJECTIVES, 0.5)
        candidate = dict(base, f1=0.8)
        self.assertTrue(playbook_promoter.evaluate_pareto_gate(base, candidate)["gate_passed"])
        for change in ({"loc_line_acc": None}, {"incomplete": 1}, {"repair_rate": float("nan")}):
            self.assertFalse(playbook_promoter.evaluate_pareto_gate(base, {**candidate, **change})["gate_passed"])

    def test_nearby_detection_is_not_an_exact_line_hit(self):
        gt = {"primary_cwe": "CWE-682", "root_cause_location": {"file": "Scale.c", "start_line": 5}}
        cases = [{"case_id": "near", "predicted": {"findings": [self.c]}, "ground_truth": [gt]},
                 {"case_id": "missing", "predicted": {}, "ground_truth": []}]
        result = metrics_scorer.score_cases(cases, line_tolerance=4)["overall"]
        self.assertEqual((result["tp"], result["loc_file_acc"], result["loc_line_acc"], result["incomplete"]),
                         (1, 1, 0, 1))
