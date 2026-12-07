from __future__ import annotations

import hashlib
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

import reduce_and_render as rr
import ordinary_delivery as od
import render_outputs as ro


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


class WorkDirFacadeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        (self.repo / "S.java").write_text(
            "class S {\n    int total(int n) {\n        return n;\n    }\n    int other(int x) {\n        return x;\n    }\n}\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-qm", "base")
        (self.repo / "S.java").write_text(
            "class S {\n    int total(int n) {\n        return n + n;\n    }\n    int other(int x) {\n        return x;\n    }\n}\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-qm", "head")
        self.head = _git(self.repo, "rev-parse", "HEAD")

        self.work = self.root / "work"
        self.work.mkdir()
        self.intake = {
            "mode": "mr",
            "languages": ["java"],
            "head_commit": self.head,
            "target_files": [{"path": "S.java", "changed_lines": [3], "deleted_hunks": []}],
        }
        (self.work / "00_intake.json").write_text(json.dumps(self.intake), encoding="utf-8")
        (self.work / "00_stage0_summary.json").write_text(
            json.dumps(
                {
                    "routing_tier": "A",
                    "slice_count": 1,
                    "omitted_low_risk_count": 0,
                    "inlined_callee_count": 0,
                    "hint_count": 0,
                    "timings_ms": {"total": 12},
                }
            ),
            encoding="utf-8",
        )

        # Build an ordinary business candidate + two observation/counterexample candidates
        self.b1 = {
            "candidate_id": "B1",
            "finding_kind": "business_correctness",
            "falsifier_verdict": "CONFIRMED_STATIC",
            "title": "Total doubles its argument",
            "primary_cwe": "CWE-682",
            "confidence": 0.9,
            "severity": "MEDIUM",
            "mr_relation": "INTRODUCED_BY_DIFF",
            "root_cause_location": {"file": "S.java", "symbol": "total", "start_line": 3, "end_line": 3},
            "reason": {
                "mechanism": "Returned total adds n twice.",
                "trigger_example": "total(3) returns 6 instead of 3.",
                "impact": "Callers receive doubled totals.",
            },
            "solution": {
                "fix_guidance": "Return the single argument n directly.",
                "source_edits": [
                    {
                        "start_line": 3,
                        "old_lines": ["        return n + n;"],
                        "new_lines": ["        return n;"],
                    }
                ],
            },
            "claim_check": {
                "effect": "supported",
                "impact": "actionable",
                "evidence": "Line 3 returns n + n.",
                "control": "Zero returns zero.",
                "patch_control": "total(3) returns 3 and total(0) stays 0.",
            },
        }
        self.obs_raw = {
            "head": self.head,
            "candidate_id": "P1",
            "finding_kind": "performance",
            "observations": [
                {"id": "path", "value": 2, "unit": "calls", "input": "actual caller"},
                {"id": "control", "value": 1, "unit": "calls", "input": "baseline caller"},
            ],
            "effects": [{"id": "extra", "measurement": "path", "operator": "gt", "threshold": 1}],
        }
        obs_bytes = json.dumps(self.obs_raw).encode("utf-8")
        self.p1 = {
            "candidate_id": "P1",
            "finding_kind": "performance",
            "falsifier_verdict": "REFUTED",
            "title": "Minor repeated call",
            "disposition_reason": "Measured cost is bounded.",
            "observation_interpretation": {
                "head": self.head,
                "candidate_id": "P1",
                "record_sha256": hashlib.sha256(obs_bytes).hexdigest(),
                "readings": {"path": 2, "control": 1},
                "observed_effects": {"extra": True},
            },
        }
        (self.work / "observations").mkdir()
        (self.work / "observations" / "p1.json").write_bytes(obs_bytes)

        (self.work / "03_raw_candidates.json").write_text(
            json.dumps(
                {
                    "candidates": [
                        {"candidate_id": "B1", "title": self.b1["title"], "finding_kind": "business_correctness"},
                        {"candidate_id": "P1", "title": self.p1["title"], "finding_kind": "performance"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (self.work / "04_verified_candidates.json").write_text(
            json.dumps({"mode": "mr", "candidates": [self.b1], "refuted": [self.p1]}),
            encoding="utf-8",
        )
        (self.work / "ordinary_delivery.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "head": self.head,
                    "planned_topics": ["business", "performance"],
                    "discovery": {
                        "business": {"status": "returned", "candidate_ids": ["B1"]},
                        "performance": {"status": "returned", "candidate_ids": ["P1"]},
                    },
                    "adjudication": {"expected_ids": ["B1", "P1"], "returned_ids": ["B1", "P1"]},
                }
            ),
            encoding="utf-8",
        )

    def _run(self, script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS / script_name), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_verify_grounding_work_dir_and_validation(self) -> None:
        bad = self._run("verify_grounding.py", ["--repo", str(self.repo)])
        self.assertNotEqual(bad.returncode, 0)

        res = self._run("verify_grounding.py", ["--repo", str(self.repo), "--work-dir", str(self.work)])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        meta = json.loads(res.stdout)
        self.assertEqual(meta["total_candidates"], 1)
        self.assertEqual(meta["passed_count"], 1)
        report_path = self.work / "05_grounding_report.json"
        self.assertTrue(report_path.is_file())
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["results"][0]["grounding_passed"])

        custom_out = self.root / "custom_grounding.json"
        res_override = self._run(
            "verify_grounding.py",
            ["--repo", str(self.repo), "--work-dir", str(self.work), "--output", str(custom_out)],
        )
        self.assertEqual(res_override.returncode, 0, msg=res_override.stderr)
        self.assertTrue(custom_out.is_file())

    def test_reduce_and_render_work_dir_auto_discovery_and_explicit_mode(self) -> None:
        bad = self._run("reduce_and_render.py", ["--repo", str(self.repo)])
        self.assertNotEqual(bad.returncode, 0)

        # First run grounding via --work-dir so we can bind exact patch hash into patch_behavior + patch_counterexamples
        g_res = self._run("verify_grounding.py", ["--repo", str(self.repo), "--work-dir", str(self.work)])
        self.assertEqual(g_res.returncode, 0, msg=g_res.stderr)
        report = json.loads((self.work / "05_grounding_report.json").read_text(encoding="utf-8"))
        patch_diff = report["results"][0]["verified_patch_diff"]
        patch_sha = hashlib.sha256(patch_diff.encode("utf-8")).hexdigest()

        (self.work / "patch_behavior").mkdir()
        (self.work / "patch_behavior" / "b1.json").write_text(
            json.dumps(
                {
                    "candidate_id": "B1",
                    "head": self.head,
                    "patch_sha256": patch_sha,
                    "oracle": "unit fixture",
                    "cases": [
                        {"id": "trig", "role": "trigger", "state": "fixed", "expected": "3", "actual": "3"},
                        {"id": "ctrl", "role": "control", "state": "preserved", "expected": "0", "actual": "0"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.work / "patch_counterexamples").mkdir()
        (self.work / "patch_counterexamples" / "b1_ce.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "candidate_id": "B1",
                    "head": self.head,
                    "patch_sha256": patch_sha,
                    "trigger": "negative input overflow",
                    "expected": "clamped value",
                    "after_patch": "raw negative pass-through",
                    "reason": "Independent caller clamp expectation conflicts with bare return n.",
                    "anchors": [
                        {"file": "S.java", "start_line": 2, "end_line": 4, "lines": ["    int total(int n) {", "        return n + n;", "    }"]},
                        {"file": "S.java", "start_line": 5, "end_line": 7, "lines": ["    int other(int x) {", "        return x;", "    }"]},
                    ],
                }
            ),
            encoding="utf-8",
        )

        r_res = self._run("reduce_and_render.py", ["--repo", str(self.repo), "--work-dir", str(self.work)])
        self.assertEqual(r_res.returncode, 0, msg=r_res.stderr)
        meta = json.loads(r_res.stdout)
        self.assertIn("review_status", meta)
        self.assertTrue((self.work / "REVIEW_COMMENTS.md").is_file())
        self.assertTrue((self.work / "review_result.json").is_file())

        result = json.loads((self.work / "review_result.json").read_text(encoding="utf-8"))
        self.assertIn("ordinary_completeness", result)
        self.assertEqual(result["ordinary_completeness"]["status"], "complete")
        self.assertIn("candidate_history", result)
        self.assertTrue(result["candidate_history"]["reconciled"])
        self.assertIn("telemetry", result)
        self.assertEqual(result["telemetry"]["routing_tier"], "A")
        self.assertIn("patch_behavior_checks", result)
        self.assertIn("B1", result["patch_behavior_checks"])
        self.assertIn("patch_static_counterexample_checks", result)
        self.assertIn("B1", result["patch_static_counterexample_checks"])
        self.assertIn("observation_checks", result)
        self.assertIn("P1", result["observation_checks"])
        self.assertEqual(result["review_status"], "incomplete")  # B1 vetoed by static counterexample -> patch_pending

        # Verify explicit flags without --work-dir remain backward compatible
        exp_md = self.root / "explicit" / "OUT.md"
        exp_json = self.root / "explicit" / "OUT.json"
        e_res = self._run(
            "reduce_and_render.py",
            [
                "--candidates",
                str(self.work / "04_verified_candidates.json"),
                "--grounding",
                str(self.work / "05_grounding_report.json"),
                "--intake",
                str(self.work / "00_intake.json"),
                "--repo",
                str(self.repo),
                "--out-md",
                str(exp_md),
                "--out-json",
                str(exp_json),
            ],
        )
        self.assertEqual(e_res.returncode, 0, msg=e_res.stderr)
        self.assertTrue(exp_md.is_file())
        self.assertTrue(exp_json.is_file())
        exp_doc = json.loads(exp_json.read_text(encoding="utf-8"))
        self.assertEqual(exp_doc["summary"]["confirmed_count"], 1)

    def test_reduce_and_render_reexports_split_symbols(self) -> None:
        for name in (
            "ALLOWED_CONFIRMED_VERDICTS",
            "_PATCH_ERRORS",
            "_pending",
            "candidate_history",
            "_ordinary_completeness",
            "_ordinary_anchor",
            "_source_effect_pending_impact",
            "_bound_cross_file_fix",
        ):
            self.assertIs(getattr(rr, name), getattr(od, name))
        for name in (
            "SARIF_LEVEL_MAP",
            "_compute_fingerprint",
            "render_markdown",
            "render_sarif",
            "append_ordinary_markdown_sections",
        ):
            self.assertIs(getattr(rr, name), getattr(ro, name))
        self.assertTrue(callable(rr.candidate_digest))


if __name__ == "__main__":
    unittest.main()
