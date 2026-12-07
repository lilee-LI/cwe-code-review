import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "skill" / "cwe-code-review" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from ordinary_claim_check import check_candidate, check_patch_behavior, main


class OrdinaryDecisions(unittest.TestCase):
    def candidate(self, verdict="CONFIRMED_STATIC", effect="supported", impact="actionable"):
        return {"candidate_id":"F1","finding_kind":"performance","falsifier_verdict":verdict,
                "claim_check":{"effect":effect,"impact":impact,
                               "evidence":"producer.java:2 supplies a new list for both calls.",
                               "control":"Reusing the caller's value returns one instance.",
                               "patch_control":"Collapse the second call and preserve the displayed elements."}}

    def test_supported_bounded_effect_is_not_a_refuted_fact(self):
        item = self.candidate("REFUTED", "supported", "bounded")
        item["claim_check"].pop("patch_control")
        self.assertEqual(check_candidate(item)["disposition"], "supported_observation")
        item["claim_check"]["effect"] = "contradicted"
        self.assertEqual(check_candidate(item)["disposition"], "counterevidence")

    def test_semantic_conflict_and_missing_control_reopen(self):
        for verdict,effect,impact in (
                ("REFUTED", "unresolved", "unresolved"), ("REFUTED", "supported", "actionable"),
                ("CONFIRMED_STATIC","contradicted","actionable"), ("CONFIRMED_STATIC","supported","bounded")):
            with self.subTest(verdict=verdict,effect=effect,impact=impact):
                self.assertEqual(check_candidate(self.candidate(verdict,effect,impact))["status"],"needs_reconciliation")
        for field in ("evidence","control","patch_control"):
            item = self.candidate()
            del item["claim_check"][field]
            self.assertEqual(check_candidate(item)["disposition"], "needs_evidence")

    def test_check_never_publishes_or_changes_candidate(self):
        item=self.candidate()
        original=copy.deepcopy(item)
        self.assertEqual(check_candidate(item)["disposition"],"formal_candidate")
        self.assertEqual(item,original)
        self.assertNotIn("solution",item)
        item["falsifier_verdict"]="NEEDS_EVIDENCE"
        self.assertEqual(check_candidate(item)["disposition"], "needs_evidence")
        self.assertEqual(check_candidate({"finding_kind":"unrelated"})["status"],"not_applicable")


class PatchOutcomes(unittest.TestCase):
    def setUp(self):
        self.head="a"*40
        self.patch=b"--- a/example.java\n+++ b/example.java\n@@ -1 +1 @@\n-return v;\n+return next;\n"
        self.rec={"oracle":"independently recorded display contract","candidate_id":"F1","head":self.head,
                  "patch_sha256":hashlib.sha256(self.patch).hexdigest(),
                  "cases":[{"id":"repeat","role":"trigger","unit":"requests","input":"unchanged selection",
                            "before":2,"after":1,"expected":1},
                           {"id":"changed","role":"control","unit":"selected value","input":"new selection",
                            "before":"new","after":"new","expected":"new"}]}

    def result(self):
        return check_patch_behavior(self.rec,"F1",self.head,self.patch)

    def test_trigger_fixed_and_control_preserved(self):
        out=self.result()
        self.assertEqual(out["status"],"passes_recorded_cases")
        self.assertEqual([r["state"] for r in out["cases"]],["fixed","preserved"])
        self.rec["cases"][1]["after"]="old"
        self.assertEqual(self.result()["status"],"reject_patch")

    def test_regression_when_original_trigger_was_already_correct(self):
        trig=self.rec["cases"][0]
        trig.update(before=1,after=0,expected=1)
        out=self.result()
        self.assertEqual(out["status"],"reject_patch")
        self.assertEqual(out["cases"][0]["state"],"regression")
        trig["after"]=1
        self.assertEqual(self.result()["status"],"inconclusive")
        trig.update(before=3,after=3)
        self.assertEqual(self.result()["cases"][0]["state"],"still_observed")

    def test_verify_scope_exact_diff_and_integrity(self):
        for key,value in (("candidate_id","another"),("head","b"*40),("patch_sha256","0"*64),("oracle","")):
            with self.subTest(key=key):
                d=dict(self.rec,**{key:value})
                self.assertEqual(check_patch_behavior(d,"F1",self.head,self.patch)["status"],"needs_reconciliation")
        with self.assertRaises(ValueError):
            check_patch_behavior(self.rec,"F1","short",self.patch)
        self.assertEqual(check_patch_behavior(self.rec,"F1",self.head,self.patch.rstrip())["status"],"needs_reconciliation")
        for rows in (self.rec["cases"][:1],self.rec["cases"]*2):
            d=dict(self.rec,cases=rows)
            self.assertEqual(check_patch_behavior(d,"F1",self.head,self.patch)["status"],"needs_reconciliation")

    def test_types_evidence_and_valid_before_control_matters(self):
        self.rec["cases"][1].update(before=None,after=None,expected="new")
        self.assertEqual(self.result()["status"],"inconclusive")
        self.rec["cases"][1].update(before=0,after=False,expected=0)
        self.assertEqual(self.result()["status"],"reject_patch")
        self.rec["cases"][0]["after"]=[]
        self.assertEqual(self.result()["status"],"needs_reconciliation")

    def test_cli_uses_provided_artifacts(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td); f=d/"record.json"; p=d/"p.diff"
            f.write_text(json.dumps(self.rec),encoding="utf-8");p.write_bytes(self.patch)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                status=main(["patch",str(f),"--candidate-id","F1","--head",self.head,"--patch",str(p)])
            self.assertEqual(status,0)
            self.assertEqual(json.loads(output.getvalue())["status"],"passes_recorded_cases")
            f.write_text("{broken",encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["patch",str(f),"--candidate-id","F1","--head",self.head,"--patch",str(p)]),2)


if __name__=="__main__":
    unittest.main()
