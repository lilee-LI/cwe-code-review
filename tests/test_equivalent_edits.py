from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

SKILL=Path(__file__).resolve().parents[1]/"skill/cwe-code-review"
sys.path.insert(0,str(SKILL/"scripts"))
from patch_check import business_edit_diff,verify_equivalent_edits,verify_patch
from verify_grounding import verify_all

class EquivalentEdits(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.repo=Path(tmp.name);self.file=self.repo/"N.java"
        self.orig=["class N {","    int count(int n) { return n + n; }","}"]
        self.changed="    int count(int n) { return n; }"
        self.edit=[{"start_line":2,"old_lines":[self.orig[1]],"new_lines":[self.changed]}]
        self.file.write_bytes(("\n".join(self.orig)+"\n").encode())
        self.row={"candidate_id":"n","finding_kind":"performance","falsifier_verdict":"CONFIRMED_STATIC",
            "primary_cwe":"CWE-682","confidence":0.9,"severity":"MEDIUM","title":"Double count",
            "root_cause_location":{"file":"N.java","symbol":"count","start_line":2,"end_line":2},
            "reason":{"mechanism":"This count implementation adds the same ordinary input to itself twice.",
                      "trigger_example":"Three produces six.","impact":"The displayed result doubles."},
            "solution":{"source_edits":self.edit,"fix_guidance":"Return the single count supplied by the caller.",
                        "patch_diff":business_edit_diff(self.file,"N.java",self.edit)}}
    def g(self,row,enable):
        return verify_all(self.repo,{"candidates":[row]},allow_equivalent_edits=enable)["results"][0]

    def test_feature_is_opt_in_and_remains_ordinary_only(self):
        original=self.file.read_bytes()
        self.assertFalse(self.g(self.row,False)["grounding_passed"])
        for kind in ("business_correctness","performance"):
            out=self.g({**self.row,"finding_kind":kind},True)
            self.assertTrue(out["grounding_passed"]);self.assertTrue(out["equivalent_patch_representations"])
            self.assertFalse(out["alternative_diff_normalized"])
            self.assertEqual(out["patched_file_sha256"],hashlib.sha256(original.replace(b"n + n",b"n")).hexdigest())
            self.assertEqual(out["verified_patch_diff"],business_edit_diff(self.file,"N.java",self.edit))
        self.assertFalse(self.g({**self.row,"finding_kind":"other"},True)["grounding_passed"])
        self.assertEqual(self.file.read_bytes(),original)

    def test_every_representation_must_stand_on_its_own(self):
        for changes in ({"source_edits":[{**self.edit[0],"end_line":2}]},
                        {"source_edits":[{**self.edit[0],"old_lines":["stale"]}]},
                        {"patch_diff":self.row["solution"]["patch_diff"].replace("b/N.java","b/Other.java")},
                        {"patch_diff":self.row["solution"]["patch_diff"].replace("+    int count(int n) { return n; }",
                                                                                "+    int count(int n) { return 0; }")},
                        {"patch_diff":""}):
            row=deepcopy(self.row);row["solution"].update(changes)
            out=self.g(row,True);self.assertFalse(out["grounding_passed"]);self.assertNotIn("verified_patch_diff",out)
            self.assertNotIn("equivalent_patch_representations",out)

    def test_final_newline_is_compared_as_bytes_after_real_git_apply(self):
        self.file.write_bytes(b"old\n");edits=[{"start_line":1,"old_lines":["old"],"new_lines":["new"]}]
        diff="--- a/N.java\n+++ b/N.java\n@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n"
        # Both inputs apply successfully with equal logical lines. Their byte results differ.
        self.assertEqual(verify_patch(self.file,"N.java",diff)[1],["new"])
        with self.assertRaisesRegex(ValueError,"different file bytes"):verify_equivalent_edits(self.file,"N.java",edits,diff)
        self.file.write_bytes(b"old")
        generated=business_edit_diff(self.file,"N.java",edits)
        _,meta=verify_equivalent_edits(self.file,"N.java",edits,generated)
        self.assertEqual(meta["patched_file_sha256"],hashlib.sha256(b"new").hexdigest())

    def test_crlf_and_mixed_eol_have_distinct_bytes(self):
        self.file.write_bytes(("\r\n".join(self.orig)+"\r\n").encode())
        patch=business_edit_diff(self.file,"N.java",self.edit)
        _,receipt=verify_equivalent_edits(self.file,"N.java",self.edit,patch)
        expected=self.file.read_bytes().replace(b"n + n",b"n")
        self.assertEqual(receipt["patched_file_sha256"],hashlib.sha256(expected).hexdigest())
        self.file.write_bytes(b"first\nold\nthird\n")
        edits=[{"start_line":2,"old_lines":["old"],"new_lines":["new"]}]
        different="--- a/N.java\n+++ b/N.java\n@@ -1,3 +1,3 @@\n first\n-old\n+new\r\n third\n"
        self.assertEqual(verify_patch(self.file,"N.java",different)[1],["first","new","third"])
        with self.assertRaisesRegex(ValueError,"different file bytes"):verify_equivalent_edits(self.file,"N.java",edits,different)

if __name__=="__main__":unittest.main()
