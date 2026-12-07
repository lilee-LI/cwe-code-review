import json
from pathlib import Path
import sys
import tempfile
import unittest

SKILL=Path(__file__).resolve().parents[1]/"skill/cwe-code-review"
sys.path.insert(0,str(SKILL/"scripts"))
from patch_check import business_edit_diff, verify_patch
from verify_grounding import verify_candidate
from reduce_and_render import reduce_candidates


class BusinessEdits(unittest.TestCase):
    def test_git_checked_exact_lines_and_no_workspace_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            r=Path(td); p=r/"Totals.java"
            p.write_bytes(b"class Totals {\r\n    int total(int n) { return n + n; }\r\n}\r\n")
            before=p.read_bytes()
            edit={"start_line":2,"old_lines":["    int total(int n) { return n + n; }"],
                  "new_lines":["    int total(int n) { return n; }"]}
            row={"candidate_id":"R1","title":"A total counts the same entries twice",
                 "finding_kind":"business_correctness","falsifier_verdict":"CONFIRMED_STATIC","primary_cwe":"CWE-682",
                 "confidence":.9,"severity":"Medium","mr_relation":"INTRODUCED_BY_DIFF",
                 "root_cause_location":{"file":p.name,"symbol":"total","start_line":2,"end_line":2},
                 "reason":{"mechanism":"The total adds the same count n to itself when calculating the result.",
                           "trigger_example":"A count of two returns four.","impact":"The caller displays twice the count."},
                 "solution":{"fix_guidance":"Return the single count supplied by the caller.","source_edits":[edit]}}
            catalog={c["cwe_id"]:c for c in json.loads((SKILL/"configs/cwe_catalog.json").read_bytes())["cwes"]}
            def gate(item):
                g=verify_candidate(item,r,catalog,[])
                accepted,_=reduce_candidates({"candidates":[item]},{"results":[g]},repo_root=r)
                return g,accepted
            g,accepted=gate(row)
            self.assertEqual(g["patch_status"],"APPLIED_CLEAN")
            self.assertEqual(len(accepted),1)
            diff=accepted[0]["solution"]["patch_diff"]
            self.assertEqual(verify_patch(p,p.name,diff)[1][1],edit["new_lines"][0])
            self.assertEqual(before,p.read_bytes())
            for changed in (dict(edit,start_line=1),dict(edit,old_lines=["stale"]),dict(edit,old_lines=[]),
                            dict(edit,new_lines=["bad\nline"]),dict(edit,new_lines=edit["old_lines"])):
                with self.assertRaises(ValueError):business_edit_diff(p,p.name,[changed])
            with self.assertRaises(ValueError):business_edit_diff(p,p.name,[edit,edit])
            for bad in (dict(row,solution={**row["solution"],"patch_diff":"bad"}),dict(row,finding_kind="other"),
                        dict(row,primary_cwe="NONE"),dict(row,confidence=.1),dict(row,falsifier_verdict="NEEDS_EVIDENCE")):
                self.assertFalse(gate(bad)[1])
