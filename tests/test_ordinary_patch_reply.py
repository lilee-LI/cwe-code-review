import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"))
from ordinary_patch_reply import merge_solution
from patch_check import candidate_digest

class SinglePatchTests(unittest.TestCase):
    def setUp(self):
        self.i={"candidate_id":"a","falsifier_verdict":"CONFIRMED_STATIC","confidence":.8,"mr_relation":"INTRODUCED_BY_DIFF",
                "finding_kind":"business_correctness","title":"existing impact","solution":{"fix_guidance":"before"}}
        self.g={"candidate_id":"a","candidate_sha256":candidate_digest(self.i),"errors":["missing unified patch_diff"]}
        self.o={"candidate_id":"a","solution":{"fix_guidance":"a proposed repair","source_edits":[]}}
    def test_two_equivalent_envelopes_do_not_change_the_judgment(self):
        out=merge_solution(self.i,self.g,json.dumps(self.o))
        self.assertEqual(out,merge_solution(self.i,self.g,json.dumps({"candidates":[self.o]})))
        self.assertEqual({k:v for k,v in out.items() if k!="solution"},{k:v for k,v in self.i.items() if k!="solution"})
        self.assertNotEqual(self.i["solution"],out["solution"])
        self.assertIsNone(merge_solution(self.i,self.g,'{"candidate_id":"a","solution":null}'))
    def test_wrong_id_changed_decision_duplicate_keys_and_stale_evidence_fail(self):
        for obj in ({**self.o,"candidate_id":"wrong"},{**self.o,"confidence":1},{"candidates":[self.o,self.o]}):
            with self.assertRaises(ValueError):merge_solution(self.i,self.g,json.dumps(obj))
        for g in ({**self.g,"candidate_sha256":"wrong"},{**self.g,"errors":["source_file_missing"]}):
            with self.assertRaises(ValueError):merge_solution(self.i,g,json.dumps(self.o))
        with self.assertRaises(ValueError):merge_solution(self.i,self.g,'{"candidate_id":"b","candidate_id":"a","solution":null}')
