import hashlib
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"))
from check_review_observation import check
from reduce_and_render import reduce_and_render

class ReviewObservationTests(unittest.TestCase):
    def setUp(self):
        self.record={"head":"a"*40,"candidate_id":"F1","finding_kind":"performance","observations":[
            {"id":"path","value":2,"unit":"identities in two reads","input":"actual producer"},
            {"id":"control","value":1,"unit":"identities in two reads","input":"immutable copy"}],
            "effects":[{"id":"extra","measurement":"path","operator":"gt","threshold":1}]}
        self.data=json.dumps(self.record).encode()
        self.answer={"head":"a"*40,"candidate_id":"F1","record_sha256":hashlib.sha256(self.data).hexdigest(),
                     "readings":{"path":2,"control":1},"observed_effects":{"extra":True}}

    def test_fact_is_separate_from_actionability(self):
        self.answer["falsifier_verdict"]="REFUTED"
        self.assertEqual(check(self.data,self.answer)["status"],"consistent")
        self.answer["observed_effects"]["extra"]=False
        self.assertEqual(check(self.data,self.answer)["status"],"needs_reconciliation")

    def test_stale_missing_swapped_and_typed_readings(self):
        for key,value in (("head","b"*40),("record_sha256","bad"),("readings",{"path":2}),
                          ("readings",{"path":1,"control":2}),("observed_effects",{"extra":1})):
            self.assertEqual(check(self.data,{**self.answer,key:value})["status"],"needs_reconciliation")
        self.record["observations"]*=2
        with self.assertRaises(ValueError):check(json.dumps(self.record).encode(),self.answer)

    def test_conflicting_refutation_stays_visible_without_becoming_a_finding(self):
        raw={"candidates":[{"candidate_id":"F1","title":"ordinary repeated read"}]}
        row={"candidate_id":"F1","finding_kind":"performance","falsifier_verdict":"REFUTED",
             "disposition_reason":"small bounded cost","observation_interpretation":self.answer}
        def report(r,head="a"*40,records=None):
            return reduce_and_render(r,{"results":[]},{"head_commit":head},raw_candidates=raw,observation_records=records)
        for separate in (False,True):
            doc={"candidates":[],"refuted":[row]} if separate else {"candidates":[row]}
            self.assertEqual(report(doc)["review_status"],"complete")
            measured=report(doc,records=[self.data])
            self.assertEqual(measured["candidate_history"]["items"][0]["state"],"refuted")
            self.assertEqual([r["value"] for r in measured["measured_observations"][0]["measurements"]],[2,1])
            self.assertEqual(measured["findings"],[])
            res=report(doc,head="c"*40,records=[self.data])
            self.assertEqual(res["review_status"],"incomplete")
            self.assertEqual(res["candidate_history"]["items"][0]["state"],"needs_evidence")
            self.assertEqual(res["candidate_history"]["items"][0]["verdict"],"REFUTED")
            self.assertEqual(res["findings"],[])
            self.assertEqual(res["measured_observations"],[])
        row["observation_interpretation"]={**self.answer,"observed_effects":{"extra":False}}
        res=report({"candidates":[row]},records=[self.data])
        self.assertIn("observed_effects.extra",res["filtered_out"][0]["filter_reason"])
