import hashlib,json,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"skill/cwe-code-review/scripts"))
from read_ordinary_decision import restore

class TestOrdinaryDecision(unittest.TestCase):
    def setUp(self):
        loc=dict(file="Item.java",symbol="read",start_line=2,end_line=3)
        self.row=dict(candidate_id="x",title="item",finding_kind="performance",falsifier_verdict="NEEDS_EVIDENCE",
            disposition_reason="work is unquantified",severity="LOW",confidence=.6,primary_cwe="CWE-400",
            root_cause_location=loc,sink_location=loc,reason=dict(mechanism="copy",trigger_example="read twice",impact="allocation"),
            claim_check=dict(effect="supported",impact="unresolved",evidence="copy occurs",control="one call",patch_control="existing value"),
            solution=None)
    def read(self,raw,ids=("x",),end=True,digest=None):
        return restore(raw,expected_ids=ids,reply_sha256=digest or hashlib.sha256(raw).hexdigest(),end_turn=end)
    def test_complete_row_unchanged(self):
        self.assertEqual(self.read(json.dumps(self.row).encode()),{"candidates":[self.row]})
    def test_dead_turn_digest_and_batch(self):
        b=json.dumps(self.row).encode()
        for kw in (dict(end=False),dict(digest="0"*64),dict(ids=["x","y"]),dict(ids=["y"]),dict(ids=[])):
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.read(b,**kw)
    def test_no_invention_from_tool_call_or_fragment(self):
        for b in (b'{"tool":"shell"}',b'{"candidate_id":"x"}',b'{"candidates":[]}',b'{"candidate_id":"x",',b""):
            with self.subTest(b=b),self.assertRaises(ValueError):self.read(b)
    def test_cannot_smuggle_duplicate_or_extra_keys(self):
        b=json.dumps(self.row).encode()
        for altered in (b.replace(b'{',b'{"title": "another", ',1),json.dumps(dict(self.row,command="run")).encode(),b+b):
            with self.assertRaises(ValueError):self.read(altered)
    def test_missing_or_invalid_evidence(self):
        for k,v in (("confidence",True),("finding_kind","other"),("reason",{}),("claim_check",{}),("sink_location",{}),("solution",[])):
            with self.subTest(k=k),self.assertRaises(ValueError):self.read(json.dumps(dict(self.row,**{k:v})).encode())
