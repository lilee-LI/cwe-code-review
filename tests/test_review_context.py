import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"))
import review_context as rc
from reduce_and_render import reduce_and_render
from verify_grounding import verify_all


class ContextDelivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "tree"
        self.source.mkdir()
        self.work = self.root / "work"
        (self.root/"Edit.java").write_text("WRONG WORKING TREE", encoding="utf-8")
        (self.source/"Edit.java").write_text("class Edit {\n  int n = 2;\n}\n", encoding="utf-8")
        (self.source/"Helper.java").write_text("class Helper {\n  int twice(int n) { return n+n; }\n}\n", encoding="utf-8")
        self.intake = {"mode":"mr", "head_commit":"abc", "source_snapshot":str(self.source),
                       "target_files":[{"path":"Edit.java", "added_ranges":[{"start":2,"end":2}],
                                        "deleted_hunks":[{"old_start":2,"new_anchor_line":2,"lines":["  int n = 1;"]}]}]}
        self.sl = {"slices":[{"symbol":"get", "callers":[], "inlined_callees":[
            {"symbol":"twice", "file":"Helper.java", "start_line":2, "end_line":2}]}]*2}

    def test_source_old_lines_dedup_and_offsets(self):
        first = rc.build(self.root, self.intake, self.sl, self.work)
        data, index = rc.read_packet(self.work, expected_head="abc")
        self.assertTrue(index["complete"])
        self.assertEqual(data.count(b"int twice("), 1)
        self.assertIn(b"2 |   int n = 1;", data)
        self.assertIn(b"2 |   int n = 2;", data)
        self.assertNotIn(b"WRONG WORKING", data)
        for sec in index["sections"]:
            body = data[sec["offset"]:sec["offset"]+sec["bytes"]]
            self.assertEqual(json.loads(body.splitlines()[0])["file"], sec["file"])
        self.assertEqual(first, rc.build(self.root, self.intake, self.sl, self.work))
        c = rc.build(self.root, self.intake, self.sl, self.work, related=False)
        self.assertTrue(c["complete"])
        self.assertNotIn(b"twice", rc.read_packet(self.work)[0])

    def test_short_packet_tamper_and_wrong_head(self):
        idx = rc.build(self.root, self.intake, self.sl, self.work, budget=145)
        self.assertFalse(idx["complete"])
        with self.assertRaisesRegex(ValueError, "omitted"): rc.read_packet(self.work)
        data, _ = rc.read_packet(self.work, require_complete=False)
        self.assertLessEqual(len(data), 145)
        with self.assertRaisesRegex(ValueError, "head"): rc.read_packet(self.work, False, "def")
        (self.work/rc.PACK).write_bytes(data+b"x")
        with self.assertRaisesRegex(ValueError, "digest"): rc.read_packet(self.work, False)

    def test_no_targets_and_whole_deletion(self):
        self.intake["target_files"] = []
        self.assertEqual(rc.build(self.root, self.intake, {"slices":[]}, self.work)["bytes"], 0)
        self.intake["target_files"] = [{"path":"Gone.java", "deleted":True, "deleted_hunks":[
            {"old_start":9,"new_anchor_line":1,"lines":["class Gone {}"]}]}]
        rc.build(self.root, self.intake, {"slices":[]}, self.work)
        self.assertIn(b"9 | class Gone {}", rc.read_packet(self.work)[0])

    def test_followup_reads_unseen_class_state_from_same_tree_and_preserves_first_packet(self):
        s = self.sl["slices"][0]
        s.update(file="Edit.java", start_line=1, end_line=3)
        self.intake["target_files"][0]["language"] = "java"
        rc.build(self.root, self.intake, self.sl, self.work)
        first = rc.read_packet(self.work)[0]
        self.assertNotIn(b"class Helper", first)
        pending = [{"root_cause_location":{"file":"Edit.java","start_line":2}}]
        files = rc.followup_files(pending, self.sl,self.intake)
        self.assertEqual(files,["Helper.java"])
        sub, idx = rc.build_followup(self.root,self.intake,self.sl,self.work,files)
        extra = rc.read_packet(sub,expected_head="abc")[0]
        self.assertIn(b"class Helper", extra)
        self.assertIn(b"unchanged_reference", extra)
        self.assertTrue(idx["complete"])
        self.assertEqual(rc.read_packet(self.work)[0],first)
        with self.assertRaises(ValueError):
            rc.build_followup(self.root,self.intake,self.sl,self.work,["../Edit.java"])
        sub, idx = rc.build_followup(self.root,self.intake,self.sl,self.work,files,1)
        with self.assertRaisesRegex(ValueError,"omitted"): rc.read_packet(sub)

    def test_open_candidate_without_patch_cannot_block_a_sibling_or_become_a_finding(self):
        minimal = {"candidate_id":"Q","falsifier_verdict":"NEEDS_EVIDENCE","solution":"Await callback evidence"}
        malformed = {"candidate_id":"C","falsifier_verdict":"CONFIRMED_STATIC","root_cause_location":"unknown",
                     "solution":"unstructured fix"}
        for verdict in ("REFUTED","NEEDS_EVIDENCE","PRE_EXISTING_UNRELATED"):
            doc = {"candidates":[dict(minimal,falsifier_verdict=verdict),malformed]}
            g = verify_all(self.source,doc)
            self.assertEqual((g["total_candidates"],g["failed_count"],g["skipped_count"]),(2,1,1))
            self.assertEqual(g["results"][1]["patch_status"],"INVALID_FORMAT")
            result = reduce_and_render(doc,g)
            self.assertFalse(result["findings"])
            self.assertEqual(result["review_status"],"incomplete")

    def test_render_preserves_dismissal_and_pending_without_promoting(self):
        raw = {"candidates":[{"candidate_id":"A","title":"Calculation"}, {"candidate_id":"B","title":"Next refresh"}]}
        items = [dict(raw["candidates"][0], falsifier_verdict="REFUTED", disposition_reason="The caller clears the old total."),
                 dict(raw["candidates"][1], falsifier_verdict="NEEDS_EVIDENCE", disposition_reason="The callback timing is unknown.")]
        doc = reduce_and_render({"candidates":items}, {"results":[]}, raw_candidates=raw, out_md=self.root/"out.md")
        self.assertEqual(doc["review_status"], "incomplete")
        self.assertFalse(doc["findings"])
        hist = doc["candidate_history"]
        self.assertTrue(hist["reconciled"])
        self.assertEqual([r["state"] for r in hist["items"]], ["refuted","needs_evidence"])
        self.assertIn("callback timing", (self.root/"out.md").read_text(encoding="utf-8"))
        doc = reduce_and_render({"candidates":items[:1]}, {"results":[]}, raw_candidates=raw)
        self.assertFalse(doc["candidate_history"]["reconciled"])
        self.assertEqual(doc["review_status"], "incomplete")
        items[0].pop("disposition_reason")
        doc = reduce_and_render({"candidates":items[:1]}, {"results":[]}, raw_candidates={"candidates":raw["candidates"][:1]})
        self.assertFalse(doc["candidate_history"]["reconciled"])


if __name__ == "__main__":
    unittest.main()
