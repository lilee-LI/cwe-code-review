from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

SKILL=Path(__file__).resolve().parents[1]/"skill/cwe-code-review"
sys.path.insert(0,str(SKILL/"scripts"))
from reduce_and_render import reduce_and_render
from verify_grounding import verify_candidate


class OrdinaryDelivery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=self.root/"snapshot";self.repo.mkdir()
        self.p=self.repo/"S.java"
        self.p.write_text("class S {\n    int total(int n) { return n + n; }\n}\n",encoding="utf-8")
        self.head="a"*40
        self.intake={"head_commit":self.head,"mode":"mr","source_snapshot":str(self.repo)}
        self.catalog={r["cwe_id"]:r for r in json.loads((SKILL/"configs/cwe_catalog.json").read_bytes())["cwes"]}
        self.row={"candidate_id":"B1","finding_kind":"business_correctness","falsifier_verdict":"CONFIRMED_STATIC",
                  "title":"Total doubles its argument","primary_cwe":"CWE-682","confidence":.9,"severity":"MEDIUM",
                  "mr_relation":"INTRODUCED_BY_DIFF","root_cause_location":{"file":"S.java","symbol":"total","start_line":2,"end_line":2},
                  "reason":{"mechanism":"Returned total includes the same argument in both terms of the sum.",
                            "trigger_example":"An argument of three gives six.","impact":"The displayed total doubles."},
                  "solution":{"fix_guidance":"Use the single count from the caller.","source_edits":[
                      {"start_line":2,"old_lines":["    int total(int n) { return n + n; }"],"new_lines":["    int total(int n) { return n; }"]}]},
                  "claim_check":{"effect":"supported","impact":"actionable","evidence":"Return expression on line 2",
                                 "control":"Zero remains zero.","patch_control":"Three maps to three and zero remains zero."}}

    def run_it(self,row,enabled=True,records=None,*,separate=False):
        g=verify_candidate(row,self.repo,self.catalog,[])
        return reduce_and_render({"candidates":[] if separate else [row],"refuted":[row] if separate else []},
                {"results":[g]},self.intake,repo_root=self.repo,
                raw_candidates={"candidates":[{"candidate_id":row["candidate_id"],"title":row["title"]}]},
                ordinary_claims=enabled,patch_behavior_records=records,
                out_md=self.root/"review.md",out_sarif=self.root/"review.sarif")

    def test_legacy_and_nonordinary_unaffected(self):
        old=deepcopy(self.row);del old["claim_check"]
        default=self.run_it(old,False)
        self.assertEqual(len(default["findings"]),1);self.assertNotIn("ordinary_claim_checks",default)
        b=self.run_it(old)
        self.assertEqual(b["findings"],[]);self.assertEqual(b["review_status"],"incomplete")
        self.assertEqual(b["candidate_history"]["items"][0]["verdict"],"CONFIRMED_STATIC")
        self.assertEqual(b["candidate_history"]["items"][0]["state"],"needs_evidence")
        nc={**self.row,"finding_kind":"security","falsifier_verdict":"REFUTED","disposition_reason":"guard observed"}
        self.assertEqual(self.run_it(nc)["ordinary_claim_checks"],{})

    def test_weak_observation_anchored_in_snapshot(self):
        weak={**self.row,"falsifier_verdict":"REFUTED","disposition_reason":"The effect is bounded.",
              "claim_check":{**self.row["claim_check"],"impact":"bounded"}}
        for sep in (False,True):
            rep=self.run_it(weak,separate=sep)
            self.assertFalse(rep["findings"]);self.assertNotIn("measured_observations",rep)
            self.assertEqual(rep["ordinary_observations"][0]["basis"],"source_inference")
            self.assertEqual(rep["candidate_history"]["items"][0]["state"],"source_observation")
        text=(self.root/"review.md").read_text(encoding="utf-8");self.assertIn("未独立实测",text)
        for bad in ({**weak,"claim_check":{**weak["claim_check"],"impact":"actionable"}},
                    {**weak,"root_cause_location":{"file":"S.java","start_line":999}},
                    {**weak,"root_cause_location":{"file":"../S.java","start_line":1}}):
            out=self.run_it(bad)
            self.assertFalse(out["ordinary_observations"]);self.assertEqual(out["review_status"],"incomplete")

    def test_host_record_matches_the_actual_materialized_patch(self):
        before=self.run_it(self.row);diff=before["findings"][0]["solution"]["patch_diff"]
        rec={"candidate_id":"B1","head":self.head,"patch_sha256":hashlib.sha256(diff.encode()).hexdigest(),
             "oracle":"public arithmetic contract for this count","cases":[
                {"id":"nonzero","role":"trigger","input":"three","unit":"count","before":6,"after":3,"expected":3},
                {"id":"zero","role":"control","input":"zero","unit":"count","before":0,"after":0,"expected":0}]}
        out=self.run_it(self.row,records=[json.dumps(rec).encode()])
        self.assertEqual(out["patch_behavior_checks"]["B1"]["status"],"passes_recorded_cases")
        self.assertEqual(out["findings"][0]["solution"]["patch_diff"],diff)
        broken=deepcopy(rec);broken["cases"][1]["after"]=1
        for r,state in ((broken,"reject_patch"),({**rec,"patch_sha256":"0"*64},"needs_reconciliation"),
                        ({**rec,"head":"e"*40},"needs_reconciliation")):
            out=self.run_it(self.row,records=[r])
            self.assertFalse(out["findings"]);self.assertEqual(out["review_status"],"incomplete")
            self.assertEqual(out["patch_behavior_checks"]["B1"]["status"],state)
            self.assertEqual(out["patch_pending"][0]["verdict"],"CONFIRMED_STATIC")
            self.assertEqual(out["candidate_history"]["items"][0]["state"],"patch_pending")
            self.assertEqual(json.loads((self.root/"review.sarif").read_bytes())["runs"][0]["results"],[])
        # Model-supplied data is never taken as an independent behavior test.
        r=self.run_it({**self.row,"patch_behavior_record":broken})
        self.assertEqual(r["patch_behavior_checks"],{});self.assertTrue(r["findings"])

    def test_only_technical_failures_go_to_patch_pending(self):
        bad=deepcopy(self.row);bad["solution"]["source_edits"][0]["start_line"]=1
        out=self.run_it(bad);self.assertFalse(out["findings"])
        self.assertEqual(out["patch_pending"][0]["verdict"],"CONFIRMED_STATIC")
        mixed=self.run_it({**bad,"primary_cwe":"CWE-UNKNOWN"})
        self.assertFalse(mixed["patch_pending"]);self.assertFalse(mixed["findings"])

    def test_a_duplicate_cannot_resurface_the_same_failing_patch(self):
        duplicate={**deepcopy(self.row),"candidate_id":"B2"}
        rows=[self.row,duplicate]
        diff=self.run_it(self.row)["findings"][0]["solution"]["patch_diff"]
        record={"candidate_id":"B1","head":self.head,"patch_sha256":hashlib.sha256(diff.encode()).hexdigest(),
                "oracle":"normal public result","cases":[
                    {"id":"a","role":"trigger","input":"three","unit":"count","before":6,"after":3,"expected":3},
                    {"id":"b","role":"control","input":"zero","unit":"count","before":0,"after":1,"expected":0}]}
        grounding={"results":[verify_candidate(row,self.repo,self.catalog,[]) for row in rows]}
        rep=reduce_and_render({"candidates":rows},grounding,self.intake,repo_root=self.repo,
                              ordinary_claims=True,patch_behavior_records=[record],raw_candidates={"candidates":rows})
        self.assertFalse(rep["findings"]);self.assertEqual({i["candidate_id"] for i in rep["patch_pending"]},{"B1","B2"})

    def test_a_missing_kind_cannot_discard_an_ordinary_discovery(self):
        row={"candidate_id":"B1","falsifier_verdict":"REFUTED","disposition_reason":"Unverified counterexample"}
        r=reduce_and_render({"candidates":[row]},{"results":[]},self.intake,raw_candidates={"candidates":[self.row]},
                            ordinary_claims=True)
        self.assertEqual(r["candidate_history"]["items"][0]["state"],"needs_evidence")
        self.assertEqual(r["ordinary_claim_checks"]["B1"]["verdict"],"REFUTED")

    def completeness(self, plan=("business","performance"), ids=()):
        return {"schema_version":1,"head":self.head,"planned_topics":list(plan),
                "discovery":{p:{"status":"returned","candidate_ids":list(ids) if p==plan[0] else []} for p in plan},
                "adjudication":{"expected_ids":list(ids),"returned_ids":list(ids)}}

    def deliver(self, record, raw=(), rows=(), *, refuted=()):
        docs={"candidates":list(rows),"refuted":list(refuted)}
        gs=[verify_candidate(r,self.repo,self.catalog,[]) for r in rows]
        return reduce_and_render(docs,{"results":gs},self.intake,repo_root=self.repo,
            raw_candidates={"candidates":[{"candidate_id":i} for i in raw]},ordinary_claims=True,
            ordinary_completeness=record,out_md=self.root/"review.md",out_sarif=self.root/"review.sarif")

    def test_completed_empty_discovery_and_unsupplied_record_are_distinct(self):
        for plan in (("business","performance"),("performance",)):
            r=self.deliver(self.completeness(plan));self.assertEqual(r["review_status"],"complete")
            self.assertEqual(r["ordinary_completeness"]["status"],"complete");self.assertFalse(r["findings"])
            self.assertIn("未发现通过", (self.root/"review.md").read_text(encoding="utf-8"))
        old=self.deliver(None)
        self.assertEqual(old["review_status"],"complete");self.assertNotIn("ordinary_completeness",old)
        self.assertNotIn("普通审查未完成",(self.root/"review.md").read_text(encoding="utf-8"))

    def test_discovery_failed_with_and_without_valid_results_from_the_other_topic(self):
        for ids, rows in (([], []),(["B1"],[self.row])):
            rec=self.completeness(ids=ids)
            rec["discovery"]["performance"]={"status":"technical_failure","reason":"worker timeout"}
            r=self.deliver(rec,ids,rows)
            self.assertEqual(r["review_status"],"incomplete");self.assertEqual(len(r["findings"]),len(rows))
            self.assertEqual(r["ordinary_completeness"]["missing_topics"],["performance"])
            self.assertFalse(r["ordinary_completeness"]["missing_adjudication_ids"])
            self.assertEqual(len(json.loads((self.root/"review.sarif").read_bytes())["runs"][0]["results"]),len(rows))
            m=(self.root/"review.md").read_text(encoding="utf-8")
            self.assertLess(m.index("性能"),m.index("## 检视概览"));self.assertNotIn("未发现通过",m)

    def test_missing_or_invalid_judgments_named_on_first_page_independent_of_truth_claim(self):
        rec=self.completeness(ids=["B1","B2"]);rec["adjudication"]["returned_ids"]=["B1"]
        for rows, declared in (([self.row],["B1"]),([self.row],["B1","B2"]),
                ([self.row,{"candidate_id":"B2","falsifier_verdict":"REFUTED"}],["B1","B2"])):
            rec["adjudication"]["returned_ids"]=declared
            r=self.deliver(rec,["B1","B2"],rows)
            self.assertEqual(r["review_status"],"incomplete")
            self.assertEqual([x["candidate_id"] for x in r["findings"]],["B1"])
            self.assertEqual(r["ordinary_completeness"]["missing_adjudication_ids"],["B2"])
            m=(self.root/"review.md").read_text(encoding="utf-8")
            self.assertLess(m.index("B2"),m.index("## 检视概览"))
        rec["adjudication"]["expected_ids"]=["B1"];rec["adjudication"]["returned_ids"]=["B1"]
        r=self.deliver(rec,["B1","B2"],[self.row])
        self.assertEqual(r["review_status"],"incomplete");self.assertEqual(r["ordinary_completeness"]["missing_adjudication_ids"],["B2"])

    def test_stale_incomplete_duplicate_or_malformed_receipts_cannot_certify_completion(self):
        valid=self.completeness()
        malformed=[b"invalid",b"null",[],{**valid,"head":"f"*40},{**valid,"schema_version":True},
            {**valid,"planned_topics":[]},{**valid,"planned_topics":["business","business"]},
            {**valid,"discovery":{"business":valid["discovery"]["business"]}},
            {**valid,"discovery":{**valid["discovery"],"performance":{"status":"returned"}}},
            {**valid,"discovery":{**valid["discovery"],"performance":{"status":"technical_failure","reason":" "}}},
            {**valid,"discovery":{**valid["discovery"],"performance":{"status":"returned","candidate_ids":[[]]}}},
            {**valid,"adjudication":{"expected_ids":[]}},
            json.dumps(valid).replace('"schema_version": 1','"schema_version": 0, "schema_version": 1').encode()]
        for bad in malformed:
            with self.subTest(bad=bad):
                r=self.deliver(bad)
                self.assertEqual(r["review_status"],"incomplete")
                self.assertTrue(r["ordinary_completeness"]["errors"])
                self.assertNotIn("未发现通过",(self.root/"review.md").read_text(encoding="utf-8"))
        stale={**self.completeness(ids=["B1"]),"head":"f"*40}
        r=self.deliver(stale,["B1"],[self.row])
        self.assertEqual(len(r["findings"]),1)
        self.assertEqual(r["ordinary_completeness"]["missing_topics"],["business","performance"])
        self.assertFalse(r["ordinary_completeness"]["verified_returned_ids"])

    def test_retained_general_candidates_and_separate_refuted_array_reconcile(self):
        # The ordinary pass returns no new candidate. An existing nomination gets a valid refutation.
        rec=self.completeness();rec["adjudication"]={"expected_ids":["G1"],"returned_ids":["G1"]}
        general={"candidate_id":"G1","finding_kind":"other","falsifier_verdict":"REFUTED",
                 "disposition_reason":"Pinned caller excludes this input."}
        r=self.deliver(rec,["G1"],refuted=[general])
        self.assertEqual(r["review_status"],"complete");self.assertEqual(r["ordinary_completeness"]["verified_returned_ids"],["G1"])

    def static_record(self):
        caller="    int counted(S s, int adjustment) { return s.total(adjustment); }"
        (self.repo/"Caller.java").write_bytes(("class Caller {\n"+caller+"\n}\n").encode())
        diff=self.run_it(self.row)["findings"][0]["solution"]["patch_diff"]
        return {"schema_version":1,"candidate_id":"B1","head":self.head,"patch_sha256":hashlib.sha256(diff.encode()).hexdigest(),
                "trigger":"The caller passes a negative inventory adjustment.","expected":"A displayed count of zero.",
                "after_patch":"A negative count.","reason":"The edit returns the input while the caller passes adjustments unchanged.",
                "anchors":[{"file":"Caller.java","start_line":2,"end_line":2,"lines":[caller]},
                           {"file":"S.java","start_line":2,"end_line":2,"lines":["    int total(int n) { return n + n; }"]}]}

    def render_static(self, rows, records):
        checks=[verify_candidate(r,self.repo,self.catalog,[]) for r in rows]
        return reduce_and_render({"candidates":rows},{"results":checks},self.intake,repo_root=self.repo,raw_candidates={"candidates":rows},
            ordinary_claims=True,patch_static_counterexamples=records,out_md=self.root/"review.md",out_sarif=self.root/"review.sarif")

    def test_two_static_objections_keep_confirmed_diagnoses_separate_from_usable_fixes(self):
        rec=self.static_record(); second={**self.row,"candidate_id":"B2"}
        r=self.render_static([self.row,second],[json.dumps(rec).encode(),{**rec,"candidate_id":"B2"}])
        self.assertEqual(r["findings"],[]);self.assertEqual(r["review_status"],"incomplete")
        self.assertEqual(r["summary"]["confirmed_candidates_with_pending_repairs"],2)
        self.assertEqual(r["summary"]["pending_repair_candidate_ids"],["B1","B2"])
        self.assertEqual(r["summary"]["formal_findings_with_usable_repairs"],0)
        self.assertEqual(r["patch_behavior_checks"],{});self.assertNotIn("measured_observations",r)
        self.assertFalse(json.loads((self.root/"review.sarif").read_bytes())["runs"][0]["results"])
        for pending in r["patch_pending"]:
            self.assertEqual(pending["verdict"],"CONFIRMED_STATIC")
            self.assertEqual(pending["diagnosis"],self.row["reason"])
            self.assertEqual(hashlib.sha256(pending["withheld_patch_diff"].encode()).hexdigest(),rec["patch_sha256"])
            chk=r["patch_static_counterexample_checks"][pending["candidate_id"]]
            self.assertEqual(chk["status"],"reject_patch_static");self.assertFalse(chk["upstream_executed"])
            self.assertEqual(len(chk["anchors"]),2)
        md=(self.root/"review.md").read_text(encoding="utf-8")
        self.assertIn("## 已确认的候选（修复待验证）",md)
        front=md.split("## 已确认的候选（修复待验证）")[0]
        self.assertIn("2 个已确认候选",front);self.assertIn("附可用修复的正式意见 0 条",front);self.assertNotIn("误报",front)
        self.assertIn("独立静态反证，未执行上游代码",md);self.assertNotIn(".。",md);self.assertNotIn("。。",md)
        self.assertNotIn("```diff",md)

    def test_static_counterexample_checks_identity_exact_ranges_and_never_becomes_a_measurement(self):
        rec=self.static_record();a,b=rec["anchors"]
        for invalid in ({**rec,"head":"b"*40},{**rec,"patch_sha256":"0"*64},{**rec,"anchors":[a]},
             {**rec,"anchors":[a,deepcopy(a)]},{**rec,"anchors":[a,{**b,"file":"../S.java"}]},
             {**rec,"anchors":[a,{**b,"start_line":True}]},{**rec,"anchors":[a,{**b,"lines":["not in source"]}]},
             {**rec,"anchors":[a,{**b,"end_line":77}]},{**rec,"expected":rec["after_patch"]},{**rec,"trigger":" "}):
            with self.subTest(invalid=invalid):
                r=self.render_static([self.row],[invalid]);self.assertFalse(r["findings"])
                self.assertEqual(r["patch_static_counterexample_checks"]["B1"]["status"],"needs_reconciliation")
                self.assertEqual(r["patch_pending"][0]["static_counterexample_status"],"needs_reconciliation")
                self.assertNotIn("独立静态反证，未执行上游代码",(self.root/"review.md").read_text(encoding="utf-8"))
        for malformed in (b"bad JSON",b'{"candidate_id":"B1","candidate_id":"B2"}',{**rec,"candidate_id":"UNKNOWN"}):
            with self.assertRaises(ValueError):
                self.render_static([self.row],[malformed])
        injected=self.render_static([{**self.row,"patch_static_counterexample":rec}],[])
        self.assertEqual(len(injected["findings"]),1);self.assertNotIn("patch_static_counterexample_checks",injected)

    def test_only_ordinary_valid_publishable_repairs_can_be_demoted_by_static_records(self):
        rec=self.static_record()
        low={**self.row,"confidence":.1}
        r=self.render_static([low],[rec]);self.assertFalse(r["patch_pending"])
        self.assertTrue(r["filtered_out"][0]["filter_reason"].startswith("confidence="))
        r=self.render_static([self.row,{**self.row,"candidate_id":"alias"}],[rec])
        self.assertFalse(r["findings"]);self.assertEqual({x["candidate_id"] for x in r["patch_pending"]},{"B1","alias"})
        # A distinct nomination which happens to propose the same edit is not automatically refuted.
        separate={**self.row,"candidate_id":"other","root_cause_location":{**self.row["root_cause_location"],"symbol":"differentRoot"}}
        r=self.render_static([self.row,separate],[rec])
        self.assertEqual([x["candidate_id"] for x in r["findings"]],["other"])
        native=self.run_it(self.row)["findings"][0]["solution"]["patch_diff"]
        native_row={**self.row,"solution":{"fix_guidance":self.row["solution"]["fix_guidance"],"patch_diff":native}}
        r=self.render_static([native_row],[rec])
        self.assertEqual(r["patch_static_counterexample_checks"]["B1"]["status"],"reject_patch_static")
        security={**native_row,"finding_kind":"security"}
        r=self.render_static([security],[rec]);self.assertTrue(r["findings"]);self.assertFalse(r["patch_pending"])
        self.assertEqual(r["patch_static_counterexample_checks"]["B1"]["status"],"not_applicable")
        refuted={**self.row,"falsifier_verdict":"REFUTED","disposition_reason":"This input is excluded.",
                 "claim_check":{**self.row["claim_check"],"effect":"contradicted"}}
        r=self.render_static([refuted],[rec]);self.assertFalse(r["patch_pending"]);self.assertFalse(r["findings"])

    def test_distinct_same_file_ranges_and_commit_anchors_ignore_a_dirty_checkout(self):
        import subprocess
        rec=self.static_record()
        def git(*args):
            return subprocess.check_output(["git","-C",str(self.repo),*args],stderr=subprocess.DEVNULL).strip().decode()
        git("init","-q");git("add",".");git("-c","user.name=Test","-c","user.email=test@example.invalid","commit","-qm","snapshot")
        self.intake["head_commit"]=rec["head"]=git("rev-parse","HEAD")
        (self.repo/"Caller.java").write_bytes(b"not the reviewed caller\n")
        r=self.render_static([self.row],[rec]);check=r["patch_static_counterexample_checks"]["B1"]
        self.assertEqual(check["status"],"reject_patch_static");self.assertEqual({a["read_from"] for a in check["anchors"]},{"git_blob"})
        one=rec["anchors"][1];other={"file":"S.java","start_line":1,"end_line":1,"lines":["class S {"]}
        r=self.render_static([self.row],[{**rec,"anchors":[one,other]}])
        self.assertEqual(r["patch_static_counterexample_checks"]["B1"]["status"],"reject_patch_static")

    def effect_row(self):
        return {**self.row,"falsifier_verdict":"NEEDS_EVIDENCE","finding_kind":"performance","confidence":.37,
                "solution":None,"disposition_reason":"No request profile bounds the impact of the observed extra operation.",
                "claim_check":{"effect":"supported","impact":"unresolved","evidence":"The method adds the same value twice at line 2.",
                               "control":"Returning the input directly skips that addition."}}

    def effect_report(self, rows, raw=None, records=None, *, separate=False, grounding=None):
        raw={"candidates":[{"candidate_id":"B1","root_cause_location":self.row["root_cause_location"]}]} if raw is None else raw
        ground=(grounding if grounding is not None else
                {"results":[verify_candidate(r,self.repo,self.catalog,[]) for r in rows]})
        return reduce_and_render({"candidates":[] if separate else rows,"refuted":rows if separate else []},ground,
                self.intake,repo_root=self.repo,ordinary_claims=True,raw_candidates=raw,observation_records=records,
                out_md=self.root/"review.md",out_sarif=self.root/"review.sarif")

    def test_source_effect_survives_unresolved_impact_and_neither_confidence_nor_verdict_changes(self):
        r=self.effect_row()
        for separate in (False,True):
            for row in (r,{k:v for k,v in r.items() if k!="root_cause_location"}):
                out=self.effect_report([row], separate=separate)
                self.assertEqual(out["review_status"],"incomplete");self.assertFalse(out["findings"]);self.assertFalse(out["patch_pending"])
                self.assertFalse(json.loads((self.root/"review.sarif").read_bytes())["runs"][0]["results"])
                self.assertNotIn("measured_observations",out);self.assertEqual(row["confidence"],.37)
                x,=out["ordinary_observations"];self.assertEqual((x["basis"],x["effect"],x["impact"],x["verdict"]),
                    ("source_inference","supported","unresolved","NEEDS_EVIDENCE"))
                self.assertEqual(x["location"]["head"],self.head);self.assertEqual(x["location"]["file"],"S.java")
                self.assertEqual(out["candidate_history"]["items"][0]["state"],"needs_evidence")
                md=(self.root/"review.md").read_text(encoding="utf-8")
                self.assertIn("## 源码已支持的现象（影响待证）",md);self.assertNotIn("低影响",md);self.assertNotIn("## 尚待核实的问题",md)
                for s in (r["disposition_reason"],r["claim_check"]["evidence"],r["claim_check"]["control"]):
                    self.assertIn(s,md)

    def test_unbound_conflicting_or_unresolved_effect_never_interpreted_as_source_observation(self):
        r=self.effect_row(); c=r["claim_check"]
        for row in ({**r,"root_cause_location":{**r["root_cause_location"],"start_line":400}},
                    {**r,"root_cause_location":{**r["root_cause_location"],"file":"../S.java"}},
                    {**r,"root_cause_location":{**r["root_cause_location"],"code_snippet":"wrong method"}},
                    {**r,"claim_check":{**c,"effect":"unresolved"}},{**r,"claim_check":{**c,"effect":"contradicted"}},
                    {**r,"claim_check":{**c,"impact":"bounded"}},{**r,"claim_check":{**c,"control":"  "}},
                    {**r,"claim_check":{**c,"control":c["evidence"]}},{**r,"disposition_reason":" "}):
            with self.subTest(row=row):
                rep=self.effect_report([row])
                self.assertEqual(rep["review_status"],"incomplete");self.assertFalse(rep["ordinary_observations"])
        for rows,raw in (([r],{"candidates":[]}),([r,r],None),([r],{"candidates":[{"candidate_id":"B1"}]*2}),
            ([r],{"candidates":[{"candidate_id":"B1","finding_kind":"business_correctness"}]})):
            out=self.effect_report(rows,raw=raw)
            self.assertFalse(out["ordinary_observations"]);self.assertNotIn("源码已支持的现象",(self.root/"review.md").read_text(encoding="utf-8"))
        stale=verify_candidate(r,self.repo,self.catalog,[]);stale["candidate_sha256"]="0"*64
        self.assertFalse(self.effect_report([r],grounding={"results":[stale]})["ordinary_observations"])

    def test_consistent_host_measurement_is_retained_once_and_conflict_blocks_source_fallback(self):
        r=self.effect_row()
        record={"head":self.head,"candidate_id":"B1","finding_kind":"performance","observations":[
             {"id":"op","value":1,"unit":"addition","input":"ordinary argument"}],
             "effects":[{"id":"extra","measurement":"op","operator":"eq","threshold":1}]}
        wire=json.dumps(record).encode();reading={"head":self.head,"candidate_id":"B1","record_sha256":hashlib.sha256(wire).hexdigest(),
                                                "readings":{"op":1},"observed_effects":{"extra":True}}
        row={**r,"observation_interpretation":reading}
        out=self.effect_report([row],records=[wire])
        self.assertFalse(out["ordinary_observations"]);self.assertEqual(out["review_status"],"incomplete")
        m,=out["measured_observations"];self.assertEqual(m["measurements"][0]["unit"],"addition")
        self.assertEqual(m["source_effect_pending_impact"]["impact"],"unresolved")
        self.assertIn(r["disposition_reason"],(self.root/"review.md").read_text(encoding="utf-8"))
        r2={**r,"observation_interpretation":{**reading,"observed_effects":{"extra":False}}}
        bad=self.effect_report([r2],records=[wire]);self.assertEqual(bad["review_status"],"incomplete")
        self.assertFalse(bad["ordinary_observations"]);self.assertFalse(bad["measured_observations"]);self.assertFalse(bad["findings"])

if __name__=="__main__":unittest.main()
