import copy
import difflib
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"
sys.path.insert(0,str(SCRIPTS))
from patch_check import candidate_digest
from verify_grounding import verify_all
from reduce_and_render import reduce_and_render


class OrdinaryCrossFileFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo=Path(self.tmp.name)
        self.files=("src/Input.java","src/Worker.java","src/Report.java","src/Third.java",
                    "src/Stable.java","src/main/generated/Shadow.java","src/test/ReportTest.java")
        def git(*args):
            return subprocess.check_output(["git","-C",str(self.repo),"-c","core.autocrlf=false","-c","core.hooksPath=/dev/null",
                "-c","user.name=fixture","-c","user.email=test@example.invalid","-c","commit.gpgSign=false",*args],stderr=subprocess.DEVNULL)
        git("init","-q")
        for path in self.files:
            p=self.repo/path;p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(("class "+p.stem+" {\n"+"    int count(int n) {\n        return n;\n    }\n}\n").encode())
        git("add",".");git("commit","-qm","base")
        targets=[]
        for path in self.files:
            if "Stable" in path:continue
            p=self.repo/path;p.write_bytes(p.read_bytes().replace(b"return n;",b"return n + 1;"))
            targets.append({"path":path,"changed_lines":[3],"deleted_hunks":[]})
        git("add",".");git("commit","-qm","head")
        self.intake={"mode":"mr","head_commit":git("rev-parse","HEAD").decode().strip(),"target_files":targets}
        self.row={"candidate_id":"n1","title":"Repeated caller work","finding_kind":"performance","falsifier_verdict":"CONFIRMED_STATIC",
                  "root_cause_location":{"file":self.files[0],"symbol":"count","start_line":3,"end_line":3},
                  "sink_location":{"file":self.files[1],"symbol":"count","start_line":3,"end_line":3},
                  "mr_relation":"INTRODUCED_BY_DIFF","confidence":.92,"primary_cwe":"CWE-400","severity":"MEDIUM",
                  "reason":{"mechanism":"The count producer repeats the caller operation for an ordinary multi-record input.",
                            "trigger_example":"Two ordinary records","impact":"One extra read"},
                  "claim_check":{"effect":"supported","impact":"actionable","evidence":"Report.java:3 repeats the call.",
                                 "control":"One record visits the producer once.","patch_control":"Normal output remains equal."}}
        self.patch(self.row)

    def patch(self,row,name="src/Report.java",new="        return n;",dual=False):
        p=self.repo/name;lines=p.read_bytes().decode().splitlines(keepends=True)
        repl=lines.copy();repl[2]=new+"\n"
        row["solution"]={"fix_guidance":"Reuse the result of the producer at the reviewed caller.",
                         "patch_diff":"".join(difflib.unified_diff(lines,repl,"a/"+name,"b/"+name))}
        if dual:
            row["solution"]["source_edits"]=[{"start_line":3,"old_lines":[lines[2].rstrip("\n")],"new_lines":[new]}]

    def review(self,row=None,enable=True,records=(),intake=None):
        row=row or self.row;i=self.intake if intake is None else intake;data={"candidates":[row]}
        g=verify_all(self.repo,data,i,allow_ordinary_cross_file_fix=enable,patch_behavior_records=list(records))
        r=reduce_and_render(data,g,i,repo_root=self.repo,raw_candidates=data,ordinary_claims=True)
        return g["results"][0],r

    def record(self,g):
        return {"candidate_id":"n1","head":self.intake["head_commit"],"patch_sha256":hashlib.sha256(g["verified_patch_diff"].encode()).hexdigest(),
                "oracle":"independent fixture count and unchanged result","cases":[
                 {"id":"many","role":"trigger","input":"two records","unit":"reads","before":2,"after":1,"expected":1},
                 {"id":"one","role":"control","input":"one record","unit":"reads","before":1,"after":1,"expected":1}]}

    def test_original_gate_missing_evidence_and_valid_explicit_fix(self):
        g,v=self.review(enable=False);self.assertFalse(g["grounding_passed"]);self.assertFalse(v["findings"])
        for dual in (False,True):
            with self.subTest(dual=dual):
                self.patch(self.row,dual=dual);before=copy.deepcopy(self.row)
                g,r=self.review();p=r["patch_pending"][0];self.assertEqual(g["patch_status"],"BEHAVIOR_PENDING")
                self.assertEqual(p["target_file"],"src/Report.java");self.assertEqual(p["verified_patch_diff"],g["verified_patch_diff"])
                self.assertEqual(len(r["findings"]),0);self.assertEqual(g.get("equivalent_patch_representations",False),dual)
                rec=self.record(g);g,r=self.review(records=[rec]);self.assertEqual(g["patch_status"],"APPLIED_CLEAN")
                self.assertEqual(g["candidate_sha256"],candidate_digest(before));self.assertEqual(self.row,before)
                self.assertEqual(len(r["findings"]),1);self.assertEqual(r["findings"][0]["root_cause_location"]["file"],"src/Input.java")
                self.assertEqual(r["patch_behavior_checks"]["n1"]["status"],"passes_recorded_cases")

    def test_failures_in_record_and_no_confidence_shortcut(self):
        g,_=self.review();rec=self.record(g)
        for key,bad in (("head","1"*40),("patch_sha256","e"*64),("candidate_id","other")):
            with self.subTest(key=key):
                g,r=self.review(records=[dict(rec,**{key:bad})]);self.assertFalse(r["findings"]);self.assertEqual(len(r["patch_pending"]),1)
        broken=copy.deepcopy(rec);broken["cases"][1]["after"]=2
        for records in ([broken],[rec,rec],[dict(rec,cases=[rec["cases"][0]])]):
            g,r=self.review(records=records);self.assertFalse(r["findings"]);self.assertEqual(len(r["patch_pending"]),1)
        self.row["confidence"]=.45;g,r=self.review(records=[rec]);self.assertFalse(r["findings"])

    def test_target_scan_is_never_used_and_unrelated_targets_are_excluded(self):
        for target in (self.files[3],self.files[4],self.files[5],self.files[6]):
            self.patch(self.row,target,new="        return n + 2;");g,r=self.review()
            self.assertFalse(g["grounding_passed"],target);self.assertFalse(r["findings"]);self.assertNotIn("verified_patch_diff",g)
        self.patch(self.row,dual=True);self.row["solution"]["source_edits"][0]["start_line"]=2
        self.row["solution"]["source_edits"][0]["old_lines"]=["        completely different"]
        del self.row["solution"]["patch_diff"]
        g,r=self.review();self.assertFalse(g["grounding_passed"]);self.assertNotIn("ordinary_cross_file_fix",g)

    def test_disagreement_at_same_path_unrelated_lines_and_pinned_tree(self):
        self.patch(self.row,dual=True);self.row["solution"]["source_edits"][0]["new_lines"]=["        return 0;"]
        g,r=self.review();self.assertTrue(any("different file bytes" in e for e in g["errors"]));self.assertFalse(r["findings"])
        self.patch(self.row);i=copy.deepcopy(self.intake);i["target_files"][2]["changed_lines"]=[1]
        self.assertFalse(self.review(intake=i)[0]["grounding_passed"])
        i["target_files"][2]["changed_lines"]=[4]
        self.assertFalse(self.review(intake=i)[0]["grounding_passed"])
        p=self.repo/self.files[2];p.write_bytes(p.read_bytes()+b"\n")
        self.assertFalse(self.review()[0]["grounding_passed"])

    def test_stock_ordinary_root_edits_and_nonordinary(self):
        self.assertFalse(self.review(intake={**self.intake,"mode":"stock"})[0]["grounding_passed"])
        self.row["finding_kind"]="other";self.assertFalse(self.review()[0]["grounding_passed"])
        self.row["finding_kind"]="performance";self.patch(self.row,self.files[0],dual=True);del self.row["solution"]["patch_diff"]
        g,r=self.review();self.assertTrue(g["grounding_passed"]);self.assertNotIn("ordinary_cross_file_fix",g);self.assertEqual(len(r["findings"]),1)

    def test_incomplete_or_conflicting_path_headers_and_stale_review_block_publication(self):
        diff=self.row["solution"]["patch_diff"]
        for raw in (diff[diff.index("@@"):],diff.replace("+++ b/src/Report.java","+++ b/src/Third.java"),
                    "diff --git a/src/Third.java b/src/Third.java\n"+diff,diff+diff):
            self.row["solution"]["patch_diff"]=raw;g,r=self.review();self.assertFalse(r["findings"])
            self.assertNotIn("verified_patch_diff",g)
        self.row["solution"]["patch_diff"]=diff;g,_=self.review();rec=self.record(g);g,r=self.review(records=[rec])
        stale={**self.intake,"head_commit":"4"*40};data={"candidates":[self.row]}
        stale_review=reduce_and_render(data,{"results":[g]},stale,repo_root=self.repo,ordinary_claims=True,raw_candidates=data)
        self.assertFalse(stale_review["findings"])
        self.assertEqual(len(stale_review["patch_pending"]),1)

    def test_c_and_cpp_translation_units(self):
        # The route uses the same checked source/hunk/host contract for each source language.
        for ext in ("c","cpp"):
            with self.subTest(ext=ext):
                target=f"src/consumer.{ext}"
                def git(*args):
                    return subprocess.check_output(["git","-C",str(self.repo),"-c","core.autocrlf=false","-c","user.name=fixture",
                        "-c","user.email=test@example.invalid","-c","commit.gpgSign=false",*args],stderr=subprocess.DEVNULL)
                p=self.repo/target;paths={role:f"src/{role}.{ext}" for role in ("producer","sink","consumer")}
                for role,name in paths.items():(self.repo/name).write_bytes(f"int {role}(int n) {{\n    return n;\n}}\n".encode())
                git("add",".");git("commit","-qm","other source base")
                for name in paths.values():
                    q=self.repo/name;q.write_bytes(q.read_bytes().replace(b"return n;",b"return n + 1;"))
                git("add",".");git("commit","-qm","other source head")
                intake={"mode":"mr","head_commit":git("rev-parse","HEAD").decode().strip(),
                        "target_files":[{"path":name,"changed_lines":[2]} for name in paths.values()]}
                row=copy.deepcopy(self.row);row["root_cause_location"]={"file":paths["producer"],"symbol":"producer","start_line":2}
                row["sink_location"]={"file":paths["sink"],"symbol":"sink","start_line":2}
                row["claim_check"]["evidence"]=f"{target}:2 repeats the producer call."
                lines=p.read_text().splitlines(keepends=True);new=lines.copy();new[1]="    return n;\n"
                row["solution"]["patch_diff"]="".join(difflib.unified_diff(lines,new,"a/"+target,"b/"+target))
                g,_=self.review(row=row,intake=intake);record=self.record(g);record["head"]=intake["head_commit"]
                g,r=self.review(row=row,intake=intake,records=[record]);self.assertEqual(len(r["findings"]),1)


if __name__=="__main__":unittest.main()
