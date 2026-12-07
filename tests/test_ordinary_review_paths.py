import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"
sys.path.insert(0,str(SCRIPTS))
from ordinary_review_paths import build


class OrdinaryReviewPaths(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.repo=self.root/"worktree";self.repo.mkdir()
        self.source=self.root/"snapshot";self.source.mkdir()
        self.work=self.root/"work"
        self.files=[]

    def put(self,file,text):
        dest=self.source/file;dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(text,encoding="utf-8");self.files.append(file)

    def run_paths(self,targets,slices=None,**opts):
        intake={"mode":"mr","head_commit":"1"*40,"source_snapshot":str(self.source),
                "target_files":targets,"all_source_files":self.files}
        return build(self.repo,intake,{"slices":slices or []},self.work,**opts)

    def test_java_cross_file_actual_producer_caller_and_control(self):
        self.put("src/Page.java","class Page {\n List<Row> rows;\n List<Row> entries() {\n  return List.copyOf(rows);\n }\n}\n")
        self.put("src/Report.java","class Report {\n Page create(List<Row> src) {\n  return new Page(src.stream().toList());\n }\n}\n")
        self.put("src/View.java","class View {\n void draw(Page p) {\n  if (p.entries().isEmpty()) return;\n  for (Row r : p.entries()) paint(r);\n }\n}\n")
        self.put("src/test/ViewTest.java","class ViewTest {\n void emptyPage(Page p) {\n  assertTrue(p.entries().isEmpty());\n }\n}\n")
        self.put("src/Noise.java",'class Noise {\n String example = "p.entries()"; // new Page()\n}\n')
        # A dirty working tree must not replace the captured version.
        (self.repo/"src").mkdir();(self.repo/"src/Page.java").write_text("working tree changed\n")
        data=self.run_paths([{"path":"src/Page.java","changed_lines":[4],"deleted_hunks":[
            {"old_start":21,"new_anchor_line":4,"lines":["  return rows;"]}]}],max_paths=2)
        self.assertEqual([p["focus"] for p in data["paths"]],["business","performance"])
        p=data["paths"][1];wire=(self.work/p["file"]).read_bytes()
        for frag in (b"4 |   return List.copyOf(rows);",b"3 |   return new Page(src.stream().toList());",
                     b"4 |   for (Row r : p.entries())",b"assertTrue(",b"21 |   return rows;"):self.assertIn(frag,wire)
        self.assertNotIn(b"working tree changed",wire);self.assertNotIn(b"Noise.java",wire)
        self.assertEqual(hashlib.sha256(wire).hexdigest(),p["sha256"])
        for section in p["sections"]:
            body=wire[section["offset"]:section["offset"]+section["bytes"]].decode()
            self.assertIn(section["file"],body)
            self.assertIn(str(section["anchor"])+" | ",body)

    def test_cpp_branch_consumes_state_and_constructor_has_normal_control(self):
        self.put("src/Job.cpp","struct Job {\n bool readyFlag;\n int result() {\n  if (readyFlag) return 42;\n  return 0;\n }\n};\n")
        self.put("src/Store.cpp","void mark(Job& item) {\n item.readyFlag = true;\n}\nint sample(Job& item) {\n return item.result();\n}\n")
        d=self.run_paths([{"path":"src/Job.cpp","changed_lines":[4,5]}],max_paths=6)
        item=next(p for p in d["paths"] if p["focus"]=="business" and p["anchor"]["symbol"]=="result")
        wire=(self.work/item["file"]).read_text()
        self.assertIn("if (readyFlag) return 42",wire);self.assertIn("return 0;",wire)
        self.assertIn("item.readyFlag = true",wire);self.assertIn("return item.result()",wire)
        self.assertTrue(any("possible" in s["role"] for s in item["sections"]))
        self.assertNotIn("CONFIRMED",wire)

    def test_budget_underflow_deleted_file_and_no_matching_named_callee(self):
        self.put("A.java","class A {\n int read() {\n   return others.transformValue(123); \n }\n}\n")
        for i in range(5):
            self.put(f"x{i}/Unit.java","class Unit {\n int transformValue(int val) { return val; }\n}\n")
        tar=[{"path":"A.java","changed_lines":[3]},{"path":"Gone.java","deleted":True}]
        d=self.run_paths(tar,max_bytes=160,max_paths=2)
        self.assertEqual(d["target_omissions"]["deleted_only"],1)
        self.assertTrue(any(y["candidate_definitions"]==5 for p in d["paths"] for y in p["unresolved"]))
        self.assertTrue(all(p["bytes"]<=160 for p in d["paths"]))
        d=self.run_paths(tar,max_bytes=10,max_paths=2)
        self.assertEqual(d["paths"],[]);self.assertGreater(d["omitted_path_count"],0)
        d=self.run_paths(tar,max_files=2)
        self.assertEqual(d["scan_omissions"]["file_limit"],4)

    def test_cpp_performance_packet_and_pure_deletion_provenance(self):
        self.put("Snapshot.cpp","struct Snapshot {\n int project(Out& out) {\n  std::copy(first, last, out.begin());\n  return count;\n }\n};\n")
        self.put("Build.cpp","void entry() {\n Snapshot value{config};\n use(value);\n}\n")
        self.put("List.cpp","int render(Snapshot& s) {\n s.project(active);\n return s.project(refresh);\n}\n")
        data=self.run_paths([{"path":"Snapshot.cpp","changed_lines":[3]}])
        cost=next(p for p in data["paths"] if p["focus"]=="performance")
        text=(self.work/cost["file"]).read_text()
        for term in ("std::copy","Snapshot value{config}","s.project(active)","s.project(refresh)"):
            self.assertIn(term,text)
        # Deletion-only hunks can point at a closing brace. Nearby head text remains labelled as context.
        deletion={"path":"Snapshot.cpp","changed_lines":[],"deleted_hunks":[
            {"new_anchor_line":5,"old_start":9,"lines":["  if (empty) return nullResult;"]}]}
        data=self.run_paths([deletion])
        self.assertTrue(data["paths"])
        for packet in data["paths"]:
            self.assertEqual(packet["anchor"]["basis"],"near deleted base lines")
            self.assertIn("9 |   if (empty)",(self.work/packet["file"]).read_text())

    def test_change_to_tests_alone_cannot_create_a_production_finding(self):
        self.put("src/test/SpanTest.java","class SpanTest { int read() { return value.clone(); } }\n")
        result=self.run_paths([{"path":self.files[0],"changed_lines":[1]}])
        self.assertEqual(result["paths"],[])

    def test_stable_output_and_untrusted_relative_path(self):
        self.put("a/A.java","class A {\n static int used() {\n  return helper.getCount();\n }\n}\n")
        t=[{"path":"a/A.java","changed_lines":[3]}]
        first=self.run_paths(t);second=self.run_paths(t)
        self.assertEqual(first,second)
        self.assertEqual(first,json.loads((self.work/"ordinary_paths/index.json").read_bytes()))
        self.files.append("../external.java")
        with self.assertRaisesRegex(ValueError,"outside"):self.run_paths(t)

if __name__=="__main__":unittest.main()
