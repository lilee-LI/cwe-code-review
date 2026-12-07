import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]/"skill/cwe-code-review/scripts"
sys.path.insert(0,str(SCRIPTS))
from ordinary_return_consumers import build, classify


class ReturnConsumerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.repo=Path(self.tmp.name)
        self.git("init","-q");self.git("config","user.name","Test");self.git("config","user.email","author@example.invalid")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.repo),*args],stderr=subprocess.PIPE).decode().strip()

    def write(self,files):
        for p,s in files.items():
            f=self.repo/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(s.encode())
        self.git("add",".");self.git("commit","-qm","snapshot");return self.git("rev-parse","HEAD")

    def seed(self):
        orig="int choose(int n)\n{\n    return n > 1;\n}\n"
        base=self.write({"core.c":orig,"consumer.c":"int choose(int);\nvoid dispatch(int n, int *out)\n{\n    if (choose(n)) {\n        *out = 1;\n    }\n}\n",
                         "name.c":"int choose(int);\n/* if (choose(4)) return 1; */\nvoid *p = (void*) choose;\n",
                         "test/only.c":"int verify(int n){return choose(n);}\n",
                         "assign.c":"int consume(int n)\n{\n    int selected = choose(n);\n    if (selected) return 9;\n    return 0;\n}\n"})
        return base,self.write({"core.c":orig.replace("n > 1","n >= 1")})

    def test_source_caller_declaration_and_name_are_different(self):
        b,h=self.seed();w,m=build(self.repo,b,h)
        sites={(c["path"],c["kind"]) for c in m["delivered_consumers"]}
        self.assertEqual(sites,{("consumer.c","condition"),("assign.c","assignment_then_control")})
        self.assertGreaterEqual(m["spelling_class_counts"]["declaration_or_definition"],2)
        self.assertGreaterEqual(m["spelling_class_counts"]["name_only"],1)
        self.assertIn(b"*out = 1",w);self.assertNotIn(b"test/only.c",w)
        self.assertEqual(m["source_sha256"],hashlib.sha256(w).hexdigest());self.assertEqual(m["base"],b)

    def test_tight_budget_and_missing_caller_are_auditable(self):
        b,h=self.seed();w,m=build(self.repo,b,h,cap=45,file_cap=1)
        self.assertLessEqual(len(w),45);self.assertEqual(m["files_indexed"],1);self.assertGreater(m["omission_counts"]["consumer_index_limit"],0)
        self.assertEqual(m["delivered_consumers"],[])
        with self.assertRaises(ValueError):build(self.repo,"HEAD",h)
        with self.assertRaises(ValueError):build(self.repo,b,h,cap=0)

    def test_snapshot_ignores_dirty_checkout_and_is_deterministic(self):
        b,h=self.seed();one=build(self.repo,b,h)
        (self.repo/"consumer.c").write_text("uncommitted nonsense");two=build(self.repo,b,h)
        self.assertEqual(one,two)
        records={r["path"]:r for r in one[1]["delivered_consumers"]};self.assertEqual(records["consumer.c"]["blob"],self.git("rev-parse",h+":consumer.c"))

    def test_multiple_named_java_definitions_remain_uncertain(self):
        def source(k,n):return f"class {k} {{\n  int step(int x) {{\n    return x+{n};\n  }}\n}}\n"
        b=self.write({"A.java":source("A",1),"B.java":source("B",2),"C.java":"class C {\n int use(A a) {\n    if (a.step(2)>0) return 4;\n    return 0;\n }\n}\n"})
        h=self.write({"A.java":source("A",3),"B.java":source("B",4)})
        w,m=build(self.repo,b,h);self.assertTrue(w)
        self.assertTrue(any(x["path"]=="C.java" and x["binding"]=="ambiguous_changed_definitions" for x in m["delivered_consumers"]))

    def test_ignored_and_forwarded_call_are_not_a_branch(self):
        self.assertNotEqual(classify(["    if (ready) choose(x);"],0,"choose")[0],"condition")
        self.assertEqual(classify(["    return choose(x);"],0,"choose")[0],"forwarded_return")
        self.assertEqual(classify(["    int value = choose(x);","    log(value);"],0,"choose")[0],"assignment")

    def test_file_local_c_name_cannot_bind_other_translation_unit(self):
        b=self.write({"a.c":"static int pick(int n)\n{\n return(n>0);\n}\n",
                      "b.c":"static int pick(int n)\n{\n return(n==0);\n}\nint use(int n)\n{\n if (pick(n)) return 3;\n return 4;\n}\n"})
        h=self.write({"a.c":"static int pick(int n)\n{\n return(n>1);\n}\n"})
        _,m=build(self.repo,b,h);self.assertEqual(m["delivered_consumers"],[]);self.assertEqual(m["omission_counts"]["file_local_c_return"],1)

    def test_many_changed_producers_leave_a_caller_in_a_small_packet(self):
        def prods(val):return "".join(f"int choose{i}(int x)\n{{\n  return(x+{val});\n}}\n" for i in range(22))
        caller="int use(int n)\n{\n if (choose0(n)) return 2;\n return 4;\n}\n"
        b=self.write({"a.c":prods(1),"b.c":caller});h=self.write({"a.c":prods(2)})
        w,m=build(self.repo,b,h,cap=680)
        self.assertLessEqual(len(w),680);self.assertIn(b"if (choose0(n))",w);self.assertGreater(m["omission_counts"].get("owner_packet_budget",0),0)


if __name__=="__main__":unittest.main()
