import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skill/cwe-code-review/scripts"))
from build_context_slice import build_context_slices


LOOP_CALLER = """class Caller {
  String label = "row";
  void read(boolean enabled) {
    for (int label : Kind.range(label))
      if (enabled) Kind.mark(label);
      else Kind.mark(label);
    Kind.mark(label);
    for (int label = 0; label < 1; label++)
      Kind.mark(label);
    Kind.mark(label);
  }
  public static void main(String[] args) { new Caller().read(true); }
}"""
LOOP_HELPER = """class Kind {
  static int[] range(String name) { System.out.print("range-String "); return new int[]{7}; }
  static int[] range(int value) { System.out.print("range-int "); return new int[]{9}; }
  static void mark(String name) { System.out.print("String "); }
  static void mark(int value) { System.out.print("int "); }
}"""


class JavaCallEvidenceTests(unittest.TestCase):
    def review(self, caller, files, changed=None, mode="mr"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, work = base / "tree", base / "work"
            files = {"Caller.java": caller, **files}
            for rel, code in files.items():
                dest = repo / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(code, encoding="utf-8")
            changed = changed or list(range(1, len(caller.splitlines()) + 1))
            intake = {"mode": mode, "all_source_files": sorted(files) if mode == "mr" else ["Caller.java"],
                      "target_files": [{"language": "java", "path": "Caller.java", "changed_lines": changed}]}
            rows = build_context_slices(repo, intake, work)["slices"]
            return [(r, (work / r["slice_path"]).read_text(encoding="utf-8")) for r in rows]

    def test_changed_call_typed_overload_and_delegated_body(self):
        caller = """package shop;
import java.util.List;
class Caller {
  int cost(List<String> values) {
    Ledger.prelude();
    Ledger.prepare();
    Ledger.openView();
    Ledger.draw();
    return Ledger.cost(values);
  }
}"""
        ledger = """package shop;
import java.util.List;
class Ledger {
  static int cost(String ignored) { return 17; }
  static int cost(List<String> rows) { return cost(rows, null); }
  static int cost(List<String> rows, String label) { return rows.size(); }
  static void prelude() {}
  static void prepare() {}
  static void openView() {}
  static void draw() {}
}"""
        (row, source), = self.review(caller, {"Ledger.java": ledger}, [9])
        self.assertEqual(row["inlined_callees"][0]["signature"], "cost(List<String>)")
        calls = [c for c in row["inlined_callees"] if c["symbol"] == "cost"]
        self.assertEqual([(c["depth"], c["call_line"], c["start_line"]) for c in calls], [(1, 9, 5), (2, 5, 6)])
        self.assertIn("return cost(rows, null)", source)
        self.assertIn("return rows.size()", source)
        self.assertNotIn("return 17", source)

    def test_owners_package_qualification_and_external_receivers(self):
        caller = """package app;
import texts.Label;
import local.Book;
import outside.Provider;
class Caller {
  int cost(Book book, Label label, Provider remote) {
    book.get(label);
    remote.get(label);
    return book.get("item");
  }
}"""
        files = {"Book.java": """package local;
import numbers.Label;
public class Book {
  public int get(Label code) { return 1; }
  public int get(texts.Label code) { return 2; }
  public int get(String code) { return 3; }
}""", "elsewhere/Book.java": "package elsewhere; class Book { int get(String name) { return 42; } }",
                 "lookalike/Provider.java": "package lookalike; class Provider { int get(texts.Label value) { return 5; } }"}
        (r, text), = self.review(caller, files, [7, 8, 9])
        by_line = {e["call_line"]: e for e in r["java_call_edges"] if e["depth"] == 1}
        self.assertEqual(by_line[7]["target"]["signature"], "get(texts.Label)")
        self.assertEqual(by_line[7]["target"]["owner"], "local.Book")
        self.assertEqual(by_line[8]["status"], "unresolved")
        self.assertNotIn("target", by_line[8])
        self.assertEqual(by_line[9]["target"]["signature"], "get(String)")
        self.assertNotIn("return 42", text)

    def test_ambiguous_null_unknown_and_chained_expression_do_not_choose_by_order(self):
        caller = """class Caller {
  void visit() {
    Offers.price(null);
    Offers.price(expression());
    Offers.price(new Ticket().name());
    Offers.price(1L);
    Offers.price(2, "sample");
    Offers.price("x");
  }
  Ticket expression() { return new Ticket(); }
}"""
        files = {"Offers.java": """class Offers {
  static int price(Ticket x) { return 1; }
  static int price(String x) { return 2; }
  static int price(long x) { return 3; }
  static int price(int x, String y) { return 4; }
}""", "Ticket.java": "class Ticket { String name() { return \"name\"; } }"}
        (r, _), = self.review(caller, files, [4])
        by_line = {e["call_line"]: e for e in r["java_call_edges"] if e["symbol"] == "price" and e["depth"] == 1}
        for line in (3, 4, 5):
            self.assertNotIn("target", by_line[line])
            self.assertEqual(by_line[line]["status"], "ambiguous")
        self.assertEqual([by_line[i]["target"]["signature"] for i in (6, 7, 8)],
                         ["price(long)", "price(int, String)", "price(String)"])

    def test_scopes_lambda_fields_and_anonymous_type(self):
        caller = """class Caller {
  String item;
  void list() {
    { int item = 3; Weight.of(item); }
    Weight.of(item);
    values.forEach(item -> Weight.of(item));
    Weight.of(this.item);
    Object job = new Runnable() {
      public void run() { int item = 7; Weight.of(item); }
    };
  }
}"""
        weight = "class Weight { static int of(int n) { return 1; } static int of(String name) { return 2; } }"
        (r, _), = self.review(caller, {"Weight.java": weight}, [4])
        by_line = {e["call_line"]: e for e in r["java_call_edges"] if e["symbol"] == "of" and e["depth"] == 1}
        self.assertEqual([by_line[n]["target"]["signature"] for n in (4, 5, 7)], ["of(int)", "of(String)", "of(String)"])
        self.assertNotIn("target", by_line[6])
        self.assertNotIn(9, by_line)

    def test_unbraced_for_shadow_and_enhanced_iteration_expression(self):
        (row, _), = self.review(LOOP_CALLER, {"Kind.java": LOOP_HELPER}, [4])
        got = {e["call_line"]: e.get("target", {}).get("signature") for e in row["java_call_edges"]
               if e["depth"] == 1 and e["symbol"] in ("range", "mark")}
        self.assertEqual(got, {4: "range(String)", 5: "mark(int)", 6: "mark(int)", 7: "mark(String)",
                               9: "mark(int)", 10: "mark(String)"})

    def test_same_package_duplicate_sources_and_null_varargs_abstain(self):
        caller = """package app;
class Caller {
  int call() {
    Book.total();
    return Label.cost(null);
  }
}"""
        files = {"a/Book.java": "package app; class Book { static int total() { return 1; } }",
                 "b/Book.java": "package app; class Book { static int total() { return 2; } }",
                 "Label.java": """package app; class Label {
                   static int cost(Object o) { return 1; }
                   static int cost(String... values) { return 2; }
                 }"""}
        (r, _), = self.review(caller, files, [4, 5])
        self.assertEqual(next(e["status"] for e in r["java_call_edges"] if e["symbol"] == "total"), "ambiguous")
        self.assertFalse(r["inlined_callees"])

    def test_targeted_stock_discovers_helper_and_reports_truncated_extent(self):
        caller = "class Caller { int pass(String name) { return Book.get(name); } }"
        book = "class Book {\n static int get(String n) {\n" + "\n".join(" // detail" for _ in range(55)) + "\n return 6;\n }\n}"
        (r, txt), = self.review(caller, {"Book.java": book}, mode="stock")
        (target,) = r["inlined_callees"]
        self.assertEqual(target["rendered_end_line"] - target["start_line"] + 1, 45)
        self.assertGreater(target["end_line"], target["rendered_end_line"])
        self.assertIn("# ... truncated", txt)
        self.assertNotIn("return 6", txt)

    def test_public_calendar_development_regression_when_fixture_available(self):
        repo = ROOT / "workbench/benchmarks/rsi_runs/public_pilot_20261204/fixtures/R01"
        src = next(repo.glob("src/**/MonthChart.java"), None)
        if not src:
            self.skipTest("optional frozen public development checkout is not installed")
        rel = src.relative_to(repo).as_posix()
        line = next(i for i, s in enumerate(src.read_text(encoding="utf-8").splitlines(), 1)
                    if "StatisticsUtil.countWords(dayNotes)" in s)
        with tempfile.TemporaryDirectory() as td:
            (row,) = build_context_slices(repo, {"mode": "mr", "target_files": [
                {"language": "java", "path": rel, "changed_lines": [line]}]}, Path(td))["slices"]
        self.assertEqual([(e["depth"], e["signature"]) for e in row["inlined_callees"] if e["symbol"] == "countWords"],
                         [(1, "countWords(List<Note>)"), (2, "countWords(List<Note>, Query)")])
        self.assertEqual(next(e["status"] for e in row["java_call_edges"] if e["receiver"] == "query" and
                              e["symbol"] == "execute"), "unresolved")


if __name__ == "__main__":
    unittest.main()
