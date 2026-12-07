from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ROOT / "skill" / "cwe-code-review" / "configs"
SCRIPTS = ROOT / "skill" / "cwe-code-review" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import static_prefilter
import verify_grounding


class PrefilterAndClearanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        catalog = json.loads((CONFIGS / "cwe_catalog.json").read_text(encoding="utf-8"))
        self.cwe_by_id = {c["cwe_id"].upper(): c for c in catalog["cwes"]}
        self.rules = json.loads((CONFIGS / "hazard_rules.json").read_text(encoding="utf-8"))["rules"]

    def test_strip_comments_preserves_urls_and_globs_inside_strings(self) -> None:
        lines = [
            'String feat = "http://apache.org/xml/features/disallow-doctype-decl"; // strip this comment',
            'String glob = "/* keep inside string */";',
            "/* block comment to strip",
            "   second line of block comment */",
            "int ok = 1;",
        ]
        cleaned = static_prefilter._strip_comments_preserve_lines(lines)
        self.assertEqual(len(cleaned), len(lines))
        self.assertIn("http://apache.org/xml/features/disallow-doctype-decl", cleaned[0])
        self.assertNotIn("strip this comment", cleaned[0])
        self.assertIn("/* keep inside string */", cleaned[1])
        self.assertEqual(cleaned[2].strip(), "")
        self.assertEqual(cleaned[3].strip(), "")
        self.assertEqual(cleaned[4].strip(), "int ok = 1;")

    def test_java_xxe_url_feature_clears_hazard_while_comment_only_fails_clearance(self) -> None:
        (self.repo / "XmlLoader.java").write_text(
            "import javax.xml.parsers.SAXParserFactory;\n"
            "public class XmlLoader {\n"
            "    SAXParserFactory build() throws Exception {\n"
            "        SAXParserFactory factory = SAXParserFactory.newInstance();\n"
            "        factory.setNamespaceAware(true);\n"
            "        return factory;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        base_cand = {
            "candidate_id": "XXE-1",
            "primary_cwe": "CWE-611",
            "related_cwe_chain": ["CWE-611"],
            "root_cause_location": {"file": "XmlLoader.java", "symbol": "build", "start_line": 4, "end_line": 4},
            "reason": {
                "mechanism": "SAXParserFactory factory is created without disallowing DOCTYPE declarations.",
                "trigger_example": "<!DOCTYPE foo [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>",
                "impact": "XXE file disclosure",
            },
        }
        good_cand = {
            **base_cand,
            "solution": {
                "fix_guidance": "Disable DOCTYPE declarations via XMLConstants/Apache feature.",
                "patch_diff": (
                    "--- a/XmlLoader.java\n"
                    "+++ b/XmlLoader.java\n"
                    "@@ -4,3 +4,4 @@\n"
                    "         SAXParserFactory factory = SAXParserFactory.newInstance();\n"
                    "+        factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n"
                    "         factory.setNamespaceAware(true);\n"
                ),
            },
        }
        res_good = verify_grounding.verify_candidate(good_cand, self.repo, self.cwe_by_id, self.rules)
        self.assertTrue(res_good["grounding_passed"])
        self.assertTrue(res_good["patch_hazards_cleared"])

        bad_cand = {
            **base_cand,
            "solution": {
                "fix_guidance": "Add a placeholder note without hardening SAXParserFactory.",
                "patch_diff": (
                    "--- a/XmlLoader.java\n"
                    "+++ b/XmlLoader.java\n"
                    "@@ -4,3 +4,4 @@\n"
                    "         SAXParserFactory factory = SAXParserFactory.newInstance();\n"
                    "+        // http://apache.org/xml/features/disallow-doctype-decl\n"
                    "         factory.setNamespaceAware(true);\n"
                ),
            },
        }
        res_bad = verify_grounding.verify_candidate(bad_cand, self.repo, self.cwe_by_id, self.rules)
        self.assertTrue(res_bad["grounding_passed"])
        self.assertFalse(res_bad["patch_hazards_cleared"])

    def test_cpp_uaf_reordering_clears_hazard_while_untouched_free_fails_clearance(self) -> None:
        (self.repo / "Player.cpp").write_text(
            "class PlayerGeneric {\n"
            "public:\n"
            "    ~PlayerGeneric() {\n"
            "        if (mixer)\n"
            "            delete mixer;\n"
            "        if (player) {\n"
            "            mixer->isActive();\n"
            "            delete player;\n"
            "        }\n"
            "    }\n"
            "};\n",
            encoding="utf-8",
        )
        base_cand = {
            "candidate_id": "UAF-1",
            "primary_cwe": "CWE-416",
            "related_cwe_chain": ["CWE-416"],
            "root_cause_location": {"file": "Player.cpp", "symbol": "~PlayerGeneric", "start_line": 5, "end_line": 7},
            "reason": {
                "mechanism": "Destructor calls delete mixer before player check invokes mixer->isActive().",
                "trigger_example": "mixer != nullptr && player != nullptr",
                "impact": "Use-after-free crash",
            },
        }
        good_cand = {
            **base_cand,
            "solution": {
                "fix_guidance": "Move delete mixer after the player shutdown block and guard mixer non-null.",
                "patch_diff": (
                    "--- a/Player.cpp\n"
                    "+++ b/Player.cpp\n"
                    "@@ -4,7 +4,7 @@\n"
                    "-        if (mixer)\n"
                    "-            delete mixer;\n"
                    "         if (player) {\n"
                    "-            mixer->isActive();\n"
                    "+            if (mixer) mixer->isActive();\n"
                    "             delete player;\n"
                    "         }\n"
                    "+        if (mixer)\n"
                    "+            delete mixer;\n"
                ),
            },
        }
        res_good = verify_grounding.verify_candidate(good_cand, self.repo, self.cwe_by_id, self.rules)
        self.assertTrue(res_good["grounding_passed"])
        self.assertTrue(res_good["patch_hazards_cleared"])

        bad_cand = {
            **base_cand,
            "solution": {
                "fix_guidance": "Check unrelated player flag without relocating delete mixer.",
                "patch_diff": (
                    "--- a/Player.cpp\n"
                    "+++ b/Player.cpp\n"
                    "@@ -6,3 +6,4 @@\n"
                    "         if (player) {\n"
                    "+            (void)player;\n"
                    "             mixer->isActive();\n"
                ),
            },
        }
        res_bad = verify_grounding.verify_candidate(bad_cand, self.repo, self.cwe_by_id, self.rules)
        self.assertTrue(res_bad["grounding_passed"])
        self.assertFalse(res_bad["patch_hazards_cleared"])

    def test_cpp_adjacent_memmove_does_not_block_pointer_offset_fix(self) -> None:
        (self.repo / "scanner.cc").write_text(
            "#include <cstring>\n"
            "void fill(char *bot, char *tok, char *lim, size_t copy) {\n"
            "    char *buf = new char[copy + 16];\n"
            "    memmove(buf, tok, copy);\n"
            "    shift_ptrs(buf - bot);\n"
            "    delete[] bot;\n"
            "    memset(lim, 0, 8);\n"
            "}\n",
            encoding="utf-8",
        )
        good_cand = {
            "candidate_id": "OOB-1",
            "primary_cwe": "CWE-787",
            "related_cwe_chain": ["CWE-787"],
            "root_cause_location": {"file": "scanner.cc", "symbol": "fill", "start_line": 4, "end_line": 5},
            "sink_location": {"file": "scanner.cc", "symbol": "fill", "start_line": 7, "end_line": 7},
            "reason": {
                "mechanism": "shift_ptrs receives buf - bot instead of buf - tok after memmove copies from tok to buf.",
                "trigger_example": "tok > bot shifts pointers past allocated buf.",
                "impact": "Out-of-bounds write through shifted pointers",
            },
            "solution": {
                "fix_guidance": "Pass buf - tok to shift_ptrs so shifted positions match the memmove offset.",
                "patch_diff": (
                    "--- a/scanner.cc\n"
                    "+++ b/scanner.cc\n"
                    "@@ -4,3 +4,3 @@\n"
                    "     memmove(buf, tok, copy);\n"
                    "-    shift_ptrs(buf - bot);\n"
                    "+    shift_ptrs(buf - tok);\n"
                    "     delete[] bot;\n"
                ),
            },
        }
        res = verify_grounding.verify_candidate(good_cand, self.repo, self.cwe_by_id, self.rules)
        self.assertTrue(res["grounding_passed"])
        self.assertTrue(res["patch_hazards_cleared"])


if __name__ == "__main__":
    unittest.main()
