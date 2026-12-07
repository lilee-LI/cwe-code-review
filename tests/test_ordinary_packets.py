import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "skill/cwe-code-review/scripts"
sys.path.insert(0, str(SCRIPTS))
from ordinary_discovery_packets import build_packets, full_split


def digest(data):
    return hashlib.sha256(data).hexdigest()


class OrdinaryPackets(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "repo"
        self.source = self.root / "snapshot"
        self.work = self.root / "work"
        self.repo.mkdir()
        self.source.mkdir()
        (self.work / "ordinary_paths").mkdir(parents=True)
        self.intake = {"mode": "mr", "head_commit": "a" * 40, "source_snapshot": str(self.source), "target_files": []}
        self.index = {"head": self.intake["head_commit"], "paths": []}
        self.sync()

    def put(self, name, lines):
        target = self.source / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    def sync(self):
        (self.work / "ordinary_paths/index.json").write_text(json.dumps(self.index), encoding="utf-8")

    def navigation(self, name, focus, role, lines):
        filename = f"ordinary_paths/{focus}-{len(self.index['paths'])}.txt"
        b = ("head " + role + " " + name + "\n" + "".join(f"{n} | {lines[n-1]}\n" for n in range(1, len(lines)+1))).encode()
        (self.work / filename).write_bytes(b)
        self.index["paths"].append({"file": filename, "focus": focus, "bytes": len(b), "sha256": digest(b),
                                    "sections": [{"file": name, "role": role, "start": 1, "end": len(lines),
                                                  "anchor": 1, "revision": "head", "offset": 0}]})
        self.sync()

    def run_packets(self, budget):
        result = build_packets(self.repo, self.intake, self.work, max_bytes=budget)
        self.assertEqual(result, json.loads((self.work / "ordinary_discovery/index.json").read_bytes()))
        return result

    def physical_rows(self, packet):
        data = (self.work / packet["file"]).read_bytes()
        self.assertEqual(len(data), packet["bytes"])
        self.assertEqual(digest(data), packet["sha256"])
        rows = {}
        end = 0
        for s in packet["sections"]:
            self.assertEqual(s["offset"], end)
            end += s["bytes"]
            section = data[s["offset"]:end].decode("utf-8").splitlines()
            self.assertEqual(section[0], f'{s["revision"].upper()} {s["role"]} {s["file"]}')
            self.assertEqual(section[-1], "")
            ns = []
            for row in section[1:-1]:
                n, text = row.split(" | ", 1)
                key = (s["revision"], s["file"], int(n))
                self.assertNotIn(key, rows)
                rows[key] = text
                ns.append(int(n))
            self.assertEqual(ns, s["lines"])
        self.assertEqual(end, len(data))
        return rows

    def test_pinned_patch_lines_controls_and_exact_ranges(self):
        file = "src/Task Queue.cpp"
        lines = ["begin();", "  café();", "", "given();", "tail();"]
        self.put(file, lines)
        dirty = self.repo / file
        dirty.parent.mkdir()
        dirty.write_text("dirty mutable copy\n", encoding="utf-8")
        self.put("src/test/IgnoreTest.java", ["unused();"])
        ctrl = "controls/Neighbors.java"
        control = ["if (available())", "  proceed();"]
        self.put(ctrl, control)
        self.navigation(ctrl, "business", "possible caller", control)
        self.intake["target_files"] = [
            {"path": file, "changed_lines": [2], "added_ranges": [{"start": 2, "end": 3}],
             "old_path": "src/Old Queue.cpp", "deleted_hunks": [{"old_start": 75, "lines": ["  abandon();"]}]},
            {"path": "src/Gone.h", "deleted": True, "deleted_hunks": [{"old_start": 3, "lines": ["#define NO 0"]}]},
            {"path": "src/test/IgnoreTest.java", "changed_lines": [1]}]
        r = self.run_packets(1000)
        self.assertEqual(r["coverage"], {"required_head_lines": 2, "covered_head_lines": 2,
            "required_base_lines": 2, "covered_base_lines": 2, "complete": True, "omitted": [], "overflow": []})
        for focus, packet in r["packets"].items():
            self.assertEqual(packet["file"], f"ordinary_discovery/{focus}.txt")
            actual = self.physical_rows(packet)
            self.assertEqual(actual["head", file, 2], lines[1])
            self.assertEqual(actual["head", file, 3], "")
            self.assertEqual(actual["base", "src/Old Queue.cpp", 75], "  abandon();")
            self.assertEqual(actual["base", "src/Gone.h", 3], "#define NO 0")
            self.assertNotIn("dirty", str(actual))
            self.assertNotIn("IgnoreTest", str(actual))
            self.assertEqual(any(k[1] == ctrl for k in actual), focus == "business")
        self.assertEqual(r, self.run_packets(1000))

    def test_split_budgets_before_optional_context(self):
        p = "a.cpp"
        values = [f"case {i}:" + " X" * 11 for i in range(8)]
        self.put(p, values)
        self.intake["target_files"] = [{"path": p, "added_ranges": [{"start": 1, "end": 8}]}]
        noise = ["Z" * 90] * 5
        self.put("Noise.cpp", noise)
        self.navigation("Noise.cpp", "performance", "possible caller", noise)
        r = self.run_packets(165)
        self.assertTrue(r["coverage"]["complete"])
        got = set()
        for packet in r["packets"].values():
            self.assertLessEqual(packet["bytes"], 165)
            found = self.physical_rows(packet)
            self.assertLess(len(found), 8)
            got.update(k for k in found if k[1] == p)
        self.assertEqual(got, {("head", p, i) for i in range(1, 9)})
        self.assertGreater(r["packets"]["performance"]["optional_omitted_count"], 0)

    def test_overflow_has_every_missing_line_including_reassemblable_long_utf8(self):
        p = "A.h"
        lines = ["q" * 30] * 5 + ["跨" * 140]
        self.put(p, lines)
        self.intake["target_files"] = [{"path": p, "changed_lines": list(range(1, 7))}]
        cap = 64
        r = self.run_packets(cap)
        self.assertFalse(r["coverage"]["complete"])
        primary = {}
        for packet in r["packets"].values():
            self.assertLessEqual(packet["bytes"], cap)
            primary.update(self.physical_rows(packet))
        recovered = {}
        for extra in r["coverage"]["overflow"]:
            if "file" in extra:
                self.assertLessEqual(extra["bytes"], cap)
                recovered.update(self.physical_rows(extra))
            else:
                data = bytearray()
                for frag in extra["fragments"]:
                    b = (self.work / frag["file"]).read_bytes()
                    self.assertEqual(frag["offset"], len(data))
                    self.assertLessEqual(len(b), cap)
                    self.assertEqual((len(b), digest(b)), (frag["bytes"], frag["sha256"]))
                    data += b
                self.assertEqual((len(data), digest(data)), (extra["bytes"], extra["sha256"]))
                n, text = bytes(data).decode("utf-8").removesuffix("\n").split(" | ", 1)
                self.assertEqual(int(n), extra["line"])
                recovered[extra["revision"], extra["source"], int(n)] = text
        self.assertEqual(set(recovered), {(e["revision"], e["file"], e["line"]) for e in r["coverage"]["omitted"]})
        self.assertTrue(set(primary).isdisjoint(recovered))
        self.assertEqual(primary | recovered, {("head", p, n): line for n, line in enumerate(lines, 1)})

    def test_exact_packing_agrees_with_exhaustive_small_examples(self):
        # Different files cost a new section header on each side where they are present.
        for sizes in ((17, 13, 9, 9, 15), (22, 7, 11, 21, 10), (5, 12, 21, 7, 14)):
            rows = [(("head", "changed", "A.h" if i < 3 else "B.h"), i+1, "x" * size) for i, size in enumerate(sizes)]
            def used(bits, side):
                grouped = {}
                for bit, (group, n, value) in zip(bits, rows):
                    if bit == side:
                        grouped.setdefault(group, []).append(f"{n} | {value}\n")
                return sum(len(("HEAD changed " + g[2] + "\n" + "".join(v) + "\n").encode()) for g,v in grouped.items())
            for cap in range(55, 103, 3):
                possible = any(max(used(bits, 0), used(bits, 1)) <= cap for bits in itertools.product(range(2), repeat=5))
                mask = full_split(rows, cap)
                self.assertEqual(mask is not None, possible)
                if mask is not None:
                    self.assertLessEqual(max(used(mask, 0), used(mask, 1)), cap)

    def test_rejects_stale_source_index_and_corrupted_navigation(self):
        self.put("Z.c", ["int process(void);"])
        self.navigation("Z.c", "business", "possible caller", ["int process(void);"])
        self.index["head"] = "b" * 40
        self.sync()
        with self.assertRaisesRegex(ValueError, "different head"):
            self.run_packets(1000)
        self.index["head"] = self.intake["head_commit"]
        self.sync()
        (self.work / self.index["paths"][0]["file"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.run_packets(1000)
        self.index["paths"].clear()
        self.sync()
        self.intake["target_files"] = [{"path": "Z.c", "changed_lines": [2]}]
        with self.assertRaisesRegex(ValueError, "outside"):
            self.run_packets(1000)

    def test_git_fallback_reads_reviewed_commit_even_with_dirty_tree(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.DEVNULL).strip().decode()
        git("init", "-q")
        (self.repo / "Work.c").write_bytes(b"old();\n")
        git("add", "Work.c")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "reviewed")
        self.intake.pop("source_snapshot")
        self.index["head"] = self.intake["head_commit"] = git("rev-parse", "HEAD")
        self.sync()
        (self.repo / "Work.c").write_bytes(b"unreviewed();\n")
        self.intake["target_files"] = [{"path": "Work.c", "changed_lines": [1]}]
        r = self.run_packets(100)
        for packet in r["packets"].values():
            self.assertEqual(self.physical_rows(packet), {("head", "Work.c", 1): "old();"})


if __name__ == "__main__":
    unittest.main()
