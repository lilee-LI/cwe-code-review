"""Assemble a byte-bounded, line-numbered MR handoff from the reviewed source tree."""
from __future__ import annotations

import argparse
import hashlib
import json
from functools import lru_cache
from pathlib import Path

from review_tree import source_root


DEFAULT_BYTES = 192 * 1024
PACK = "02d_review_context.txt"
INDEX = "02d_review_context.json"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(repo: Path, intake: dict, slices: dict, work: Path, budget: int = DEFAULT_BYTES,
          related: bool = True) -> dict:
    """Export head text, removed base text and selected source evidence without executing the repo."""
    if intake["mode"] != "mr" or budget <= 0:
        raise ValueError("the MR handoff needs MR intake and a positive byte budget")
    tree = source_root(repo, intake)
    targets = {e["path"]: e for e in intake["target_files"]}
    sections = []
    seen = set()

    @lru_cache(maxsize=96)
    def lines(file):
        path = (tree / file).resolve()
        if Path(file).is_absolute() or not path.is_relative_to(tree) or not path.is_file():
            raise ValueError(f"source path is unavailable in the review tree: {file}")
        return path.read_text(encoding="utf-8", errors="replace").splitlines()

    def add(priority, kind, file, start, end, label, text):
        key = kind, file, start, end, json.dumps(label, sort_keys=True), text if kind == "call" else ""
        if key in seen:
            return
        seen.add(key)
        header = dict(kind=kind, file=file, start=start, end=end, detail=label)
        data = (json.dumps(header, ensure_ascii=False) + "\n" + text + "\n\n").encode("utf-8")
        sections.append((priority, header, data))

    def numbered(seq, first):
        return "\n".join(f"{n} | {s}" for n, s in enumerate(seq, first))

    def pages(first, last):
        return ((i, min(i + 63, last)) for i in range(first, last + 1, 64))

    for file, entry in sorted(targets.items()):
        if not entry.get("deleted"):
            src = lines(file)
            ranges = [(r["start"], r["end"]) for r in entry.get("added_ranges", [])]
            for start, end in pages(1, len(src)):
                hits = [[max(start, a), min(end, b)] for a, b in ranges if a <= end and start <= b]
                detail = {"changed": hits}
                if "followup_role" in entry:
                    detail["role"] = entry["followup_role"]
                add(0 if hits else 3, "head", file, start, end, detail, numbered(src[start-1:end], start))
        for h in entry.get("deleted_hunks", []):
            old, seq = h["old_start"], h["lines"]
            for start, end in pages(old, old + len(seq) - 1):
                add(0, "removed_base", file, start, end, {"new_anchor": h["new_anchor_line"]},
                    numbered(seq[start-old:end-old+1], start))

    # The link and its body are separate sections. A declaration can be shared by many callers.
    edges = set()
    for s in slices.get("slices", []) if related else ():
        for d in s.get("inlined_callees", []):
            file, start = d["file"], d["start_line"]
            if file in targets:
                continue  # The actual changed file is included above.
            src = lines(file)
            declared_end = d["end_line"]
            end = min(len(src), declared_end, start + 119)
            if not 1 <= start <= end <= declared_end <= len(src):
                raise ValueError(f"callee lines are outside the review tree: {file}:{start}-{declared_end}")
            for a, b in pages(start, end):
                add(1, "definition", file, a, b,
                    {"symbol": d["symbol"], "declared_end": declared_end, "excerpt_end": end},
                    numbered(src[a-1:b], a))
        for c in s.get("callers", []):
            file, ln = c["file"], c["line"]
            if file in targets:
                continue
            src = lines(file)
            if 1 <= ln <= len(src):
                a, b = max(1, ln - 2), min(len(src), ln + 2)
                add(2, "possible_caller", file, a, b, {"symbol": s["symbol"], "call_line": ln}, numbered(src[a-1:b], a))
        for e in s.get("java_call_edges", []):
            info = {k: e[k] for k in ("caller_file", "call_line", "symbol", "receiver", "argument_types", "status", "target") if k in e}
            edges.add(json.dumps(info, sort_keys=True, ensure_ascii=False))
    for item in sorted(edges):
        e = json.loads(item)
        ln = e["call_line"]
        add(1 if e["status"] == "matched" else 4, "call", e["caller_file"], ln, ln, e["symbol"], item)

    # Sort stably within each priority. Use exact byte offsets so a host can verify what it sends.
    packet, included, omitted = bytearray(), [], []
    for _, header, data in sorted(sections, key=lambda it: it[0]):
        meta = {**header, "bytes": len(data)}
        if len(packet) + len(data) > budget:
            omitted.append(meta)
            continue
        included.append({**meta, "offset": len(packet)})
        packet.extend(data)
    result = {"schema_version": 1, "artifact_kind": "mr_review_context", "head": intake.get("head_commit"),
              "packet": PACK, "bytes": len(packet), "budget_bytes": budget, "sha256": sha(packet),
              "complete": not omitted, "sections": included, "omitted": omitted}
    work.mkdir(parents=True, exist_ok=True)
    (work / PACK).write_bytes(packet)
    (work / INDEX).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def followup_files(candidates: list[dict], slices: dict, intake: dict) -> list[str]:
    """Suggest related files for open source questions using only their locations and slice links."""
    targets = {e["path"] for e in intake["target_files"]}
    selected = set()
    for c in candidates:
        for anchor in ("root_cause_location", "sink_location"):
            loc = c.get(anchor)
            if not isinstance(loc, dict) or type(loc.get("start_line")) is not int:
                continue
            p, a = loc.get("file"), loc["start_line"]
            b = loc.get("end_line") if type(loc.get("end_line")) is int else a
            for s in slices.get("slices", []):
                deps = {x["file"] for x in [*s.get("inlined_callees", []), *s.get("callers", [])]}
                if p in deps and p not in targets:
                    selected.add(p)
                if p == s["file"] and a <= s["end_line"] and b >= s["start_line"]:
                    selected.update(deps - targets)
    return sorted(selected)


def build_followup(repo: Path, intake: dict, slices: dict, work: Path, files: list[str],
                   budget: int = DEFAULT_BYTES) -> tuple[Path, dict]:
    """Supply full related files from the same snapshot when an excerpt cannot settle a claim."""
    target = {e["path"]: e for e in intake["target_files"] if not e.get("deleted")}
    allowed = set(target)
    for s in slices.get("slices", []):
        allowed.update(d["file"] for d in [*s.get("inlined_callees", []), *s.get("callers", [])])
        allowed.update(e["target"]["file"] for e in s.get("java_call_edges", []) if e.get("target"))
    wanted = sorted(set(files))
    if not wanted or set(wanted) - allowed:
        raise ValueError("follow-up needs files referenced by this MR or its recorded source slices")
    entries = [{**target.get(f, {"path": f}), "followup_role": "changed" if f in target else "unchanged_reference"}
               for f in wanted]
    key = sha(json.dumps([intake.get("head_commit"), wanted, budget]).encode())[:20]
    dest = work / "followups" / key
    result = build(repo, {**intake, "target_files":entries}, {"slices":[]}, dest, budget, related=False)
    result.update(artifact_kind="mr_review_followup", requested_files=wanted)
    (dest / INDEX).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return dest, result


def read_packet(work: Path, require_complete: bool = True, expected_head: str | None = None) -> tuple[bytes, dict]:
    index = json.loads((work / INDEX).read_text(encoding="utf-8"))
    data = (work / PACK).read_bytes()
    if len(data) != index["bytes"] or sha(data) != index["sha256"]:
        raise ValueError("review context does not match its recorded digest")
    if expected_head is not None and expected_head != index["head"]:
        raise ValueError("review context belongs to a different head")
    if require_complete and (not index["complete"] or index["omitted"]):
        raise ValueError("review context omitted sections; read them or rebuild with a larger budget")
    return data, index


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_BYTES)
    parser.add_argument("--expand", nargs="+", help="read complete related files from the original intake")
    args = parser.parse_args()
    load = lambda name: json.loads((args.work_dir / name).read_text(encoding="utf-8"))
    intake, slices = load("00_intake.json"), load("02_context_slices.json")
    if args.expand:
        dest, result = build_followup(args.repo, intake, slices, args.work_dir, args.expand, args.max_bytes)
    else:
        dest = args.work_dir
        result = build(args.repo, intake, slices, dest, args.max_bytes)
    print(json.dumps({"directory": str(dest), **{k: result[k] for k in ("head", "bytes", "sha256", "complete")}}))
