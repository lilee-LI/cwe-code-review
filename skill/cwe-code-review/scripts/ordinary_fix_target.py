"""Validate an explicitly named repair in a different changed production file."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess

from ordinary_claim_check import GIT_ID, ORDINARY, check_candidate
from ordinary_review_paths import EXT, is_test
from patch_check import HUNK, source_path


def header_target(raw):
    """Read only the two standard unified headers, never look up a path from content."""
    if not isinstance(raw, str):
        return None
    rows = raw.splitlines()
    start = int(bool(rows and rows[0].startswith("diff --git ")))
    if len(rows) > start and rows[start].startswith("index "):
        start += 1
    if len(rows) < start + 3 or not rows[start].startswith("--- a/") or not rows[start+1].startswith("+++ b/"):
        return None
    old, new = rows[start][6:], rows[start+1][6:]
    if old != new or not old or "\\" in old or old.startswith("./"):
        raise ValueError("an alternative repair requires identical canonical old and new paths")
    if start and rows[0].startswith("diff --git ") and rows[0] != f"diff --git a/{old} b/{old}":
        raise ValueError("alternative repair headers disagree")
    return old


def checked_scope(cand, rel, tree, git_repo, intake, raw):
    check = check_candidate(cand)
    if ((intake or {}).get("mode") != "mr" or cand.get("finding_kind") not in ORDINARY or
            check.get("disposition") != "formal_candidate" or check.get("status") != "consistent" or
            not isinstance(cand.get("sink_location"), dict)):
        raise ValueError("alternative repair requires a confirmed ordinary MR claim and both source anchors")
    head = intake.get("head_commit", "")
    if not isinstance(head, str) or not GIT_ID.fullmatch(head):
        raise ValueError("alternative repair requires the complete intake commit")
    entries = [x for x in intake.get("target_files", []) if isinstance(x,dict)]
    matches = [x for x in entries if x.get("path") == rel]
    path_name = Path(rel)
    excluded = {"build","dist","vendor","third_party","third-party","generated","generated-sources",
                "target","node_modules","fixtures","testfixtures","testdata","integrationtest","generatedsources",
                "samples","benchmarks","benchmark"}
    if (len(matches) != 1 or matches[0].get("deleted") or path_name.suffix.lower() not in EXT or
            is_test(rel) or re.search(r"^(?:test_|Test[A-Z])|(?:\.test|\.spec|Spec|IT)$",path_name.stem)
            or any(p.lower() in excluded for p in path_name.parts)):
        raise ValueError("alternative repair must edit one changed production file in this MR")
    _, target = source_path(tree, rel)
    content = target.read_bytes()
    if re.search(br"(?im)^\s*(?://|/\*+|\*)[^\r\n]*(?:@generated|generated (?:file|code|source)|auto-generated|automatically generated)", content[:4096]):
        raise ValueError("generated files are outside the alternative repair scope")
    for name in (cand["root_cause_location"].get("file"),cand["sink_location"].get("file"),rel):
        name, path = source_path(tree, name)
        stored = subprocess.check_output(["git","-C",str(git_repo),"cat-file","blob",head+":"+name],
                                         stderr=subprocess.PIPE,timeout=20)
        if path.read_bytes() != stored:
            raise ValueError("alternative repair and original anchors must match pinned Git bytes")

    changed = {n for n in matches[0].get("changed_lines",[]) if type(n) is int and n>0}
    changed.update(x["new_anchor_line"] for x in matches[0].get("deleted_hunks",[]) if isinstance(x,dict)
                   and type(x.get("new_anchor_line")) is int and x["new_anchor_line"]>0)
    touched = _hunk_positions(raw)
    if not changed or not touched or any(not (h & changed) or any(min(abs(n-c) for c in changed)>3 for n in h)
                                         for h in touched):
        raise ValueError("each alternative repair hunk must edit an MR change, with any adjacent edits within three lines")
    # The diff supplies the full path. A pre-existing candidate reference establishes relevance
    # independently of its solution. A basename alone is accepted only as a numbered citation
    # that is unique in the already supplied MR metadata. It never selects a target.
    points = set.union(*touched)
    recorded = [cand["root_cause_location"],cand["sink_location"],*(cand.get("trace_steps") or [])]
    linked = any(isinstance(loc,dict) and loc.get("file") == rel and
                 type(loc.get("start_line",loc.get("line"))) is int and
                 any(loc.get("start_line",loc.get("line")) <= n <= loc.get("end_line",loc.get("start_line",loc.get("line"))) for n in points)
                 for loc in recorded)
    names = [rel]
    if sum(Path(str(x.get("path",""))).name == path_name.name for x in entries) == 1:
        names.append(path_name.name)
    prose = "\n".join(str(s) for field in ("reason","claim_check") for s in (cand.get(field) or {}).values() if isinstance(s,str))
    for name in names:
        for m in re.finditer(r"(?<![\w./-])"+re.escape(name)+r"(?::\s*(?:L\s*)?|\s+L)(\d+)(?:\s*[-–]\s*L?(\d+))?",prose):
            a,b=int(m[1]),int(m[2] or m[1])
            linked |= 1<=a<=b<=len(content.splitlines()) and any(a<=n<=b for n in points)
    if not linked:
        raise ValueError("alternative repair lacks an independent numbered source reference in the original claim")
    return target, {"target_file":rel,"head":head,"mr_lines":sorted(set.union(*touched)&changed)}


def _hunk_positions(raw):
    """Number changed lines in the reviewed HEAD. Context lines cannot establish overlap."""
    parts=[]; line=None; removed=set(); added=set()
    def flush():
        if parts:
            # In a replacement, removed HEAD lines give the exact coordinates.
            # Only a pure insertion lies at a boundary between two HEAD lines.
            parts[-1].update(removed or added)
        removed.clear();added.clear()
    for row in raw.splitlines():
        header=HUNK.fullmatch(row)
        if header:
            flush()
            parts.append(set())
            # -N,0 represents the boundary after line N.
            line=int(header[1])+int(header[2]=="0")
        elif line is not None:
            if row.startswith(" "):
                flush();line+=1
            elif row.startswith("-"):
                removed.add(max(1,line));line+=1
            elif row.startswith("+"):
                added.update((max(1,line-1),max(1,line)))
    flush()
    return parts
