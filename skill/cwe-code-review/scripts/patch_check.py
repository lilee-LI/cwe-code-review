"""Validate a single-file source edit at its declared location and check the deliverable with Git."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path, PureWindowsPath

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")


def candidate_digest(candidate: dict) -> str:
    wire = json.dumps(candidate, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(wire.encode("utf-8")).hexdigest()


def source_path(repo: Path, name: object) -> tuple[str, Path]:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("missing repository-relative file")
    rel = name.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    if (PureWindowsPath(rel).drive or ":" in rel or
            any(x in ("", ".", "..") or x.lower() == ".git" for x in rel.split("/"))):
        raise ValueError(f"invalid repository-relative file {name!r}")
    path = (repo / rel).resolve()
    if not path.is_relative_to(repo.resolve()) or not path.is_file():
        raise ValueError(f"source file unavailable in reviewed tree: {rel!r}")
    return rel, path


def _read_edit(lines: list[str], diff: str, rel: str) -> tuple[list[str], list[int]]:
    rows = diff.replace("\r\n", "\n").split("\n")
    if rows[-1] == "":
        rows.pop()
    if rows[:1] == [f"diff --git a/{rel} b/{rel}"]:
        rows.pop(0)
    if rows and rows[0].startswith("index "):
        rows.pop(0)
    if rows[:2] != [f"--- a/{rel}", f"+++ b/{rel}"]:
        raise ValueError("expected one unified diff against the declared root file")
    if any(r.startswith("--- ") and rows[i + 1].startswith("+++ ") for i, r in enumerate(rows[2:-1], 2)):
        raise ValueError("additional file header in a single-file edit")
    i, cursor = 2, 0
    result, touched = [], []
    while i < len(rows):
        header = HUNK.fullmatch(rows[i])
        if not header:
            raise ValueError("invalid hunk header or additional file")
        i += 1
        body = []
        while i < len(rows) and not rows[i].startswith("@@"):
            row = rows[i]
            i += 1
            if row == r"\ No newline at end of file":
                if not body:
                    raise ValueError("misplaced EOF marker")
                continue
            if not row or row[0] not in " +-":
                raise ValueError("unrecognized hunk content")
            body.append(row)
        old_start = int(header[1])
        has_old = any(row[0] in " -" for row in body)
        at = old_start - 1 if has_old else old_start
        if not body or at < cursor or at > len(lines):
            raise ValueError(f"invalid or overlapping hunk at old line {old_start}")
        result.extend(lines[cursor:at])
        cursor = at
        for row in body:
            op, value = row[0], row[1:]
            if op in " -":
                if cursor >= len(lines) or lines[cursor] != value:
                    raise ValueError(f"source mismatch at old line {cursor + 1}")
                cursor += 1
            if op != " ":
                touched.append(max(1, cursor))
            if op != "-":
                result.append(value)
    result.extend(lines[cursor:])
    if not touched or result == lines:
        raise ValueError("no source edit")
    return result, sorted(set(touched))


def _canonical(original: str, updated: list[str], rel: str) -> str:
    # Preserve the source line ending and its final newline. Mixed endings
    # and explicit EOF edits require an already valid patch.
    eols = set(re.findall(r"\r\n|(?<!\r)\n|\r(?!\n)", original))
    if len(eols) > 1 or "\r" in eols:
        raise ValueError("cannot normalize mixed or CR-only source line endings")
    eol = next(iter(eols), "\n")
    after = eol.join(updated) + (eol if updated and original.endswith("\n") else "")
    diff = difflib.unified_diff(original.splitlines(keepends=True), after.splitlines(keepends=True),
                                f"a/{rel}", f"b/{rel}")
    return "".join(row if row.endswith("\n") else row + "\n\\ No newline at end of file\n" for row in diff)


def business_edit_diff(path: Path, rel: str, edits: object) -> str:
    """Serialize exact, model-supplied replacement lines against the reviewed file, without guessing."""
    return _business_edit_diff(path.read_bytes().decode("utf-8"), rel, edits)


def _business_edit_diff(src: str, rel: str, edits: object) -> str:
    if not isinstance(edits, list) or not edits:
        raise ValueError("expected nonempty source_edits")
    lines = src.splitlines()
    after, cursor = [], 0
    for e in edits:
        if not isinstance(e, dict) or set(e) != {"start_line","old_lines","new_lines"}:
            raise ValueError("each source edit needs start_line, old_lines and new_lines")
        pos, before, replacement = e["start_line"], e["old_lines"], e["new_lines"]
        if type(pos) is not int or not isinstance(before,list) or not before or not isinstance(replacement,list):
            raise ValueError("expected complete replacement lines anchored to at least one original line")
        if any(not isinstance(line,str) or any(c in line for c in ("\r","\n","\0")) for line in before+replacement):
            raise ValueError("each source edit entry must be a single line")
        i = pos-1
        if i < cursor or i+len(before)>len(lines) or lines[i:i+len(before)] != before:
            raise ValueError(f"source edit differs from reviewed text at line {pos}, or overlaps another edit")
        if before == replacement:
            raise ValueError("source edit has no effect")
        after.extend(lines[cursor:i]); after.extend(replacement)
        cursor = i+len(before)
    after.extend(lines[cursor:])
    return _canonical(src, after, rel)


def verify_patch(path: Path, rel: str, raw: str) -> tuple[str, list[str], list[int], bool]:
    """Return exactly the publishable diff, patched lines, anchors and normalization flag."""
    return _verify_applied_bytes(path.read_bytes(), rel, raw)[:4]


def _verify_applied_bytes(original: bytes, rel: str, raw: str, *, exact_worktree: bool=False) -> tuple[str, list[str], list[int], bool, bytes]:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("missing unified patch_diff")
    src = original.decode("utf-8")
    expected, touched = _read_edit(src.splitlines(), raw, rel)
    with tempfile.TemporaryDirectory(prefix="cwe-patch-") as tmp:
        dest = Path(tmp) / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(original)
        # Do not inherit a caller's Git worktree/index, attributes or containing repository.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_CEILING_DIRECTORIES"] = str(Path(tmp).parent)
        git_config=[]
        if exact_worktree:
            # A user's core.autocrlf or apply.whitespace=fix must not erase the difference
            # between two purportedly equivalent representations of pinned blob bytes.
            env.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_ATTR_NOSYSTEM="1")
            git_config=["-c","core.autocrlf=false","-c","core.attributesFile="+os.devnull,"-c","apply.whitespace=nowarn"]
        def run(args: list[str], data: bytes) -> subprocess.CompletedProcess:
            return subprocess.run(["git", "-C", tmp, *git_config, "apply", *args, "-"], input=data,
                                  capture_output=True, env=env, timeout=20)
        def check(diff: str) -> bool:
            wire = diff.encode("utf-8")
            # A skipped patch can exit zero. Check the actual single target and resulting text.
            stat = run(["--numstat", "-z"], wire)
            if stat.returncode or stat.stdout.split(b"\t", 2)[-1] != rel.encode("utf-8") + b"\0":
                return False
            if run(["--check"], wire).returncode or run([], wire).returncode:
                return False
            matches = dest.read_bytes().decode("utf-8").splitlines() == expected
            if not matches:
                dest.write_bytes(original)
            return matches
        if raw.endswith("\n") and check(raw):
            return raw, expected, touched, False, dest.read_bytes()
        if not raw.endswith("\n") and check(raw + "\n"):
            return raw + "\n", expected, touched, True, dest.read_bytes()
        if r"\ No newline at end of file" not in raw:
            diff = _canonical(src, expected, rel)
            if check(diff):
                return diff, expected, touched, True, dest.read_bytes()
    raise ValueError("git apply did not verify the exact proposed edit")


def verify_equivalent_edits(path: Path, rel: str, edits: object, supplied_diff: str) -> tuple[tuple,dict]:
    """Independently verify both serializations from identical bytes. No preference on disagreement."""
    original=path.read_bytes()
    edit_diff=_business_edit_diff(original.decode("utf-8"),rel,edits)
    by_edit=_verify_applied_bytes(original,rel,edit_diff,exact_worktree=True)
    by_diff=_verify_applied_bytes(original,rel,supplied_diff,exact_worktree=True)
    if by_edit[4] != by_diff[4]:
        raise ValueError("source_edits and patch_diff produce different file bytes after Git apply")
    return by_edit[:4], {"equivalent_patch_representations":True,
                         "patched_file_sha256":hashlib.sha256(by_edit[4]).hexdigest(),
                         "alternative_diff_normalized":by_diff[3]}
