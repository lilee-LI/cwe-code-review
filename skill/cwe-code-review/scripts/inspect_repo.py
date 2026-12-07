#!/usr/bin/env python3
"""Stage 0A: Inspect a Git repository for Java / C / C++ MR or Stock review."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from review_tree import resolve_commit, snapshot_commit

LANG_EXTENSIONS: dict[str, str] = {
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
}

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    ".review_work",
    "node_modules",
    "target",
    "build",
    "out",
    "dist",
    "__pycache__",
    ".gradle",
    ".mvn",
}

BUILD_FILES = {
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle-kts",
    "CMakeLists.txt": "cmake",
    "Makefile": "make",
    "meson.build": "meson",
    "compile_commands.json": "compile_commands",
}

FRAMEWORK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("spring-boot", re.compile(r"org\.springframework|@RestController|@Controller|@Service")),
    ("mybatis", re.compile(r"org\.apache\.ibatis|@Mapper|@Select|@Update")),
    ("jackson", re.compile(r"com\.fasterxml\.jackson|ObjectMapper")),
    ("snakeyaml", re.compile(r"org\.yaml\.snakeyaml")),
    ("fastjson", re.compile(r"com\.alibaba\.fastjson")),
    ("jdbc", re.compile(r"java\.sql\.(?:Connection|Statement|PreparedStatement|DriverManager)")),
    ("servlet", re.compile(r"HttpServletRequest|HttpServletResponse")),
    ("openssl", re.compile(r"openssl/|EVP_|SSL_CTX_")),
    ("libcurl", re.compile(r"curl/curl\.h|curl_easy_")),
    ("pthread", re.compile(r"pthread\.h|pthread_mutex_")),
    ("boost", re.compile(r"#include\s*<boost/")),
    ("qt", re.compile(r"#include\s*<Q[A-Z]")),
]

DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def _posix_rel(path: Path, root: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _detect_language(rel_path: str) -> str | None:
    ext = Path(rel_path).suffix.lower()
    return LANG_EXTENSIONS.get(ext)


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


def parse_unified_diff(diff_text: str, postimage: Path | None = None) -> list[dict[str, Any]]:
    """Parse unified diff into structured per-file hunks and line numbers."""
    files: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    old_line = 0
    new_line = 0
    in_hunk = False
    old_remaining = new_remaining = 0
    source_lines: dict[str, list[str]] = {}
    pending_deleted: list[str] = []
    pending_del_old_start = 0
    pending_del_new_anchor = 0

    def flush_deleted() -> None:
        nonlocal pending_deleted
        if current is not None and pending_deleted:
            current["deleted_hunks"].append(
                {
                    "old_start": pending_del_old_start,
                    "new_anchor_line": max(1, pending_del_new_anchor),
                    "lines": pending_deleted,
                }
            )
            pending_deleted = []

    def finalize_file() -> None:
        nonlocal current
        if current is None:
            return
        flush_deleted()
        added = sorted(set(current.pop("_added_lines")))
        ranges: list[dict[str, int]] = []
        for ln in added:
            if not ranges or ln > ranges[-1]["end"] + 1:
                ranges.append({"start": ln, "end": ln})
            else:
                ranges[-1]["end"] = ln
        current["added_ranges"] = ranges
        current["changed_lines"] = added
        files.append(current)
        current = None

    rows = diff_text.splitlines()
    if postimage is not None and rows and not any(r.startswith("diff --git ") for r in rows):
        # Plain unified diffs may omit Git's file delimiter.
        converted = []
        for pos, row in enumerate(rows):
            if row.startswith("--- ") and pos + 1 < len(rows) and rows[pos + 1].startswith("+++ "):
                old = row[4:].split("\t", 1)[0].removeprefix("a/")
                new = rows[pos + 1][4:].split("\t", 1)[0].removeprefix("b/")
                name = old if new == "/dev/null" else new
                converted.append(f"diff --git a/{name} b/{name}")
            converted.append(row)
        rows = converted
    for raw_line in rows:
        m_diff = DIFF_GIT_RE.match(raw_line)
        if m_diff:
            finalize_file()
            in_hunk = False
            b_path = m_diff.group(2).strip()
            current = {
                "path": b_path,
                "language": _detect_language(b_path),
                "deleted": False,
                "is_new": False,
                "hunks": [],
                "deleted_hunks": [],
                "_added_lines": [],
            }
            continue
        if raw_line.startswith("diff --git "):
            raise ValueError(f"unsupported quoted or malformed diff path: {raw_line!r}")

        if current is None:
            continue

        if not in_hunk and raw_line.startswith("--- "):
            if raw_line.strip() == "--- /dev/null":
                current["is_new"] = True
            continue
        if not in_hunk and raw_line.startswith("+++ "):
            target = raw_line[4:].split("\t", 1)[0].strip()
            if target == "/dev/null":
                current["deleted"] = True
            elif target.startswith("b/"):
                current["path"] = target[2:]
                current["language"] = _detect_language(current["path"])
            continue

        m_hunk = HUNK_RE.match(raw_line)
        if m_hunk:
            flush_deleted()
            in_hunk = True
            old_line = int(m_hunk.group(1))
            old_count = int(m_hunk.group(2) or "1")
            new_line = int(m_hunk.group(3))
            new_count = int(m_hunk.group(4) or "1")
            old_remaining, new_remaining = old_count, new_count
            current["hunks"].append(
                {
                    "old_start": old_line,
                    "old_count": old_count,
                    "new_start": new_line,
                    "new_count": new_count,
                    "header": m_hunk.group(5).strip(),
                }
            )
            continue

        if not in_hunk:
            continue

        if (postimage is not None and current["language"] and not current["deleted"]
                and raw_line.startswith((" ", "+"))):
            name = current["path"]
            if name not in source_lines:
                src = (postimage / name).resolve()
                if not src.is_relative_to(postimage.resolve()) or not src.is_file():
                    raise ValueError(f"external diff postimage unavailable: {name!r}")
                source_lines[name] = src.read_text(encoding="utf-8", errors="replace").splitlines()
            lines = source_lines[name]
            if not 1 <= new_line <= len(lines) or lines[new_line - 1] != raw_line[1:]:
                raise ValueError(f"external diff postimage mismatch at {name}:{new_line}")
        old_remaining -= raw_line.startswith((" ", "-"))
        new_remaining -= raw_line.startswith((" ", "+"))
        if raw_line.startswith("+"):
            flush_deleted()
            current["_added_lines"].append(new_line)
            new_line += 1
        elif raw_line.startswith("-"):
            if not pending_deleted:
                pending_del_old_start = old_line
                pending_del_new_anchor = new_line
            pending_deleted.append(raw_line[1:])
            old_line += 1
        elif raw_line.startswith(" "):
            flush_deleted()
            old_line += 1
            new_line += 1
        elif raw_line.startswith("\\ No newline"):
            continue
        if old_remaining == 0 and new_remaining == 0:
            in_hunk = False

    finalize_file()
    if postimage is not None and diff_text.strip() and not files:
        raise ValueError("external diff has no recognized file headers")
    return files


def scan_source_files(repo: Path, targets: list[str] | None = None) -> list[dict[str, Any]]:
    """Collect Java / C / C++ files in repository or under target paths."""
    collected: list[dict[str, Any]] = []
    if targets:
        roots: list[Path] = []
        for t in targets:
            candidate = (repo / t).resolve()
            if not candidate.is_relative_to(repo.resolve()) or not candidate.exists():
                raise ValueError(f"stock target is unavailable in the reviewed tree: {t!r}")
            roots.append(candidate)
    else:
        roots = [repo.resolve()]

    seen: set[str] = set()
    for root in roots:
        if root.is_file():
            rel = _posix_rel(root, repo)
            lang = _detect_language(rel)
            if lang and rel not in seen:
                seen.add(rel)
                collected.append({"path": rel, "language": lang})
            continue

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not d.startswith("."))
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                rel = _posix_rel(fpath, repo)
                lang = _detect_language(rel)
                if lang and rel not in seen:
                    seen.add(rel)
                    collected.append({"path": rel, "language": lang})
    return collected


def detect_build_and_frameworks(repo: Path, source_files: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    builds: list[str] = []
    for fname, label in BUILD_FILES.items():
        if (repo / fname).is_file():
            builds.append(label)

    frameworks: set[str] = set()
    sample_paths = [repo / f["path"] for f in source_files[:120]]
    for marker in ("pom.xml", "build.gradle", "build.gradle.kts", "CMakeLists.txt"):
        p = repo / marker
        if p.is_file():
            sample_paths.append(p)

    for path in sample_paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:32768]
        except OSError:
            continue
        for name, pat in FRAMEWORK_PATTERNS:
            if pat.search(text):
                frameworks.add(name)

    return sorted(set(builds)), sorted(frameworks)


def probe_tools() -> dict[str, bool]:
    tools = ["git", "rg", "semgrep", "cppcheck", "clang-tidy", "javac", "mvn"]
    return {t: shutil.which(t) is not None for t in tools}


def inspect_repository(
    repo: Path,
    mode: str = "auto",
    base: str | None = None,
    head: str | None = None,
    diff_file: Path | None = None,
    targets: list[str] | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository path does not exist: {repo}")

    tools_available = probe_tools()
    diff_text = ""
    diff_source: str | None = None

    has_git = tools_available["git"] and (repo / ".git").exists()
    requested_range = base is not None or head is not None
    base_sha: str | None = None
    head_sha, source_repo = None, repo
    if diff_file is not None:
        diff_text = diff_file.read_text(encoding="utf-8", errors="strict")
        diff_source = f"file:{diff_file.as_posix()}"
        # An external diff normally describes the caller's working tree.
        if head is not None:
            head_sha = resolve_commit(repo, head)
    elif mode != "stock" and (mode == "mr" or requested_range or (has_git and not targets)):
        if not has_git:
            raise ValueError("commit-based MR requires a Git repository or --diff-file")
        head_sha = resolve_commit(repo, head or "HEAD") if (mode == "mr" or requested_range) else None
        if head_sha is None:
            check = _run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"])
            head_sha = check.stdout.strip() if not check.returncode else None
        if head_sha:
            parent = _run_git(repo, ["rev-parse", "--verify", head_sha + "^"])
            flags = ["-c", "core.quotePath=false"]
            opts = ["--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "-U5"]
            if base is not None or parent.returncode == 0:
                base_sha = resolve_commit(repo, base) if base is not None else parent.stdout.strip()
                diff_source = f"{base_sha}..{head_sha}"
                res = _run_git(repo, [*flags, "diff", *opts, base_sha, head_sha, "--"])
            elif mode == "mr" or requested_range:
                diff_source = f"(root)..{head_sha}"
                res = _run_git(repo, [*flags, "diff-tree", "--root", "-r", "-p", "--no-commit-id", *opts, head_sha, "--"])
            else:
                res = None
            if res is not None:
                if res.returncode:
                    raise ValueError("Git diff failed: " + res.stderr.strip())
                diff_text = res.stdout
    elif mode == "stock" and head is not None:
        head_sha = resolve_commit(repo, head)

    resolved_mode = ("mr" if diff_source is not None else "stock") if mode == "auto" else mode
    snapshot = None
    if head_sha and (resolved_mode == "mr" or head is not None):
        source_repo = snapshot_commit(repo, head_sha, work_dir or (repo / ".review_work"))
        snapshot = source_repo.as_posix()
    if head_sha is None and diff_file is None and has_git:
        check = _run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"])
        head_sha = check.stdout.strip() if not check.returncode else None

    mr_files: list[dict[str, Any]] = []
    if resolved_mode == "mr" and diff_text.strip():
        parsed = parse_unified_diff(diff_text, source_repo if diff_file is not None else None)
        mr_files = [f for f in parsed if f["language"] in {"java", "c", "cpp"}]
        for f in mr_files:
            name = f["path"]
            path = (source_repo / name).resolve()
            if Path(name).is_absolute() or ".." in Path(name).parts or not path.is_relative_to(source_repo):
                raise ValueError(f"path outside review tree: {name!r}")
            if diff_file is not None and f["deleted"] and path.exists():
                raise ValueError(f"deleted file still present in external diff postimage: {name!r}")
        if targets:
            target_set = {Path(t).as_posix().rstrip("/") for t in targets}
            mr_files = [
                f for f in mr_files
                if "." in target_set or f["path"] in target_set or any(f["path"].startswith(t + "/") for t in target_set)
            ]

    all_sources = scan_source_files(source_repo, targets if resolved_mode == "stock" else None)
    if diff_file is not None and not snapshot and has_git:
        # A working-tree patch may describe uncommitted files. Only identify
        # the checkout as the postimage when Git agrees the tracked tree is clean.
        status = _run_git(repo, ["status", "--porcelain", "--untracked-files=all"])
        if status.returncode == 0 and not status.stdout.strip():
            head_sha = resolve_commit(repo, "HEAD")
    lang_sources = mr_files if resolved_mode == "mr" else all_sources
    langs = sorted({f["language"] for f in lang_sources})
    builds, frameworks = detect_build_and_frameworks(source_repo, all_sources)

    intake = {
        "schema_version": 1,
        "artifact_kind": "repo_intake",
        "repo_root": repo.as_posix(),
        "base_commit": base_sha,
        "head_commit": head_sha,
        "source_snapshot": snapshot,
        "mode": resolved_mode,
        "diff_source": diff_source,
        "languages": langs,
        "build_systems": builds,
        "frameworks": frameworks,
        "tools_available": tools_available,
        "total_source_files": len(all_sources),
        "target_files": lang_sources if resolved_mode == "mr" else all_sources,
        "all_source_files": [f["path"] for f in all_sources],
    }

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        out_path = work_dir / "00_intake.json"
        out_path.write_text(json.dumps(intake, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return intake


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="Path to target Git repository")
    parser.add_argument("--mode", default="auto", choices=["auto", "mr", "stock"], help="Review mode")
    parser.add_argument("--base", default=None, help="Base git ref for MR diff")
    parser.add_argument("--head", default=None, help="Head git ref for MR diff")
    parser.add_argument("--diff-file", default=None, type=Path, help="Optional pre-generated unified diff file")
    parser.add_argument("--targets", nargs="*", default=None, help="Optional relative file or directory targets")
    parser.add_argument("--work-dir", default=None, type=Path, help="Directory to write 00_intake.json")
    args = parser.parse_args()

    work_dir = args.work_dir or (args.repo / ".review_work")
    intake = inspect_repository(
        repo=args.repo,
        mode=args.mode,
        base=args.base,
        head=args.head,
        diff_file=args.diff_file,
        targets=args.targets,
        work_dir=work_dir,
    )
    print(json.dumps({
        "mode": intake["mode"],
        "languages": intake["languages"],
        "frameworks": intake["frameworks"],
        "target_file_count": len(intake["target_files"]),
        "intake_path": (work_dir / "00_intake.json").as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
