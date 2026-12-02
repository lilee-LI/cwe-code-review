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


def parse_unified_diff(diff_text: str) -> list[dict[str, Any]]:
    """Parse unified diff into structured per-file hunks and line numbers."""
    files: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    old_line = 0
    new_line = 0
    in_hunk = False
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

    for raw_line in diff_text.splitlines():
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

        if current is None:
            continue

        if raw_line.startswith("--- "):
            if raw_line.strip() == "--- /dev/null":
                current["is_new"] = True
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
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

    finalize_file()
    return files


def scan_source_files(repo: Path, targets: list[str] | None = None) -> list[dict[str, Any]]:
    """Collect Java / C / C++ files in repository or under target paths."""
    collected: list[dict[str, Any]] = []
    if targets:
        roots: list[Path] = []
        for t in targets:
            candidate = (repo / t).resolve()
            if candidate.exists():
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

    if diff_file is not None:
        diff_text = diff_file.read_text(encoding="utf-8", errors="replace")
        diff_source = f"file:{diff_file.as_posix()}"
    elif mode in {"auto", "mr"} and tools_available["git"] and (repo / ".git").exists():
        if base:
            ref_range = f"{base}..{head or 'HEAD'}"
            res = _run_git(repo, ["diff", "-U5", ref_range])
            if res.returncode == 0 and res.stdout.strip():
                diff_text = res.stdout
                diff_source = ref_range
        elif head and head != "HEAD":
            res = _run_git(repo, ["diff", "-U5", f"{head}~1..{head}"])
            if res.returncode == 0 and res.stdout.strip():
                diff_text = res.stdout
                diff_source = f"{head}~1..{head}"
        elif mode == "mr" or (mode == "auto" and not targets):
            check_parent = _run_git(repo, ["rev-parse", "--verify", "HEAD~1"])
            if check_parent.returncode == 0:
                res = _run_git(repo, ["diff", "-U5", "HEAD~1..HEAD"])
                if res.returncode == 0 and res.stdout.strip():
                    diff_text = res.stdout
                    diff_source = "HEAD~1..HEAD"

    if mode == "auto":
        resolved_mode = "mr" if diff_text.strip() else "stock"
    else:
        resolved_mode = mode

    mr_files: list[dict[str, Any]] = []
    if resolved_mode == "mr" and diff_text.strip():
        parsed = parse_unified_diff(diff_text)
        mr_files = [f for f in parsed if f["language"] in {"java", "c", "cpp"} and not f["deleted"]]
        if targets:
            target_set = {Path(t).as_posix().rstrip("/") for t in targets}
            mr_files = [
                f for f in mr_files
                if f["path"] in target_set or any(f["path"].startswith(t + "/") for t in target_set)
            ]

    all_sources = scan_source_files(repo, targets if resolved_mode == "stock" else None)
    if resolved_mode == "mr" and mr_files:
        lang_sources = mr_files
    else:
        lang_sources = all_sources

    langs = sorted({f["language"] for f in (all_sources or lang_sources) if f.get("language")})
    builds, frameworks = detect_build_and_frameworks(repo, all_sources)

    head_sha = None
    if tools_available["git"] and (repo / ".git").exists():
        sha_res = _run_git(repo, ["rev-parse", "HEAD"])
        if sha_res.returncode == 0:
            head_sha = sha_res.stdout.strip()

    intake = {
        "schema_version": 1,
        "artifact_kind": "repo_intake",
        "repo_root": repo.as_posix(),
        "head_commit": head_sha,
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
    parser.add_argument("--head", default="HEAD", help="Head git ref for MR diff")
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
