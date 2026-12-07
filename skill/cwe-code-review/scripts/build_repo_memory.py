#!/usr/bin/env python3
"""Stage 0B: Build online L2 Repository Semantic Memory (custom guards, sanitizers, RAII, auth)."""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any

from review_tree import source_root

LANG_EXTENSIONS = {".java": "java", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp"}
IGNORED_DIRS = {".git", ".review_work", "node_modules", "target", "build", "out", "dist", "__pycache__"}

JAVA_GUARD_METHOD_RE = re.compile(
    r"(?:public|protected|private)?\s*(?:static\s+)?[A-Za-z0-9_<>\[\]]+\s+"
    r"((?:sanitize|escape|encode|validate|verify|check|clean|canonical|safe|normalize|isValid|requireNonNull|assert[A-Z])[A-Za-z0-9_]*)"
    r"\s*\(([^)]*)\)"
)
CPP_GUARD_FUNC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_\s\*&:]+\b((?:sanitize|escape|validate|verify|check|clean|canonical|safe|is_valid|xmalloc|xcalloc|xstrdup|safe_alloc|safe_free)[A-Za-z0-9_]*)\s*\(([^;{}]*)\)\s*\{?",
    re.MULTILINE,
)
CPP_MACRO_GUARD_RE = re.compile(
    r"^\s*#define\s+([A-Z0-9_]*(?:CHECK|ASSERT|ENSURE|VERIFY|NOTNULL|NONNULL|GUARD|SAFE|FREE|CLOSE)[A-Z0-9_]*)\b",
    re.MULTILINE,
)
CPP_RAII_CLASS_RE = re.compile(r"\b(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{;]*\{")
JAVA_AUTH_ANNOT_RE = re.compile(r"@(PreAuthorize|Secured|RolesAllowed|PermitAll|Validated|Valid|NotNull|NonNull)\b")
JAVA_SECURITY_FILTER_RE = re.compile(
    r"\b(?:extends\s+(?:OncePerRequestFilter|WebSecurityConfigurerAdapter)|implements\s+(?:HandlerInterceptor|Filter|SecurityFilterChain))\b"
)
CPP_CLEANUP_GOTO_RE = re.compile(r"\bgoto\s+(cleanup|err|fail|out|error)\s*;")


def _collect_files(repo: Path, intake_path: Path | None, max_files: int) -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    seen: set[str] = set()
    target_paths: set[str] = set()
    if intake_path and intake_path.is_file():
        intake = json.loads(intake_path.read_text(encoding="utf-8"))
        for tf in intake.get("target_files", []):
            p = tf.get("path")
            if p:
                target_paths.add(p)
        for p in intake.get("all_source_files", []):
            lang = LANG_EXTENSIONS.get(Path(p).suffix.lower())
            if lang and p not in seen:
                seen.add(p)
                files.append((p, lang))

    # Always also walk the repository so Stock mode with narrowed --targets still captures cross-file guards/filters
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            ext = Path(fname).suffix.lower()
            if ext in LANG_EXTENSIONS:
                rel = (Path(dirpath) / fname).resolve().relative_to(repo.resolve()).as_posix()
                if rel not in seen:
                    seen.add(rel)
                    files.append((rel, LANG_EXTENSIONS[ext]))

    # Prioritize target files and utility/security/common helpers first so they aren't truncated on huge repos
    priority_keywords = ("util", "security", "sanitize", "valid", "auth", "filter", "guard", "common", "alloc", "memory")
    files.sort(key=lambda item: (
        0 if item[0] in target_paths else 1,
        0 if any(k in item[0].lower() for k in priority_keywords) else 1,
        item[0],
    ))
    return files[:max_files]


def build_repo_memory(
    repo: Path,
    intake_path: Path | None = None,
    work_dir: Path | None = None,
    max_files: int = 400,
) -> dict[str, Any]:
    repo = source_root(repo, json.loads(intake_path.read_text(encoding="utf-8")) if intake_path and intake_path.is_file() else None)
    files = _collect_files(repo, intake_path, max_files)

    sanitizers_and_validators: list[dict[str, Any]] = []
    null_and_assert_macros: list[dict[str, Any]] = []
    raii_and_closeables: list[dict[str, Any]] = []
    auth_components: list[dict[str, Any]] = []
    cleanup_goto_files: list[str] = []
    seen_symbols: set[tuple[str, str]] = set()

    for rel, lang in files:
        fpath = repo / rel
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if lang == "java":
            for m in JAVA_GUARD_METHOD_RE.finditer(text):
                name = m.group(1)
                line = text.count("\n", 0, m.start()) + 1
                key = (rel, name)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    sanitizers_and_validators.append({
                        "symbol": name,
                        "file": rel,
                        "line": line,
                        "language": "java",
                        "params": " ".join(m.group(2).split())[:120],
                    })
            if JAVA_SECURITY_FILTER_RE.search(text):
                auth_components.append({"file": rel, "kind": "security_filter_or_interceptor"})
            annots = sorted(set(JAVA_AUTH_ANNOT_RE.findall(text)))
            if annots:
                auth_components.append({"file": rel, "kind": "annotations", "annotations": annots})
            if "implements AutoCloseable" in text or "implements Closeable" in text:
                raii_and_closeables.append({"file": rel, "kind": "AutoCloseable"})
        else:
            for m in CPP_GUARD_FUNC_RE.finditer(text):
                name = m.group(1)
                line = text.count("\n", 0, m.start()) + 1
                key = (rel, name)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    sanitizers_and_validators.append({
                        "symbol": name,
                        "file": rel,
                        "line": line,
                        "language": lang,
                        "params": " ".join(m.group(2).split())[:120],
                    })
            for m in CPP_MACRO_GUARD_RE.finditer(text):
                macro = m.group(1)
                line = text.count("\n", 0, m.start()) + 1
                null_and_assert_macros.append({"macro": macro, "file": rel, "line": line})
            for m in CPP_RAII_CLASS_RE.finditer(text):
                cls = m.group(1)
                if f"~{cls}" in text:
                    raii_and_closeables.append({"file": rel, "class": cls, "kind": "raii_destructor"})
            if CPP_CLEANUP_GOTO_RE.search(text):
                cleanup_goto_files.append(rel)

    memory = {
        "schema_version": 1,
        "artifact_kind": "repo_semantic_memory",
        "repo_root": repo.as_posix(),
        "scanned_file_count": len(files),
        "sanitizers_and_validators": sanitizers_and_validators[:80],
        "null_and_assert_macros": null_and_assert_macros[:60],
        "raii_and_closeables": raii_and_closeables[:60],
        "auth_components": auth_components[:60],
        "conventions": {
            "uses_goto_cleanup": len(cleanup_goto_files) > 0,
            "goto_cleanup_sample_files": cleanup_goto_files[:15],
        },
        "usage_note": "Consult these repo-specific guards and RAII helpers during Stage 2 Falsifier verification to avoid false positives; verify their actual implementation before trusting a guard.",
    }

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        out = work_dir / "01_repo_memory.json"
        out.write_text(json.dumps(memory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return memory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--work-dir", default=None, type=Path)
    parser.add_argument("--max-files", default=400, type=int)
    args = parser.parse_args()

    work_dir = args.work_dir or (args.repo / ".review_work")
    intake_path = args.intake or (work_dir / "00_intake.json")
    mem = build_repo_memory(args.repo, intake_path if intake_path.exists() else None, work_dir, args.max_files)
    print(json.dumps({
        "scanned_file_count": mem["scanned_file_count"],
        "validators_found": len(mem["sanitizers_and_validators"]),
        "macros_found": len(mem["null_and_assert_macros"]),
        "raii_found": len(mem["raii_and_closeables"]),
        "repo_memory_path": (work_dir / "01_repo_memory.json").as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
