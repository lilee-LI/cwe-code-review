#!/usr/bin/env python3
"""Stage 0C: Build numbered-line context slices, MR Diff Impact Cones, and Stock risk slices."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from java_call_evidence import JavaCallIndex
from review_tree import source_root

CONTROL_KEYWORDS = {
    "if", "else", "for", "while", "switch", "catch", "synchronized", "try", "finally",
    "do", "return", "sizeof", "alignof", "decltype", "static_assert", "typeof",
}

RISK_KEYWORDS_RE = re.compile(
    r"\b(?:strcpy|strcat|sprintf|snprintf|vsnprintf|scanf|fscanf|sscanf|strtol|strtoul|atoi|"
    r"strncmp|memcmp|strchr|strstr|strpbrk|memchr|reinterpret_cast|static_cast|"
    r"memcpy|memmove|malloc|calloc|realloc|free|delete|system|popen|exec|Runtime|ProcessBuilder|Process|"
    r"ArgumentListBuilder|launchCommand|fork|pthread_create|accept|socket|"
    r"ObjectInputStream|readObject|Yaml|DocumentBuilder|SAXParser|SAX|Document|XPath|DirContext|"
    r"MessageDigest|Cipher|Random|setSecure|strcmp|password|executeQuery|createQuery|Statement|"
    r"openConnection|RestTemplate|HttpClient|ZipEntry|ZipInputStream|ZipFile|FileHeader|"
    r"FileInputStream|FileOutputStream|Files\.|new\s+File|Paths\.get|"
    r"@RequestMapping|@GetMapping|@PostMapping|@DeleteMapping|ConstraintViolation|ScriptEngine|"
    r"pthread_mutex|synchronized|volatile|access|stat|printf|parseExpression)\b"
)

CALL_EXPR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
CONFIG_REF_RE = re.compile(r"\"([A-Za-z0-9_./-]+\.(?:properties|yml|yaml|xml|conf|ini))\"")

COMMON_STDLIB_CALLEES = {
    "println", "print", "format", "equals", "toString", "valueOf", "length", "size",
    "get", "set", "add", "put", "remove", "append", "contains", "startsWith", "endsWith",
    "substring", "trim", "split", "isEmpty", "hashCode", "getClass", "getName", "getMessage",
    "flush", "exists", "normalize", "resolve", "toPath", "toFile", "toAbsolutePath",
    "matcher", "matches", "find", "group", "printf", "fprintf", "snprintf", "sprintf",
    "memcpy", "memmove", "memset", "malloc", "calloc", "realloc", "free", "strlen",
    "strcmp", "strncmp", "strchr", "strstr", "strcpy", "strncpy", "open", "close",
    "read", "write", "stat", "lstat", "sizeof", "assert",
}
IGNORED_WALK_DIRS = {".git", ".review_work", "node_modules", "target", "build", "out", "dist", "__pycache__"}


def _collect_referenced_configs(repo: Path, slice_text: str, max_lines: int = 60) -> list[str]:
    """Attach referenced repository config files (.properties/.yml/.xml) so config-driven CWEs are visible."""
    refs = sorted(set(CONFIG_REF_RE.findall(slice_text)))
    if not refs:
        return []
    attached: list[str] = []
    seen_paths: set[str] = set()
    for ref in refs[:4]:
        name = Path(ref).name
        for match in sorted(repo.rglob(name)):
            if any(part.startswith(".") for part in match.relative_to(repo).parts):
                continue
            rel = match.relative_to(repo).as_posix()
            if rel in seen_paths or not match.is_file():
                continue
            seen_paths.add(rel)
            cfg_lines = match.read_text(encoding="utf-8", errors="replace").splitlines()[:max_lines]
            attached.append(f"--- Referenced Config: {rel} ---\n" + format_numbered_lines(cfg_lines, 1, len(cfg_lines)))
            break
    return attached


def format_numbered_lines(lines: list[str], start_line: int, end_line: int) -> str:
    """Render 1-based inclusive line range with zero-padded line numbers."""
    start = max(1, start_line)
    end = min(len(lines), end_line)
    width = max(4, len(str(len(lines))))
    out = []
    for idx in range(start, end + 1):
        out.append(f"{idx:0{width}d} | {lines[idx - 1]}")
    return "\n".join(out)


def _strip_comments_and_strings(text: str) -> str:
    """Replace strings, chars, and comments with spaces preserving newlines and character offsets."""
    out = list(text)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n - 1 and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n - 1:
                out[i] = " "
                out[i + 1] = " "
                i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                if text[i] == "\\":
                    if text[i] != "\n":
                        out[i] = " "
                    if i + 1 < n and text[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                c = text[i]
                if c != "\n":
                    out[i] = " "
                i += 1
                if c == quote:
                    break
            continue
        i += 1
    return "".join(out)


def _extract_fn_name_from_header(header: str) -> tuple[str, str] | None:
    """Extract (fn_name, prefix) using the parameter (...) group rather than macro prefix parens."""
    idx = header.rfind(")")
    while idx > 0:
        depth = 1
        j = idx - 1
        while j >= 0 and depth > 0:
            if header[j] == ")":
                depth += 1
            elif header[j] == "(":
                depth -= 1
            j -= 1
        if depth != 0:
            return None
        open_pos = j + 1
        prefix = header[:open_pos].strip()
        tail_toks = re.findall(r"[A-Za-z_~][A-Za-z0-9_]*", prefix)
        if not tail_toks:
            return None
        candidate = tail_toks[-1]
        # Skip trailing exception/attribute specs like noexcept(...) or throw(...)
        if candidate in {"noexcept", "throw", "__attribute__", "decltype"}:
            idx = prefix.rfind(")")
            continue
        return candidate, prefix
    return None


def extract_function_spans(text: str, language: str) -> list[dict[str, Any]]:
    """Lightweight brace-depth parser extracting function/method spans for Java & C/C++."""
    clean = _strip_comments_and_strings(text)
    lines = text.splitlines()
    n = len(clean)
    spans: list[dict[str, Any]] = []

    # Build newline offset index for fast offset -> 1-based line conversion
    nl_offsets = [0]
    for idx, ch in enumerate(clean):
        if ch == "\n":
            nl_offsets.append(idx + 1)

    def offset_to_line(pos: int) -> int:
        lo, hi = 0, len(nl_offsets) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if nl_offsets[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    # Walk braces to find candidate function bodies
    depth = 0
    stack: list[tuple[int, int]] = []  # (brace_pos, depth_before)
    i = 0
    while i < n:
        ch = clean[i]
        if ch == "{":
            target_depth = 1 if language == "java" else 0
            # In Java, methods live at depth 1 (inside top-level class) or depth 2 (inner class)
            is_candidate_depth = (depth in (1, 2)) if language == "java" else (depth in (0, 1))
            if is_candidate_depth:
                # Inspect header preceding '{' up to previous ';' or '{' or '}'
                header_start = i - 1
                while header_start >= 0 and clean[header_start] not in ";{}":
                    header_start -= 1
                header = clean[header_start + 1 : i].strip()
                if "(" in header and ")" in header:
                    # Exclude control structures, class/struct/enum/namespace declarations, lambdas
                    parsed = _extract_fn_name_from_header(header)
                    if parsed:
                        fn_name, prefix = parsed
                        if (
                            fn_name not in CONTROL_KEYWORDS
                            and not re.search(r"\b(?:class|struct|interface|enum|namespace|union|record)\b", prefix)
                            and "->" not in header[header.rfind(")") :]
                            and "=" not in prefix
                        ):
                            stack.append((i, depth))
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if stack and stack[-1][1] == depth:
                open_pos, _ = stack.pop()
                header_start = open_pos - 1
                while header_start >= 0 and clean[header_start] not in ";{}":
                    header_start -= 1
                header = clean[header_start + 1 : open_pos].strip()
                parsed = _extract_fn_name_from_header(header)
                fn_name = parsed[0] if parsed else "anonymous"
                start_line = offset_to_line(header_start + 1)
                # Skip leading blank lines
                while start_line < len(lines) and not lines[start_line - 1].strip():
                    start_line += 1
                end_line = offset_to_line(i)
                body_text = "\n".join(lines[start_line - 1 : end_line])
                risk_hits = len(RISK_KEYWORDS_RE.findall(body_text))
                if re.search(r"while\s*\([^)]*(?:\+\+|\+=|--|-=|\*\s*[A-Za-z_])", body_text):
                    risk_hits += 2
                if re.search(
                    r"\b(?:while\s*\(\s*(?:true|1)\s*\)|for\s*\(\s*;\s*;\s*\))"
                    r"|\bwhile\s*\([^)]*\)\s*\{[^}]{0,600}\b(?:read|readFully|skip|inflate|deflate|nextEntry|getNextEntry|parse|decode)\s*\(",
                    body_text,
                    flags=re.DOTALL,
                ):
                    risk_hits += 3
                spans.append(
                    {
                        "name": fn_name,
                        "start_line": start_line,
                        "end_line": end_line,
                        "line_count": end_line - start_line + 1,
                        "risk_score": risk_hits,
                    }
                )
        i += 1
    return spans


def _find_repo_callers(
    repo: Path,
    symbol: str,
    exclude_file: str,
    all_source_files: list[str],
    max_callers: int,
) -> list[dict[str, Any]]:
    if not symbol or len(symbol) < 3 or symbol in CONTROL_KEYWORDS or symbol in {"main", "get", "set", "run", "init"}:
        return []
    callers: list[dict[str, Any]] = []
    pattern = re.compile(rf"\b{re.escape(symbol)}\s*\(")

    # Try git grep first for speed on large repos
    if (repo / ".git").exists():
        try:
            res = subprocess.run(
                ["git", "-C", str(repo), "grep", "-n", "-w", symbol],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split(":", 2)
                    if len(parts) < 3:
                        continue
                    rel, ln_str, snippet = parts[0], parts[1], parts[2]
                    if not ln_str.isdigit():
                        continue
                    if Path(rel).suffix.lower() not in {".java", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}:
                        continue
                    if pattern.search(snippet):
                        if rel == exclude_file:
                            continue
                        callers.append({"file": rel, "line": int(ln_str), "snippet": snippet.strip()[:160]})
                        if len(callers) >= max_callers:
                            return callers
                return callers
        except (OSError, subprocess.SubprocessError):
            pass

    for rel in all_source_files:
        if rel == exclude_file:
            continue
        try:
            lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, line_text in enumerate(lines, start=1):
            if pattern.search(line_text):
                callers.append({"file": rel, "line": idx, "snippet": line_text.strip()[:160]})
                if len(callers) >= max_callers:
                    return callers
    return callers


def _is_test_source(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return (
        "/test/" in norm
        or norm.startswith("test/")
        or norm.endswith(("Test.java", "Tests.java", "_test.c", "_test.cpp"))
    )


def _walk_repo_sources(repo: Path, lang: str, seed_sources: list[str], max_files: int = 400) -> list[str]:
    exts = {".java"} if lang == "java" else {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}
    seen = {s for s in seed_sources if Path(s).suffix.lower() in exts}
    collected = list(seen)
    if len(collected) >= max_files:
        return collected[:max_files]
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_WALK_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if Path(fname).suffix.lower() not in exts:
                continue
            rel = (Path(dirpath) / fname).resolve().relative_to(repo).as_posix()
            if rel not in seen:
                seen.add(rel)
                collected.append(rel)
                if len(collected) >= max_files:
                    return collected
    return collected


def _collect_inline_callees(
    repo: Path,
    slice_text: str,
    exclude_file: str,
    exclude_start: int,
    exclude_end: int,
    lang: str,
    all_source_files: list[str],
    spans_cache: dict[str, tuple[list[str], list[dict[str, Any]]]],
    max_callees: int = 4,
    max_lines_per_callee: int = 45,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Resolve and format numbered implementations of same-repo helper callees referenced in a slice."""
    exts = {".java"} if lang == "java" else {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}
    candidate_syms: list[str] = []
    seen_syms: set[str] = set()
    for m in CALL_EXPR_RE.finditer(slice_text):
        sym = m.group(1)
        if (
            len(sym) < 3
            or sym in CONTROL_KEYWORDS
            or sym in COMMON_STDLIB_CALLEES
            or sym in seen_syms
        ):
            continue
        seen_syms.add(sym)
        candidate_syms.append(sym)
        if len(candidate_syms) >= 24:
            break

    if not candidate_syms:
        return [], []

    use_git_grep = (repo / ".git").exists()
    repo_sources = _walk_repo_sources(repo, lang, all_source_files)

    def get_file_spans(rel_path: str) -> tuple[list[str], list[dict[str, Any]]]:
        if rel_path in spans_cache:
            return spans_cache[rel_path]
        fpath = repo / rel_path
        if not fpath.is_file():
            spans_cache[rel_path] = ([], [])
            return [], []
        txt = fpath.read_text(encoding="utf-8", errors="replace")
        flines = txt.splitlines()
        flang = "java" if Path(rel_path).suffix.lower() == ".java" else "cpp"
        fspans = extract_function_spans(txt, flang)
        spans_cache[rel_path] = (flines, fspans)
        return flines, fspans

    blocks: list[str] = []
    meta: list[dict[str, Any]] = []
    seen_defs: set[tuple[str, int, int]] = set()

    for sym in candidate_syms:
        if len(meta) >= max_callees:
            break
        cand_files: list[str] = [exclude_file]
        if use_git_grep:
            try:
                res = subprocess.run(
                    ["git", "-C", str(repo), "grep", "-l", "-w", sym],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=8,
                )
                if res.returncode == 0:
                    for rel in res.stdout.splitlines():
                        rel = rel.strip()
                        if (
                            rel
                            and Path(rel).suffix.lower() in exts
                            and not _is_test_source(rel)
                            and rel not in cand_files
                        ):
                            cand_files.append(rel)
            except (OSError, subprocess.SubprocessError):
                pass
        else:
            sym_re = re.compile(rf"\b{re.escape(sym)}\s*\(")
            for rel in repo_sources:
                if rel in cand_files or _is_test_source(rel):
                    continue
                try:
                    txt = (repo / rel).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if sym_re.search(txt):
                    cand_files.append(rel)
                    if len(cand_files) >= 12:
                        break

        found_for_sym = False
        for rel in cand_files:
            flines, fspans = get_file_spans(rel)
            for sp in fspans:
                if sp["name"] != sym:
                    continue
                s_ln = sp["start_line"]
                e_ln = sp["end_line"]
                if rel == exclude_file and not (e_ln < exclude_start or s_ln > exclude_end):
                    continue
                key = (rel, s_ln, e_ln)
                if key in seen_defs:
                    continue
                seen_defs.add(key)
                render_end = min(e_ln, s_ln + max_lines_per_callee - 1)
                numbered = format_numbered_lines(flines, s_ln, render_end)
                if render_end < e_ln:
                    numbered += "\n# ... truncated"
                blocks.append(f"--- Inlined Callee: {rel}:{s_ln}-{e_ln} ({sym}) ---\n{numbered}")
                meta.append({"symbol": sym, "file": rel, "start_line": s_ln, "end_line": e_ln})
                found_for_sym = True
                break
            if found_for_sym:
                break

    return blocks, meta


def build_context_slices(
    repo: Path,
    intake: dict[str, Any],
    work_dir: Path,
    max_slice_lines: int = 300,
    max_callers: int = 8,
    max_stock_slices: int = 6,
) -> dict[str, Any]:
    repo = source_root(repo, intake)
    slices_dir = work_dir / "slices"
    slices_dir.mkdir(parents=True, exist_ok=True)
    mode = intake["mode"]
    all_sources = intake.get("all_source_files", [])
    java_index = None
    if any(f["language"] == "java" for f in intake.get("target_files", [])):
        java_sources = {s for s in all_sources if s.endswith(".java")}
        if not java_sources or mode == "stock":
            # Stock intake can be restricted to one file. Index filenames once so its
            # unchanged helpers can be opened on demand, without scanning every body.
            for directory, dirs, names in os.walk(repo):
                dirs[:] = [d for d in dirs if d not in IGNORED_WALK_DIRS and not d.startswith(".")]
                for name in names:
                    candidate = Path(directory, name)
                    if name.endswith(".java") and not candidate.is_symlink():
                        java_sources.add(candidate.relative_to(repo).as_posix())
        java_sources.update(f["path"] for f in intake.get("target_files", [])
                            if f["language"] == "java" and not f.get("deleted"))
        java_index = JavaCallIndex(repo, [p for p in java_sources if (repo / p).is_file() and not _is_test_source(p)])

    slices: list[dict[str, Any]] = []
    coverage_files: list[dict[str, Any]] = []
    omitted_low_risk: list[dict[str, Any]] = []
    spans_cache: dict[str, tuple[list[str], list[dict[str, Any]]]] = {}
    slice_idx = 0

    def call_context(source, path, window, lang, function_name=None):
        if lang == "java":
            blocks, meta, edges = java_index.collect(
                path, window["start_line"], window["end_line"], set(window.get("changed_lines_in_slice", [])),
                function_name, format_numbered_lines)
            return blocks, meta, {"java_call_edges": edges}
        blocks, meta = _collect_inline_callees(
            repo, source, path, window["start_line"], window["end_line"], lang, all_sources, spans_cache)
        return blocks, meta, {}

    for entry in intake.get("target_files", []):
        rel = entry["path"]
        lang = entry["language"]
        fpath = repo / rel
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        total_lines = len(lines)
        functions = extract_function_spans(text, lang)
        spans_cache[rel] = (lines, functions)
        coverage_files.append({
            "file": rel,
            "language": lang,
            "total_lines": total_lines,
            "functions_total": len(functions),
            "functions": functions,
        })

        if mode == "mr":
            changed_lines = set(entry.get("changed_lines", []))
            for dh in entry.get("deleted_hunks", []):
                changed_lines.add(dh["new_anchor_line"])

            hit_funcs = [
                fn for fn in functions
                if any(fn["start_line"] <= ln <= fn["end_line"] for ln in changed_lines)
            ]
            # Include any changed lines outside functions (imports, class fields, globals)
            covered_by_fn = set()
            for fn in hit_funcs:
                covered_by_fn.update(range(fn["start_line"], fn["end_line"] + 1))
            orphan_changed = sorted(ln for ln in changed_lines if ln not in covered_by_fn)

            target_windows: list[dict[str, Any]] = []
            for fn in hit_funcs:
                # Expand slightly before signature for annotations / comments
                s_ln = max(1, fn["start_line"] - 3)
                e_ln = min(total_lines, fn["end_line"])
                target_windows.append({
                    "kind": "mr_changed_function",
                    "symbol": fn["name"],
                    "start_line": s_ln,
                    "end_line": e_ln,
                    "changed_lines_in_slice": sorted(ln for ln in changed_lines if s_ln <= ln <= e_ln),
                })

            if orphan_changed:
                # Group nearby orphan changed lines
                grp_start = orphan_changed[0]
                grp_end = orphan_changed[0]
                for ln in orphan_changed[1:] + [None]:
                    if ln is not None and ln <= grp_end + 15:
                        grp_end = ln
                    else:
                        target_windows.append({
                            "kind": "mr_non_function_change",
                            "symbol": "<file_or_class_scope>",
                            "start_line": max(1, grp_start - 15),
                            "end_line": min(total_lines, grp_end + 15),
                            "changed_lines_in_slice": [c for c in orphan_changed if grp_start <= c <= grp_end],
                        })
                        if ln is not None:
                            grp_start = grp_end = ln

            if not target_windows and total_lines > 0:
                target_windows.append({
                    "kind": "mr_file_fallback",
                    "symbol": "<file>",
                    "start_line": 1,
                    "end_line": min(total_lines, max_slice_lines),
                    "changed_lines_in_slice": sorted(changed_lines),
                })

            for win in target_windows:
                slice_idx += 1
                slice_id = f"SLICE-{slice_idx:04d}"
                numbered = format_numbered_lines(lines, win["start_line"], win["end_line"])
                fn_code = "\n".join(lines[win["start_line"] - 1 : win["end_line"]])
                callees = sorted({
                    m.group(1) for m in CALL_EXPR_RE.finditer(fn_code)
                    if m.group(1) not in CONTROL_KEYWORDS and m.group(1) != win["symbol"]
                })[:20]
                callers = _find_repo_callers(repo, win["symbol"], rel, all_sources,
                                             max_callers * 3 if lang == "java" else max_callers)
                if lang == "java":
                    callers = java_index.callers(callers, rel, win["start_line"], win["end_line"], win["symbol"], max_callers)
                slice_file = slices_dir / f"{slice_id}.txt"
                cfg_blocks = _collect_referenced_configs(repo, fn_code)
                callee_blocks, inlined_callees, call_meta = call_context(
                    fn_code, rel, win, lang, win["symbol"] if win["kind"] == "mr_changed_function" else None)
                header_info = [
                    f"=== {slice_id} | {rel} ({lang}) | symbol={win['symbol']} | lines={win['start_line']}-{win['end_line']} ===",
                    f"MR changed lines: {win['changed_lines_in_slice']}",
                    f"Deleted hunks in file: {json.dumps(entry.get('deleted_hunks', []), ensure_ascii=False)}",
                    ("Callers matched to source declarations" if lang == "java" else "1-hop callers in repo")
                    + f": {json.dumps(callers, ensure_ascii=False)}",
                    f"Callees referenced: {callees}",
                    "",
                    numbered,
                ]
                if callee_blocks:
                    header_info.extend(["", *callee_blocks])
                if cfg_blocks:
                    header_info.extend(["", *cfg_blocks])
                slice_file.write_text("\n".join(header_info) + "\n", encoding="utf-8")
                slices.append({
                    "slice_id": slice_id,
                    "file": rel,
                    "language": lang,
                    "kind": win["kind"],
                    "symbol": win["symbol"],
                    "start_line": win["start_line"],
                    "end_line": win["end_line"],
                    "changed_lines": win["changed_lines_in_slice"],
                    "risk_score": len(RISK_KEYWORDS_RE.findall(fn_code)),
                    "callers": callers,
                    "callees": callees,
                    "inlined_callees": inlined_callees,
                    **call_meta,
                    "slice_path": slice_file.relative_to(work_dir).as_posix(),
                })
        else:
            # Stock mode: chunk along function boundaries up to max_slice_lines
            if not functions or total_lines <= max_slice_lines:
                win_list = [{"symbol": "<full_file>", "start_line": 1, "end_line": total_lines, "risk_score": len(RISK_KEYWORDS_RE.findall(text))}]
            else:
                win_list = []
                cur_start = 1
                cur_end = 0
                cur_names: list[str] = []
                cur_risk = 0
                for fn in functions:
                    fn_start = max(1, fn["start_line"] - 2)
                    fn_end = fn["end_line"]
                    if cur_names and (fn_end - cur_start + 1) > max_slice_lines:
                        win_list.append({
                            "symbol": ", ".join(cur_names),
                            "start_line": cur_start,
                            "end_line": max(cur_end, cur_start),
                            "risk_score": cur_risk,
                        })
                        cur_start = fn_start
                        cur_end = fn_end
                        cur_names = [fn["name"]]
                        cur_risk = fn["risk_score"]
                    else:
                        if not cur_names:
                            cur_start = min(cur_start, fn_start)
                        cur_end = max(cur_end, fn_end)
                        cur_names.append(fn["name"])
                        cur_risk += fn["risk_score"]
                if cur_names:
                    win_list.append({
                        "symbol": ", ".join(cur_names),
                        "start_line": cur_start,
                        "end_line": max(cur_end, total_lines if total_lines - cur_end < 30 else cur_end),
                        "risk_score": cur_risk,
                    })

            # Sort windows by risk score descending so high-risk code is reviewed first
            win_list.sort(key=lambda w: (-w["risk_score"], w["start_line"]))
            if total_lines > 800 and len(win_list) > 4:
                kept_wins: list[dict[str, Any]] = []
                for idx_win, cand_win in enumerate(win_list):
                    if idx_win < 4 or (idx_win < max_stock_slices and cand_win["risk_score"] > 0):
                        kept_wins.append(cand_win)
                    else:
                        omitted_low_risk.append({
                            "file": rel,
                            "symbol": cand_win["symbol"],
                            "start_line": cand_win["start_line"],
                            "end_line": cand_win["end_line"],
                            "risk_score": cand_win["risk_score"],
                        })
                win_list = kept_wins
            for win in win_list:
                slice_idx += 1
                slice_id = f"SLICE-{slice_idx:04d}"
                numbered = format_numbered_lines(lines, win["start_line"], win["end_line"])
                slice_file = slices_dir / f"{slice_id}.txt"
                raw_chunk = "\n".join(lines[win["start_line"] - 1 : win["end_line"]])
                cfg_blocks = _collect_referenced_configs(repo, raw_chunk)
                callee_blocks, inlined_callees, call_meta = call_context(raw_chunk, rel, win, lang)
                chunk_text = f"=== {slice_id} | {rel} ({lang}) | symbols=[{win['symbol']}] | lines={win['start_line']}-{win['end_line']} | risk={win['risk_score']} ===\n\n{numbered}\n"
                if callee_blocks:
                    chunk_text += "\n" + "\n\n".join(callee_blocks) + "\n"
                if cfg_blocks:
                    chunk_text += "\n" + "\n\n".join(cfg_blocks) + "\n"
                slice_file.write_text(chunk_text, encoding="utf-8")
                slices.append({
                    "slice_id": slice_id,
                    "file": rel,
                    "language": lang,
                    "kind": "stock_chunk",
                    "symbol": win["symbol"],
                    "start_line": win["start_line"],
                    "end_line": win["end_line"],
                    "risk_score": win["risk_score"],
                    "inlined_callees": inlined_callees,
                    **call_meta,
                    "slice_path": slice_file.relative_to(work_dir).as_posix(),
                })

    manifest_path = work_dir / "02_context_slices.json"
    # Only retire files owned by the previous manifest. Keep unrelated files intact.
    if manifest_path.is_file():
        prior = json.loads(manifest_path.read_text(encoding="utf-8"))
        active = {row["slice_path"] for row in slices}
        for row in prior.get("slices", []):
            rel = row.get("slice_path", "")
            if rel not in active and re.fullmatch(r"slices/SLICE-[0-9]+\.txt", rel):
                (work_dir / rel).unlink(missing_ok=True)
    manifest = {
        "schema_version": 1,
        "artifact_kind": "context_slices",
        "mode": mode,
        "slice_count": len(slices),
        "slices": slices,
        "omitted_low_risk_slices": omitted_low_risk,
        "coverage_manifest": coverage_files,
    }
    (work_dir / "02_context_slices.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--work-dir", default=None, type=Path)
    parser.add_argument("--max-slice-lines", default=300, type=int)
    parser.add_argument("--max-callers", default=8, type=int)
    parser.add_argument("--max-stock-slices", default=6, type=int)
    args = parser.parse_args()

    work_dir = args.work_dir or (args.repo / ".review_work")
    intake_path = args.intake or (work_dir / "00_intake.json")
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    manifest = build_context_slices(
        args.repo,
        intake,
        work_dir,
        args.max_slice_lines,
        args.max_callers,
        args.max_stock_slices,
    )
    print(json.dumps({
        "mode": manifest["mode"],
        "slice_count": manifest["slice_count"],
        "manifest_path": (work_dir / "02_context_slices.json").as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
