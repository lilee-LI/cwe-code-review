#!/usr/bin/env python3
"""Deterministic Java and C/C++ hot-path performance static probes for ordinary MR reviews."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
from typing import Any

from build_context_slice import _strip_comments_and_strings, extract_function_spans
from ordinary_review_paths import EXT, is_test
from review_tree import source_root

LOOP_HEAD_RE = re.compile(r"\b(?:for|while)\s*\(|\.forEach\s*\(")
JAVA_COMPUTE_RE = re.compile(r"\b(?P<recv>[A-Za-z_$][\w$.]*)\s*\.\s*(?P<op>computeIfAbsent|compute|merge)\s*\(")
JAVA_LOOP_ALLOC_RE = re.compile(
    r"(?:\b(?:Pattern\.compile|new\s+SimpleDateFormat|new\s+ObjectMapper|new\s+Gson|String\.format)\s*\(|\.(?:replaceAll|matches)\s*\(\s*[^)\s])"
)
CPP_LOCK_RE = re.compile(r"\b(?:std::(?:lock_guard|unique_lock|scoped_lock)|pthread_mutex_lock)\b|(?<!\w)\.lock\s*\(")
CPP_REGEX_LOOP_RE = re.compile(r"\bstd::(?:w?regex)\b")
CPP_SORT_LOOP_RE = re.compile(r"\bstd::(?:stable_)?sort\s*\(")
CPP_PUSH_LOOP_RE = re.compile(r"\b(?P<var>[A-Za-z_]\w*)\.(?:push_back|emplace_back)\s*\(")
CPP_MAP_LOOKUP_RE = re.compile(r"\b(?P<var>[A-Za-z_]\w*)\.(?P<op>find|count|contains)\s*\(\s*(?P<key>[^);,]+)\s*\)")


def _loop_line_mask(clean_lines: list[str]) -> list[bool]:
    """Return 1-based mask marking lines inside loop or forEach bodies."""
    mask = [False] * (len(clean_lines) + 1)
    brace_depth = 0
    loop_depths: list[int] = []
    in_header = False
    header_parens = 0
    pending_unbraced = False

    for idx, line in enumerate(clean_lines, start=1):
        was_in_loop = bool(loop_depths) or pending_unbraced
        line_marked = was_in_loop

        if not in_header and not pending_unbraced:
            m = LOOP_HEAD_RE.search(line)
            if m:
                start_pos = line.find("(", m.start())
                in_header = True
                header_parens = 0
                pos = start_pos
            else:
                pos = 0
        else:
            pos = 0

        if in_header:
            for j in range(pos, len(line)):
                ch = line[j]
                if ch == "(":
                    header_parens += 1
                elif ch == ")":
                    header_parens -= 1
                    if header_parens == 0:
                        in_header = False
                        rest = line[j + 1 :]
                        if "{" in rest:
                            # Process braces for the rest of the line below, starting from current depth.
                            line_marked = True
                        elif ";" in rest:
                            line_marked = True
                        elif rest.strip():
                            line_marked = True
                            pending_unbraced = False
                        else:
                            pending_unbraced = True
                        pos = j + 1
                        break
            else:
                pos = len(line)

        if pending_unbraced and line.strip() and not in_header:
            line_marked = True

        # Track braces on the current line (outside incomplete loop header).
        scan_from = pos if not in_header else len(line)
        for ch in line[scan_from:]:
            if ch == "{":
                brace_depth += 1
                if pending_unbraced or (LOOP_HEAD_RE.search(line[:scan_from]) and not in_header):
                    loop_depths.append(brace_depth)
                    pending_unbraced = False
                    line_marked = True
            elif ch == "}":
                while loop_depths and loop_depths[-1] >= brace_depth:
                    loop_depths.pop()
                brace_depth = max(0, brace_depth - 1)
            elif ch == ";" and pending_unbraced:
                pending_unbraced = False

        # Re-check loop head starting on a line that already opened '{' via pos=start_pos.
        if LOOP_HEAD_RE.search(line) and "{" in line and not loop_depths and not in_header:
            # Handle rare single-line case like `if (x) for (...) { work(); }` cleanly already covered above.
            pass

        mask[idx] = line_marked
    return mask


def _enclosing_span(line_no: int, spans: list[dict[str, Any]]) -> dict[str, Any] | None:
    covering = [sp for sp in spans if sp["start_line"] <= line_no <= sp["end_line"]]
    if not covering:
        return None
    return min(covering, key=lambda sp: (sp["end_line"] - sp["start_line"], sp["start_line"]))


def _scope_lines(entry: dict[str, Any]) -> tuple[set[int], set[int]]:
    changed = {int(n) for n in entry.get("changed_lines", []) if isinstance(n, int) and n > 0}
    for rng in entry.get("added_ranges", []):
        if isinstance(rng, dict) and isinstance(rng.get("start"), int) and isinstance(rng.get("end"), int):
            changed.update(range(rng["start"], rng["end"] + 1))
    diff_lines = set(changed)
    for hunk in entry.get("deleted_hunks", []):
        if isinstance(hunk, dict) and isinstance(hunk.get("new_anchor_line"), int) and hunk["new_anchor_line"] > 0:
            diff_lines.add(hunk["new_anchor_line"])
    return changed, diff_lines


def _probe(
    *,
    rule_id: str,
    category: str,
    detail: str,
    rel_path: str,
    line_no: int,
    symbol: str,
    in_diff_lines: bool,
    message: str,
    code_line: str,
) -> dict[str, Any]:
    return {
        "source": "ordinary_perf_probes",
        "rule_id": rule_id,
        "category": category,
        "detail": detail,
        "file": rel_path,
        "line": line_no,
        "symbol": symbol,
        "in_diff_lines": in_diff_lines,
        "message": message,
        "code_line": code_line.strip()[:180],
    }


def scan_file_perf_probes(
    lines: list[str],
    language: str,
    rel_path: str,
    changed_lines: set[int],
    diff_lines: set[int],
) -> list[dict[str, Any]]:
    """Scan one changed production source file for deterministic performance hot-path leads."""
    if not lines or not diff_lines:
        return []
    lang_norm = "java" if language == "java" else "cpp"
    text = "\n".join(lines)
    clean_lines = _strip_comments_and_strings(text).splitlines()
    if len(clean_lines) < len(lines):
        clean_lines.extend([""] * (len(lines) - len(clean_lines)))
    spans = extract_function_spans(text, lang_norm)
    in_loop = _loop_line_mask(clean_lines)

    touched_spans = [
        sp for sp in spans if any(sp["start_line"] <= ln <= sp["end_line"] for ln in diff_lines)
    ]

    def in_scope(ln: int) -> bool:
        if any(sp["start_line"] <= ln <= sp["end_line"] for sp in touched_spans):
            return True
        return any(abs(ln - d) <= 5 for d in diff_lines)

    def span_bounds(ln: int) -> tuple[int, int, str]:
        sp = _enclosing_span(ln, spans)
        if sp is None:
            return 1, len(clean_lines), "<file scope>"
        return sp["start_line"], sp["end_line"], sp["name"]

    hits: list[dict[str, Any]] = []
    if lang_norm == "java":
        sync_methods: dict[str, tuple[dict[str, Any], int]] = {}
        for sp in spans:
            sig_end = min(sp["end_line"], sp["start_line"] + 2)
            for ln in range(sp["start_line"], sig_end + 1):
                c_line = clean_lines[ln - 1]
                if re.search(r"\bsynchronized\b", c_line) and not re.search(r"\bsynchronized\s*\(", c_line):
                    sync_methods[sp["name"]] = (sp, ln)
                    break

        emitted_sync_lines: set[int] = set()
        for name, (sp, sig_ln) in sync_methods.items():
            if not in_scope(sig_ln) and sp not in touched_spans:
                continue
            body = "\n".join(clean_lines[sp["start_line"] - 1 : sp["end_line"]])
            calls_sync_helper = any(
                other != name and re.search(rf"\b{re.escape(other)}\s*\(", body)
                for other in sync_methods
            )
            has_inner_block = bool(re.search(r"\bsynchronized\s*\(", body))
            has_read_lookup = bool(re.search(r"\.(?:get|containsKey)\s*\(", body))
            if has_inner_block or calls_sync_helper:
                detail = "nested_or_redundant_synchronized"
            elif has_read_lookup:
                detail = "synchronized_on_read_or_cache"
            else:
                detail = "synchronized_on_changed_path"
            emitted_sync_lines.add(sig_ln)
            hits.append(
                _probe(
                    rule_id="JAVA_HOT_SYNCHRONIZED",
                    category="lock_contention",
                    detail=detail,
                    rel_path=rel_path,
                    line_no=sig_ln,
                    symbol=name,
                    in_diff_lines=sig_ln in changed_lines,
                    message=(
                        f"Synchronized method `{name}` ({detail}); verify whether monitor acquisition "
                        "occurs redundantly or on a hot read/cache-hit path vs normal control."
                    ),
                    code_line=lines[sig_ln - 1],
                )
            )

        for idx, c_line in enumerate(clean_lines, start=1):
            if not c_line.strip() or not in_scope(idx):
                continue
            f_start, f_end, sym = span_bounds(idx)
            if idx not in emitted_sync_lines and re.search(r"\bsynchronized\s*\(", c_line):
                outer_sync_method = sym in sync_methods
                win = "\n".join(clean_lines[idx - 1 : min(f_end, idx + 8)])
                detail = (
                    "nested_or_redundant_synchronized"
                    if outer_sync_method
                    else ("synchronized_on_read_or_cache" if re.search(r"\.(?:get|containsKey)\s*\(", win) else "synchronized_on_changed_path")
                )
                emitted_sync_lines.add(idx)
                hits.append(
                    _probe(
                        rule_id="JAVA_HOT_SYNCHRONIZED",
                        category="lock_contention",
                        detail=detail,
                        rel_path=rel_path,
                        line_no=idx,
                        symbol=sym,
                        in_diff_lines=idx in changed_lines,
                        message=(
                            f"Synchronized block in `{sym}` ({detail}); verify contention on hot read/cache-hit "
                            "paths or nested monitor acquisition vs normal control."
                        ),
                        code_line=lines[idx - 1],
                    )
                )

            cm = JAVA_COMPUTE_RE.search(c_line)
            if cm:
                recv = cm.group("recv")
                op = cm.group("op")
                recv_leaf = recv.split(".")[-1]
                prev_win = "\n".join(clean_lines[max(f_start - 1, idx - 9) : idx])
                if not re.search(rf"\b{re.escape(recv_leaf)}\s*\.\s*get\s*\(", prev_win):
                    hits.append(
                        _probe(
                            rule_id="JAVA_CONCURRENT_MAP_COMPUTE_HOT",
                            category="concurrent_map_contention",
                            detail=f"{op}_without_fast_get",
                            rel_path=rel_path,
                            line_no=idx,
                            symbol=sym,
                            in_diff_lines=idx in changed_lines,
                            message=(
                                f"`{recv}.{op}(...)` called without a preceding fast-path `{recv_leaf}.get(...)`; "
                                "on Java 8 ConcurrentHashMap hits or hot reads this acquires bin locks/allocates lambdas. "
                                "Verify map type, call frequency, and target JDK."
                            ),
                            code_line=lines[idx - 1],
                        )
                    )

            if in_loop[idx] and JAVA_LOOP_ALLOC_RE.search(c_line):
                hits.append(
                    _probe(
                        rule_id="JAVA_LOOP_INVARIANT_ALLOC_OR_COMPILE",
                        category="loop_allocation",
                        detail="alloc_or_regex_compile_in_loop",
                        rel_path=rel_path,
                        line_no=idx,
                        symbol=sym,
                        in_diff_lines=idx in changed_lines,
                        message=(
                            f"Regex compilation or heavy formatter allocation inside loop in `{sym}`; "
                            "verify whether inputs are loop-invariant and hoistable."
                        ),
                        code_line=lines[idx - 1],
                    )
                )
    else:
        lock_lines_by_span: dict[tuple[int, int, str], list[int]] = defaultdict(list)
        for idx, c_line in enumerate(clean_lines, start=1):
            if c_line.strip() and CPP_LOCK_RE.search(c_line):
                lock_lines_by_span[span_bounds(idx)].append(idx)

        for idx, c_line in enumerate(clean_lines, start=1):
            if not c_line.strip() or not in_scope(idx):
                continue
            f_start, f_end, sym = span_bounds(idx)
            if CPP_LOCK_RE.search(c_line):
                fn_locks = lock_lines_by_span[(f_start, f_end, sym)]
                if in_loop[idx]:
                    detail = "lock_inside_loop"
                elif len(fn_locks) >= 2:
                    detail = "multiple_locks_in_function"
                else:
                    detail = ""
                if detail:
                    hits.append(
                        _probe(
                            rule_id="CPP_LOCK_IN_LOOP_OR_NESTED",
                            category="lock_contention",
                            detail=detail,
                            rel_path=rel_path,
                            line_no=idx,
                            symbol=sym,
                            in_diff_lines=idx in changed_lines,
                            message=(
                                f"Mutex lock acquisition in `{sym}` ({detail}); verify lock scope, contention, "
                                "and whether acquisition can be hoisted or narrowed."
                            ),
                            code_line=lines[idx - 1],
                        )
                    )

            if in_loop[idx]:
                loop_detail = ""
                if CPP_REGEX_LOOP_RE.search(c_line):
                    loop_detail = "regex_in_loop"
                elif CPP_SORT_LOOP_RE.search(c_line):
                    loop_detail = "sort_in_loop"
                else:
                    pm = CPP_PUSH_LOOP_RE.search(c_line)
                    if pm:
                        var = pm.group("var")
                        fn_body = "\n".join(clean_lines[f_start - 1 : f_end])
                        is_local_seq = bool(re.search(rf"\b(?:std::)?(?:vector|string)\b[^;]*\b{re.escape(var)}\b", fn_body))
                        has_reserve = bool(re.search(rf"\b{re.escape(var)}\.reserve\s*\(", fn_body))
                        if is_local_seq and not has_reserve:
                            loop_detail = "unreserved_push_in_loop"
                if loop_detail:
                    hits.append(
                        _probe(
                            rule_id="CPP_LOOP_REALLOC_OR_COPY",
                            category="loop_allocation",
                            detail=loop_detail,
                            rel_path=rel_path,
                            line_no=idx,
                            symbol=sym,
                            in_diff_lines=idx in changed_lines,
                            message=(
                                f"Loop allocation/reallocation or repeated sort ({loop_detail}) in `{sym}`; "
                                "verify whether capacity reservation or hoisting applies without altering semantics."
                            ),
                            code_line=lines[idx - 1],
                        )
                    )

            mm = CPP_MAP_LOOKUP_RE.search(c_line)
            if mm:
                var = mm.group("var")
                norm_key = " ".join(mm.group("key").split())
                fwd_norm = re.sub(r"\s+", " ", "\n".join(clean_lines[idx - 1 : min(f_end, idx + 8)]))
                re_lookup = re.search(
                    rf"\b{re.escape(var)}\s*(?:\[\s*{re.escape(norm_key)}\s*\]|\.at\s*\(\s*{re.escape(norm_key)}\s*\)|\.(?:insert|emplace)\s*\()",
                    fwd_norm,
                )
                if re_lookup and "emplace_hint" not in fwd_norm:
                    hits.append(
                        _probe(
                            rule_id="CPP_ORDERED_MAP_DOUBLE_LOOKUP",
                            category="ordered_container_lookup",
                            detail="double_container_lookup",
                            rel_path=rel_path,
                            line_no=idx,
                            symbol=sym,
                            in_diff_lines=idx in changed_lines,
                            message=(
                                f"Container `{var}` queried with `.{mm.group('op')}({norm_key})` followed by a second lookup/insert "
                                "instead of reusing iterator/`try_emplace`/`emplace_hint`; verify hot-path lookup frequency."
                            ),
                            code_line=lines[idx - 1],
                        )
                    )
    return hits


def scan_repo(repo: Path, intake: dict[str, Any], work_dir: Path | None = None) -> dict[str, Any]:
    """Scan changed production Java/C/C++ files in intake and optionally write ordinary_discovery/perf_probes.json."""
    tree = source_root(Path(repo), intake)
    probes: list[dict[str, Any]] = []
    for entry in intake.get("target_files", []):
        rel = str(entry.get("path", ""))
        if not rel or entry.get("deleted") or Path(rel).suffix.lower() not in EXT or is_test(rel):
            continue
        lang = entry.get("language") or ("java" if rel.endswith(".java") else "cpp")
        src = (tree / rel).resolve()
        if Path(rel).is_absolute() or not src.is_relative_to(tree) or not src.is_file():
            continue
        raw = src.read_bytes()
        if b"\0" in raw:
            continue
        changed_lines, diff_lines = _scope_lines(entry)
        lines = raw.decode("utf-8", errors="replace").splitlines()
        probes.extend(scan_file_perf_probes(lines, lang, rel, changed_lines, diff_lines))

    report = {
        "schema_version": 1,
        "artifact_kind": "ordinary_perf_probes",
        "head": intake.get("head_commit"),
        "probe_count": len(probes),
        "by_category": dict(Counter(p["category"] for p in probes)),
        "probes": probes,
        "scope": (
            "Deterministic static performance hot-path leads on changed production Java/C/C++ files. "
            "Leads are not confirmed findings; verify hot-path frequency, runtime version, and normal controls."
        ),
    }
    if work_dir is not None:
        out = Path(work_dir) / "ordinary_discovery" / "perf_probes.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    args = parser.parse_args()

    intake_path = args.intake or (args.work_dir / "00_intake.json")
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    report = scan_repo(args.repo, intake, args.work_dir)
    print(
        json.dumps(
            {
                "probe_count": report["probe_count"],
                "by_category": report["by_category"],
                "probes_path": (args.work_dir / "ordinary_discovery" / "perf_probes.json").as_posix(),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
