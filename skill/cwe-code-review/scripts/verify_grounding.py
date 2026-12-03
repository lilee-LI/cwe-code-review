#!/usr/bin/env python3
"""Deterministic Grounding, Unified-Diff In-Memory Verification, and Comment Quality Linter."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CATALOG_PATH = SCRIPT_DIR.parent / "configs" / "cwe_catalog.json"
DEFAULT_RULES_PATH = SCRIPT_DIR.parent / "configs" / "hazard_rules.json"

import sys
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from static_prefilter import scan_lines_with_rules  # noqa: E402

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")
VAGUE_PATTERNS = [
    re.compile(r"可能存在.{0,10}(风险|问题|漏洞)[。.]?$"),
    re.compile(r"^建议加强(校验|检查|防护)[。.]?$"),
]
LANG_EXTENSIONS = {".java": "java", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp"}


def _detect_lang(rel_path: str) -> str:
    return LANG_EXTENSIONS.get(Path(rel_path).suffix.lower(), "unknown")


def _brace_paren_balance(text: str) -> tuple[int, int]:
    """Count net {} and () balance ignoring comments and strings."""
    braces = 0
    parens = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n - 1 and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                c = text[i]
                i += 1
                if c == q:
                    break
            continue
        if ch == "{":
            braces += 1
        elif ch == "}":
            braces -= 1
        elif ch == "(":
            parens += 1
        elif ch == ")":
            parens -= 1
        i += 1
    return braces, parens


def apply_unified_diff_in_memory(orig_lines: list[str], diff_text: str) -> tuple[bool, list[str], list[int], str]:
    """Apply unified diff hunks cleanly in memory without touching disk."""
    if not diff_text or not diff_text.strip():
        return False, orig_lines, [], "empty patch_diff"

    diff_lines = diff_text.replace("\r\n", "\n").splitlines()
    hunks: list[tuple[int, int, list[str]]] = []
    cur_old_start = 0
    cur_old_count = 0
    cur_body: list[str] = []
    in_hunk = False

    for line in diff_lines:
        if line.startswith(("diff --git ", "index ", "--- ", "+++ ")):
            continue
        m = HUNK_RE.match(line)
        if m:
            if in_hunk:
                hunks.append((cur_old_start, cur_old_count, cur_body))
            cur_old_start = int(m.group(1))
            cur_old_count = int(m.group(2) or "1")
            cur_body = []
            in_hunk = True
            continue
        if in_hunk:
            if line.startswith((" ", "+", "-")):
                cur_body.append(line)
            elif line.startswith("\\ No newline"):
                continue
    if in_hunk:
        hunks.append((cur_old_start, cur_old_count, cur_body))

    if not hunks:
        return False, orig_lines, [], "no valid @@ hunk headers found in patch_diff"

    result: list[str] = []
    touched_orig_lines: list[int] = []
    cursor = 0  # 0-based index into orig_lines

    for old_start, _old_count, body in hunks:
        target_idx = max(0, old_start - 1)
        if target_idx < cursor:
            return False, orig_lines, [], f"overlapping hunk at line {old_start}"
        if target_idx > len(orig_lines):
            return False, orig_lines, [], f"hunk start line {old_start} exceeds file length {len(orig_lines)}"
        result.extend(orig_lines[cursor:target_idx])
        idx = target_idx
        for hline in body:
            op = hline[0]
            content = hline[1:]
            if op == " ":
                if idx >= len(orig_lines) or orig_lines[idx] != content:
                    actual = orig_lines[idx] if idx < len(orig_lines) else "<EOF>"
                    return False, orig_lines, [], f"context mismatch at line {idx + 1}: expected {content!r}, got {actual!r}"
                result.append(orig_lines[idx])
                idx += 1
            elif op == "-":
                if idx >= len(orig_lines) or orig_lines[idx] != content:
                    actual = orig_lines[idx] if idx < len(orig_lines) else "<EOF>"
                    return False, orig_lines, [], f"deletion mismatch at line {idx + 1}: expected {content!r}, got {actual!r}"
                touched_orig_lines.append(idx + 1)
                idx += 1
            elif op == "+":
                touched_orig_lines.append(max(1, idx))
                result.append(content)
        cursor = idx

    result.extend(orig_lines[cursor:])
    return True, result, sorted(set(touched_orig_lines)), "ok"


def verify_candidate(
    cand: dict[str, Any],
    repo: Path,
    cwe_by_id: dict[str, dict[str, Any]],
    rules: list[dict[str, Any]],
    intake: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cid = cand.get("candidate_id", "UNKNOWN")
    errors: list[str] = []
    warnings: list[str] = []

    loc = cand.get("root_cause_location") or {}
    rel_file = Path(str(loc.get("file", ""))).as_posix().lstrip("./")
    start_line = loc.get("start_line")
    end_line = loc.get("end_line", start_line)
    file_path = (repo / rel_file).resolve() if rel_file else None

    file_lines: list[str] = []
    lang = "unknown"
    if not rel_file or not file_path or not file_path.is_file():
        errors.append(f"source file not found: {rel_file!r}")
    else:
        lang = _detect_lang(rel_file)
        file_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not isinstance(start_line, int) or start_line < 1 or start_line > len(file_lines):
            errors.append(f"root_cause_location.start_line {start_line!r} out of range 1..{len(file_lines)}")
        if not isinstance(end_line, int) or end_line < (start_line or 1) or end_line > len(file_lines):
            errors.append(f"root_cause_location.end_line {end_line!r} out of range")
        snippet = loc.get("code_snippet", "")
        if snippet and isinstance(start_line, int) and 1 <= start_line <= len(file_lines):
            win_s = max(0, start_line - 3)
            win_e = min(len(file_lines), (end_line or start_line) + 3)
            actual_norm = " ".join(" ".join(file_lines[win_s:win_e]).split())
            snip_norm = " ".join(snippet.split())
            if snip_norm and snip_norm[:40] not in actual_norm:
                warnings.append("code_snippet did not closely match lines around root_cause_location")

    # 2. CWE validity & language check
    primary_cwe = str(cand.get("primary_cwe", "")).strip().upper()
    if not primary_cwe or primary_cwe not in cwe_by_id:
        errors.append(f"invalid or unknown primary_cwe: {primary_cwe!r}")
    elif lang != "unknown":
        allowed = set(cwe_by_id[primary_cwe].get("languages", []))
        lang_aliases = {lang, "c"} if lang == "cpp" else {lang}
        if not (allowed & lang_aliases):
            errors.append(f"CWE {primary_cwe} is not applicable to language {lang}")

    # 3. MR attribution check
    mr_relation = cand.get("mr_relation", "")
    if intake and intake.get("mode") == "mr" and file_lines:
        mr_files = {f["path"]: f for f in intake.get("target_files", [])}
        if rel_file not in mr_files:
            if mr_relation != "PRE_EXISTING_UNRELATED":
                warnings.append(f"file {rel_file} is not in MR diff target_files")
        else:
            changed = set(mr_files[rel_file].get("changed_lines", []))
            for dh in mr_files[rel_file].get("deleted_hunks", []):
                changed.add(dh["new_anchor_line"])
            sink_loc = cand.get("sink_location") or {}
            sink_s = sink_loc.get("start_line")
            near_diff = any(
                abs(ln - cl) <= 15
                for ln in ([start_line] if isinstance(start_line, int) else []) + ([sink_s] if isinstance(sink_s, int) else [])
                for cl in changed
            )
            if not near_diff and mr_relation in {"INTRODUCED_BY_DIFF", "INCOMPLETE_FIX_IN_DIFF"}:
                warnings.append("MR finding anchor is >15 lines away from changed diff hunks")

    # 4. In-memory unified diff verification
    solution = cand.get("solution") or {}
    patch_diff = solution.get("patch_diff", "")
    patch_status = "NO_PATCH"
    patch_hazards_cleared: bool | None = None
    if patch_diff and file_lines:
        orig_text = "\n".join(file_lines)
        ok, patched_lines, touched_lines, msg = apply_unified_diff_in_memory(file_lines, patch_diff)
        if not ok:
            patch_status = "APPLY_FAILED"
            errors.append(f"patch_diff failed to apply cleanly: {msg}")
        else:
            b0, p0 = _brace_paren_balance(orig_text)
            b1, p1 = _brace_paren_balance("\n".join(patched_lines))
            if b0 != b1 or p0 != p1:
                patch_status = "SYNTAX_UNBALANCED"
                errors.append(f"patch breaks brace/paren balance: braces {b0}->{b1}, parens {p0}->{p1}")
            else:
                patch_status = "APPLIED_CLEAN"
                # Check alignment with root_cause_location
                if isinstance(start_line, int) and touched_lines:
                    if not any(abs(tl - start_line) <= 12 for tl in touched_lines):
                        warnings.append(f"patch touches lines {touched_lines} which are far from root_cause_location {start_line}")
                # Rescan hazards before vs after patch around touched lines (scoped to relevant CWEs)
                relevant_cwes = {primary_cwe} | {
                    str(x).upper() for x in (cand.get("related_cwe_chain") or [])
                }
                if primary_cwe in cwe_by_id and cwe_by_id[primary_cwe].get("parent_cwe"):
                    relevant_cwes.add(str(cwe_by_id[primary_cwe]["parent_cwe"]).upper())
                before_hits = [
                    h for h in scan_lines_with_rules(file_lines, lang, rules, rel_file)
                    if not h.get("cwe_hints") or (set(h.get("cwe_hints", [])) & relevant_cwes)
                ]
                after_hits = [
                    h for h in scan_lines_with_rules(patched_lines, lang, rules, rel_file)
                    if not h.get("cwe_hints") or (set(h.get("cwe_hints", [])) & relevant_cwes)
                ]
                before_near = [h for h in before_hits if isinstance(start_line, int) and abs(h["line"] - start_line) <= 8]
                after_near = [h for h in after_hits if isinstance(start_line, int) and abs(h["line"] - start_line) <= 12]
                anchor_before = [
                    h for h in before_hits
                    if isinstance(start_line, int) and start_line <= h["line"] <= (end_line or start_line)
                ]
                if anchor_before:
                    anchor_rules = {h.get("rule_id") for h in anchor_before}
                    before_scope = [h for h in before_near if h.get("rule_id") in anchor_rules]
                    after_scope = [h for h in after_near if h.get("rule_id") in anchor_rules]
                else:
                    before_scope = before_near
                    after_scope = after_near
                if before_scope and len(after_scope) < len(before_scope):
                    patch_hazards_cleared = True
                elif before_scope and len(after_scope) >= len(before_scope):
                    added_lines = [
                        ln[1:] for ln in patch_diff.splitlines()
                        if ln.startswith("+") and not ln.startswith("+++")
                    ]
                    added_blob = "\n".join(added_lines)
                    added_bounds_guard = any(
                        re.search(r"\bif\s*\([^)]*(?:>=?|<=?|sizeof\s*\(|!=|==\s*NULL)", ln)
                        for ln in added_lines
                    )
                    copy_rules = {"CPP_MEMCPY_SIZE_RISK", "CPP_STRNCPY_STRNCAT", "CPP_SPRINTF_SNPRINTF"}
                    added_path_guard = (
                        bool(re.search(r"strchr\s*\([^)]*['\"]/['\"]|strstr\s*\([^)]*\"\.\.\"|strcmp\s*\([^)]*\"\.\.\"|getCanonicalPath|normalize\s*\(\)|startsWith\s*\(|realpath\s*\(", added_blob))
                        and bool(re.search(r"\b(?:return|throw|continue|goto)\b", added_blob))
                    )
                    path_rules = {"C_PATH_CONCAT_HELPER", "JAVA_PATH_FILE_JOIN", "JAVA_ZIP_ENTRY_NAME"}
                    if (
                        (added_bounds_guard and all(h.get("rule_id") in copy_rules for h in after_scope))
                        or (added_path_guard and all(h.get("rule_id") in path_rules for h in after_scope))
                    ):
                        patch_hazards_cleared = True
                    else:
                        patch_hazards_cleared = False
                        warnings.append("static hazard rule still fires near patched lines after applying patch")
                else:
                    patch_hazards_cleared = True
    elif not patch_diff:
        warnings.append("missing unified patch_diff")

    # 5. Comment completeness linter
    reason = cand.get("reason") or {}
    mechanism = str(reason.get("mechanism", "")).strip()
    trigger = str(reason.get("trigger_example", "")).strip()
    impact = str(reason.get("impact", "")).strip()
    fix_guidance = str(solution.get("fix_guidance", "")).strip()

    if len(mechanism) < 25:
        errors.append("reason.mechanism is too short (<25 chars)")
    if any(p.search(mechanism) for p in VAGUE_PATTERNS):
        errors.append("reason.mechanism uses vague boilerplate")
    if not trigger:
        warnings.append("reason.trigger_example is missing")
    if not impact:
        warnings.append("reason.impact is missing")
    if len(fix_guidance) < 15:
        errors.append("solution.fix_guidance is missing or too short")

    if file_lines and isinstance(start_line, int) and 1 <= start_line <= len(file_lines):
        win_s = max(0, start_line - 5)
        win_e = min(len(file_lines), (end_line or start_line) + 5)
        target_idents = set(IDENT_RE.findall("\n".join(file_lines[win_s:win_e])))
        sym = str(loc.get("symbol", ""))
        if sym:
            target_idents.add(sym)
        if target_idents and not (target_idents & set(IDENT_RE.findall(mechanism))):
            warnings.append("reason.mechanism does not mention any concrete symbol/identifier from target code")

    return {
        "candidate_id": cid,
        "grounding_passed": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "patch_status": patch_status,
        "patch_hazards_cleared": patch_hazards_cleared,
    }


def verify_all(
    repo: Path,
    candidates_doc: dict[str, Any],
    intake: dict[str, Any] | None = None,
    catalog_path: Path = DEFAULT_CATALOG_PATH,
    rules_path: Path = DEFAULT_RULES_PATH,
    output_path: Path | None = None,
) -> dict[str, Any]:
    repo = repo.resolve()
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}
    rules = json.loads(rules_path.read_text(encoding="utf-8")).get("rules", [])

    candidates = candidates_doc.get("candidates", [])
    results = [verify_candidate(c, repo, cwe_by_id, rules, intake) for c in candidates]
    report = {
        "schema_version": 1,
        "artifact_kind": "grounding_verification_report",
        "total_candidates": len(results),
        "passed_count": sum(1 for r in results if r["grounding_passed"]),
        "failed_count": sum(1 for r in results if not r["grounding_passed"]),
        "results": results,
    }
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path, help="Candidates JSON file")
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    parser.add_argument("--rules", default=DEFAULT_RULES_PATH, type=Path)
    parser.add_argument("--output", default=None, type=Path)
    args = parser.parse_args()

    cands = json.loads(args.input.read_text(encoding="utf-8"))
    intake = json.loads(args.intake.read_text(encoding="utf-8")) if args.intake and args.intake.is_file() else None
    out = args.output or (args.input.parent / "05_grounding_report.json")
    report = verify_all(args.repo, cands, intake, args.catalog, args.rules, out)
    print(json.dumps({
        "total_candidates": report["total_candidates"],
        "passed_count": report["passed_count"],
        "failed_count": report["failed_count"],
        "report_path": out.as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
