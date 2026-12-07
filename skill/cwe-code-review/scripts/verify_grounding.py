#!/usr/bin/env python3
"""Deterministic Grounding, Git Patch Verification, and Comment Quality Linter."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

from review_tree import source_root

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CATALOG_PATH = SCRIPT_DIR.parent / "configs" / "cwe_catalog.json"
DEFAULT_RULES_PATH = SCRIPT_DIR.parent / "configs" / "hazard_rules.json"

import sys
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from patch_check import business_edit_diff, candidate_digest, source_path, verify_patch, verify_equivalent_edits
from ordinary_delivery import collect_json_files
from ordinary_fix_target import header_target, checked_scope
from ordinary_claim_check import check_patch_behavior
from static_prefilter import scan_lines_with_rules  # noqa: E402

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


def verify_candidate(
    cand: dict[str, Any],
    repo: Path,
    cwe_by_id: dict[str, dict[str, Any]],
    rules: list[dict[str, Any]],
    intake: dict[str, Any] | None = None,
    allow_equivalent_edits: bool = False,
    allow_ordinary_cross_file_fix: bool = False,
    patch_behavior_records: list[dict] | None = None,
    git_repo: Path | None = None,
) -> dict[str, Any]:
    cid = cand.get("candidate_id", "UNKNOWN")
    errors: list[str] = []
    warnings: list[str] = []
    verdict = str(cand.get("falsifier_verdict", cand.get("verdict", ""))).upper()
    if verdict in {"REFUTED", "NEEDS_EVIDENCE", "PRE_EXISTING_UNRELATED"}:
        return {"candidate_id": cid, "candidate_sha256": candidate_digest(cand), "grounding_passed": False,
                "patch_status": "NOT_REQUESTED", "patch_hazards_cleared": None, "errors": [], "warnings": [],
                "verification_skipped": True}
    malformed = [key for key in ("root_cause_location", "sink_location", "reason", "solution")
                 if cand.get(key) is not None and not isinstance(cand[key], dict)]
    if malformed:
        return {"candidate_id": cid, "candidate_sha256": candidate_digest(cand), "grounding_passed": False,
                "patch_status": "INVALID_FORMAT", "patch_hazards_cleared": None,
                "errors": ["expected an object for " + ", ".join(malformed)], "warnings": []}

    loc = cand.get("root_cause_location") or {}
    file_lines: list[str] = []
    rel_file, file_path, lang = "", None, "unknown"
    start_line, end_line = loc.get("start_line"), loc.get("end_line", loc.get("start_line"))

    def anchor(location: dict, label: str):
        rel, path = source_path(repo, location.get("file"))
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        start = location.get("start_line")
        end = location.get("end_line", start)
        if type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines):
            raise ValueError(f"{label}: invalid source range {start!r}..{end!r} for {rel}")
        snippet = location.get("code_snippet")
        if snippet:
            source = " ".join(" ".join(lines[start-1:end]).split())
            if not isinstance(snippet, str) or " ".join(snippet.split()) not in source:
                raise ValueError(f"{label}: snippet differs from the declared source range")
        return rel, path, lines

    try:
        rel_file, file_path, file_lines = anchor(loc, "root_cause_location")
        lang = _detect_lang(rel_file)
        if cand.get("sink_location") is not None:
            anchor(cand["sink_location"], "sink_location")
    except (OSError, ValueError, AttributeError) as exc:
        errors.append(str(exc))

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
            linked = [cand.get("sink_location") or {}, *(cand.get("trace_steps") or [])]
            if mr_relation != "PRE_EXISTING_UNRELATED" and not any(
                    isinstance(loc, dict) and loc.get("file") in mr_files for loc in linked):
                errors.append(f"no root, sink or trace file links {rel_file} to this MR")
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
    patch_status = "NOT_CHECKED" if patch_diff else "NO_PATCH"
    patch_hazards_cleared: bool | None = None
    verified_diff = None
    prechecked, representation_receipt = None, {}
    proposed_edits = "source_edits" in solution
    fix_file, fix_path, fix_lines, fix_lang = rel_file, file_path, file_lines, lang
    alt: dict = {}
    if (allow_ordinary_cross_file_fix and (intake or {}).get("mode")=="mr" and
            cand.get("finding_kind") in ("business_correctness","performance") and rel_file and patch_diff):
        try:
            explicit=header_target(patch_diff)
            if explicit is not None and explicit!=rel_file:
                fix_path,alt=checked_scope(cand,explicit,repo,git_repo or repo,intake,patch_diff)
                fix_file=explicit
                fix_lang="cpp" if Path(explicit).suffix.lower() in (".hh",".hxx") else _detect_lang(explicit)
                fix_lines=fix_path.read_text(encoding="utf-8").splitlines()
        except (ValueError,TypeError,OSError,subprocess.SubprocessError) as exc:
            errors.append(f"patch_diff failed verification: {exc}")
            patch_status,patch_diff="APPLY_FAILED",""
            fix_path=None
    if proposed_edits:
        try:
            if cand.get("finding_kind") not in ("business_correctness","performance") or fix_path is None:
                raise ValueError("source_edits require one ordinary finding, a valid root file and no alternative diff")
            if (allow_equivalent_edits or alt) and "patch_diff" in solution:
                prechecked,representation_receipt=verify_equivalent_edits(fix_path,fix_file,solution["source_edits"],patch_diff)
                patch_diff=prechecked[0]
            elif patch_diff:
                raise ValueError("source_edits require no alternative diff unless equivalence checking is explicitly enabled")
            else:
                patch_diff = business_edit_diff(fix_path,fix_file,solution["source_edits"])
        except (ValueError,OSError,subprocess.SubprocessError) as exc:
            errors.append(f"source_edits failed verification: {exc}")
            patch_status, patch_diff = "APPLY_FAILED", ""
    if patch_diff and fix_path is not None:
        orig_text = "\n".join(fix_lines)
        try:
            publishable, patched_lines, touched_lines, normalized = prechecked or verify_patch(fix_path, fix_file, patch_diff)
            if normalized or proposed_edits or alt:
                verified_diff = publishable
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            patch_status = "APPLY_FAILED"
            errors.append(f"patch_diff failed verification: {exc}")
        else:
            b0, p0 = _brace_paren_balance(orig_text)
            b1, p1 = _brace_paren_balance("\n".join(patched_lines))
            if b0 != b1 or p0 != p1:
                patch_status = "SYNTAX_UNBALANCED"
                errors.append(f"patch breaks brace/paren balance: braces {b0}->{b1}, parens {p0}->{p1}")
            else:
                patch_status = "APPLIED_CLEAN"
                # Check alignment with root_cause_location
                if not alt and isinstance(start_line, int) and touched_lines:
                    if not any(abs(tl - start_line) <= 12 for tl in touched_lines):
                        warnings.append(f"patch touches lines {touched_lines} which are far from root_cause_location {start_line}")
                # Rescan hazards before vs after patch around touched lines (scoped to relevant CWEs)
                relevant_cwes = {primary_cwe} | {
                    str(x).upper() for x in (cand.get("related_cwe_chain") or [])
                }
                if primary_cwe in cwe_by_id and cwe_by_id[primary_cwe].get("parent_cwe"):
                    relevant_cwes.add(str(cwe_by_id[primary_cwe]["parent_cwe"]).upper())
                before_hits = [
                    h for h in scan_lines_with_rules(fix_lines, fix_lang, rules, fix_file)
                    if not h.get("cwe_hints") or (set(h.get("cwe_hints", [])) & relevant_cwes)
                ]
                after_hits = [
                    h for h in scan_lines_with_rules(patched_lines, fix_lang, rules, fix_file)
                    if not h.get("cwe_hints") or (set(h.get("cwe_hints", [])) & relevant_cwes)
                ]
                removed_orig_lines: set[int] = set()
                cur_old = 0
                in_hunk = False
                for raw_ln in patch_diff.splitlines():
                    hm = re.match(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@", raw_ln)
                    if hm:
                        cur_old = int(hm.group(1))
                        in_hunk = True
                    elif in_hunk and raw_ln.startswith("-") and not raw_ln.startswith("---"):
                        removed_orig_lines.add(cur_old)
                        cur_old += 1
                    elif in_hunk and raw_ln.startswith(" "):
                        cur_old += 1

                centers = alt["mr_lines"] if alt else [start_line] if isinstance(start_line, int) else []
                span_lines = set(range(start_line, (end_line or start_line) + 1)) if isinstance(start_line, int) else set()
                sink_obj = cand.get("sink_location")
                if not alt and isinstance(sink_obj, dict) and sink_obj.get("file") == fix_file and isinstance(sink_obj.get("start_line"), int):
                    span_lines.add(sink_obj["start_line"])
                anchor_lines = set(centers) if alt else (span_lines | removed_orig_lines)
                if (
                    not alt
                    and removed_orig_lines
                    and (removed_orig_lines & span_lines)
                    and not any(h["line"] in removed_orig_lines for h in before_hits)
                    and not any(h["line"] in touched_lines for h in after_hits)
                ):
                    anchor_lines = set(removed_orig_lines)

                before_near = [h for h in before_hits if any(abs(h["line"] - n) <= 8 for n in centers)]
                after_near = [h for h in after_hits if any(abs(h["line"] - n) <= 12 for n in centers)]
                anchor_before = [h for h in before_hits if h["line"] in anchor_lines]
                if anchor_before:
                    anchor_rules = {h.get("rule_id") for h in anchor_before}
                    before_scope = [h for h in before_near if h.get("rule_id") in anchor_rules]
                    after_scope = [h for h in after_near if h.get("rule_id") in anchor_rules]
                else:
                    before_scope = []
                    after_scope = []
                if before_scope and len(after_scope) < len(before_scope):
                    patch_hazards_cleared = True
                elif before_scope and len(after_scope) >= len(before_scope):
                    added_lines = [
                        ln[1:] for ln in patch_diff.splitlines()
                        if ln.startswith("+") and not ln.startswith("+++")
                    ]
                    removed_lines = [
                        ln[1:] for ln in patch_diff.splitlines()
                        if ln.startswith("-") and not ln.startswith("---")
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
                    uaf_rules = {"CPP_FREE_DANGLING_UAF"}
                    free_del_re = re.compile(r"\b(?:free\s*\(|delete\s*(?:\[\s*\])?\s+[A-Za-z_])")
                    uaf_relocated_or_nulled = (
                        (
                            any(free_del_re.search(ln) for ln in removed_lines)
                            and (
                                not any(h["line"] in removed_orig_lines for h in after_scope)
                                or any(re.search(r"=\s*(?:NULL|nullptr)\b", ln) for ln in added_lines)
                            )
                        )
                        or any(re.search(r"=\s*(?:NULL|nullptr)\b", ln) for ln in added_lines)
                    )
                    if (
                        (added_bounds_guard and all(h.get("rule_id") in copy_rules for h in after_scope))
                        or (added_path_guard and all(h.get("rule_id") in path_rules for h in after_scope))
                        or (uaf_relocated_or_nulled and all(h.get("rule_id") in uaf_rules for h in after_scope))
                    ):
                        patch_hazards_cleared = True
                    else:
                        patch_hazards_cleared = False
                        warnings.append("static hazard rule still fires near patched lines after applying patch")
                else:
                    patch_hazards_cleared = True
    elif not patch_diff:
        errors.append("missing unified patch_diff")

    if alt and patch_status=="APPLIED_CLEAN":
        alt.update(candidate_id=cid,candidate_sha256=candidate_digest(cand),
                   patch_sha256=hashlib.sha256(verified_diff.encode()).hexdigest())
        bindings=[rec for rec in (patch_behavior_records or []) if isinstance(rec,dict) and rec.get("candidate_id")==cid]
        outcome=({"status":"missing_record" if not bindings else "ambiguous_record"} if len(bindings)!=1 else
                 check_patch_behavior(bindings[0],cid,alt["head"],verified_diff))
        alt["behavior_check"]=outcome
        if outcome["status"]!="passes_recorded_cases":
            patch_status="BEHAVIOR_PENDING"
            errors.append("cross_file_patch_behavior: "+outcome["status"])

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
        "candidate_sha256": candidate_digest(cand),
        **({"verified_patch_diff": verified_diff} if verified_diff is not None else {}),
        **representation_receipt,
        **({"ordinary_cross_file_fix":alt} if alt else {}),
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
    allow_equivalent_edits: bool = False,
    allow_ordinary_cross_file_fix: bool = False,
    patch_behavior_records: list[dict | bytes] | None = None,
) -> dict[str, Any]:
    git_repo, repo = repo, source_root(repo, intake)
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}
    rules = json.loads(rules_path.read_text(encoding="utf-8")).get("rules", [])

    candidates = candidates_doc.get("candidates")
    if not isinstance(candidates, list) or not all(isinstance(c, dict) for c in candidates):
        raise ValueError("expected an explicit candidates array")
    records=[json.loads(x) if isinstance(x,bytes) else x for x in (patch_behavior_records or [])]
    results = [verify_candidate(c, repo, cwe_by_id, rules, intake, allow_equivalent_edits,
                                allow_ordinary_cross_file_fix, records, git_repo) for c in candidates]
    report = {
        "schema_version": 1,
        "artifact_kind": "grounding_verification_report",
        "total_candidates": len(results),
        "passed_count": sum(1 for r in results if r["grounding_passed"]),
        "failed_count": sum(1 for r in results if not r["grounding_passed"] and not r.get("verification_skipped")),
        "skipped_count": sum(1 for r in results if r.get("verification_skipped")),
        "results": results,
    }
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--work-dir", default=None, type=Path, help="Work directory for standard Stage 4 artifact auto-discovery")
    parser.add_argument("--input", default=None, type=Path, help="Candidates JSON file")
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    parser.add_argument("--rules", default=DEFAULT_RULES_PATH, type=Path)
    parser.add_argument("--output", default=None, type=Path)
    parser.add_argument("--allow-equivalent-edits", action="store_true",
                        help="accept dual ordinary fixes only when independent Git applications produce identical bytes")
    parser.add_argument("--allow-ordinary-cross-file-fix", action="store_true",
                        help="check an explicitly named changed production caller with a separate behavioral oracle")
    parser.add_argument("--patch-behavior-record", type=Path, action="append", default=[])
    args = parser.parse_args()

    if args.work_dir is not None:
        work_dir = args.work_dir
        input_path = args.input or (work_dir / "04_verified_candidates.json")
        intake_path = args.intake or (work_dir / "00_intake.json" if (work_dir / "00_intake.json").is_file() else None)
        out = args.output or (work_dir / "05_grounding_report.json")
        patch_behavior_paths = collect_json_files(args.patch_behavior_record, work_dir / "patch_behavior")
    else:
        if args.input is None:
            parser.error("--input is required unless --work-dir is provided")
        input_path = args.input
        intake_path = args.intake
        out = args.output or (input_path.parent / "05_grounding_report.json")
        patch_behavior_paths = list(args.patch_behavior_record)

    cands = json.loads(input_path.read_text(encoding="utf-8"))
    intake = json.loads(intake_path.read_text(encoding="utf-8")) if intake_path and intake_path.is_file() else None
    report = verify_all(args.repo, cands, intake, args.catalog, args.rules, out, args.allow_equivalent_edits,
                        args.allow_ordinary_cross_file_fix, [p.read_bytes() for p in patch_behavior_paths])
    print(json.dumps({
        "total_candidates": report["total_candidates"],
        "passed_count": report["passed_count"],
        "failed_count": report["failed_count"],
        "skipped_count": report["skipped_count"],
        "report_path": out.as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
