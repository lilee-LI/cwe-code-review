#!/usr/bin/env python3
"""Stage 0D: Zero-dependency static prefilter (+ optional semgrep/cppcheck adapters)."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from review_tree import source_root

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "configs" / "hazard_rules.json"


def _strip_comments_preserve_lines(lines: list[str]) -> list[str]:
    text = "\n".join(lines)
    out = list(text)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "\n":
                    i += 1
                    break
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and nxt == "/":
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
        i += 1
    return "".join(out).splitlines()


def scan_lines_with_rules(
    lines: list[str],
    language: str,
    rules: list[dict[str, Any]],
    rel_path: str = "",
) -> list[dict[str, Any]]:
    """Evaluate compiled hazard rules over code lines (comment-stripped)."""
    clean_lines = _strip_comments_preserve_lines(lines)
    hits: list[dict[str, Any]] = []
    lang_norm = "cpp" if language in {"c", "cpp"} else language

    for rule in rules:
        rule_langs = set(rule.get("languages", []))
        if language not in rule_langs and lang_norm not in rule_langs:
            continue
        pat = re.compile(rule["pattern"])
        neg_pats = [re.compile(np, re.DOTALL) for np in rule.get("negative_patterns", [])]
        for idx, clean_line in enumerate(clean_lines, start=1):
            if not clean_line.strip():
                continue
            if not pat.search(clean_line):
                continue
            # Check negative guard patterns in a small context window (handles multi-line XML/path/allowlist guards)
            win_start = max(0, idx - 6)
            win_end = min(len(clean_lines), idx + 6)
            window_text = "\n".join(clean_lines[win_start:win_end])
            same_line = clean_line
            # Block-level guards look at window; inline guards also match same_line
            if any(np.search(same_line) for np in neg_pats) or (
                rule["rule_id"] in {"JAVA_XXE_FACTORY", "JAVA_PATH_FILE_JOIN", "JAVA_ZIP_ENTRY_NAME", "JAVA_CMD_EXEC", "CPP_UNBOUNDED_FORK_OR_THREAD", "C_PATH_CONCAT_HELPER"}
                and any(np.search(window_text) for np in neg_pats)
            ):
                continue
            hits.append({
                "source": "static_prefilter",
                "rule_id": rule["rule_id"],
                "file": rel_path,
                "line": idx,
                "severity": rule.get("severity", "MEDIUM"),
                "cwe_hints": rule.get("cwe_hints", []),
                "card_ids": rule.get("card_ids", []),
                "message": rule.get("message", ""),
                "code_line": lines[idx - 1].strip()[:180],
            })
    return hits


FN_DEF_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_][A-Za-z0-9_\s\*&:<>\[\]]+?)\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]{1,300})\)\s*\{",
    re.MULTILINE,
)
PARAM_NAME_RE = re.compile(r"\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*$")
CALL_SITE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;\(\)\{\}]{1,300})\)")
CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof", "defined"}


def detect_swapped_call_args(lines: list[str], rel_path: str = "") -> list[dict[str, Any]]:
    """Deterministic detector for swapped call-site arguments vs callee parameter names (CWE-628)."""
    clean_lines = _strip_comments_preserve_lines(lines)
    clean_text = "\n".join(clean_lines)
    sigs: dict[str, list[str]] = {}

    for m in FN_DEF_RE.finditer(clean_text):
        fn = m.group(1)
        if fn in CONTROL_WORDS:
            continue
        raw_params = [p.strip() for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
        if len(raw_params) < 2:
            continue
        pnames: list[str] = []
        for rp in raw_params:
            # Handle function pointer params like `void (*onSuccess)(const char *)`
            fp_m = re.search(r"\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", rp)
            if fp_m:
                pnames.append(fp_m.group(1))
            else:
                # Strip trailing default value if any
                rp_clean = rp.split("=")[0].strip()
                toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", rp_clean)
                pnames.append(toks[-1] if toks else "")
        if len(pnames) >= 2 and all(len(x) >= 3 for x in pnames):
            sigs[fn] = pnames

    if not sigs:
        return []

    hits: list[dict[str, Any]] = []
    for idx, clean_line in enumerate(clean_lines, start=1):
        # Skip function definition headers themselves
        if "{" in clean_line and "(" in clean_line and clean_line.strip().endswith("{"):
            continue
        for cm in CALL_SITE_RE.finditer(clean_line):
            fn = cm.group(1)
            if fn not in sigs:
                continue
            pnames = sigs[fn]
            args = [a.strip() for a in cm.group(2).split(",")]
            if len(args) != len(pnames):
                continue
            swaps: list[str] = []
            for pos, (arg_expr, expected_param) in enumerate(zip(args, pnames)):
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg_expr):
                    continue
                if arg_expr != expected_param and arg_expr in pnames:
                    other_pos = pnames.index(arg_expr)
                    other_arg = args[other_pos]
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", other_arg) and other_arg == expected_param:
                        swaps.append(f"arg#{pos + 1} '{arg_expr}' <-> arg#{other_pos + 1} '{other_arg}'")
            if swaps:
                hits.append({
                    "source": "static_prefilter",
                    "rule_id": "STATIC_SWAPPED_CALL_ARGS",
                    "file": rel_path,
                    "line": idx,
                    "severity": "HIGH",
                    "cwe_hints": ["CWE-628"],
                    "card_ids": ["ARGUMENT_CONTRACT_AND_ORDER"],
                    "message": f"Possible swapped arguments in call to {fn}({', '.join(pnames)}): {'; '.join(sorted(set(swaps)))}",
                    "code_line": lines[idx - 1].strip()[:180],
                })
    return hits


def detect_ptr_aliasing_leak_risk(lines: list[str], rel_path: str = "") -> list[dict[str, Any]]:
    """Flag calls passing &ptr to double-pointer (**) helpers in heap-allocating C/C++ code (CWE-401)."""
    clean_lines = _strip_comments_preserve_lines(lines)
    clean_text = "\n".join(clean_lines)
    if not re.search(r"\b(?:malloc|calloc|realloc)\s*\(", clean_text):
        return []

    mutating_dp_funcs: dict[str, list[str]] = {}
    for m in FN_DEF_RE.finditer(clean_text):
        fn = m.group(1)
        if fn in CONTROL_WORDS:
            continue
        raw_params = [p.strip() for p in m.group(2).split(",") if p.strip() and p.strip() != "void"]
        dp_params: list[str] = []
        for rp in raw_params:
            if "**" in rp or "*&" in rp:
                toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", rp.split("=")[0])
                if toks:
                    dp_params.append(toks[-1])
        if not dp_params:
            continue
        # Extract brief body slice after '{' to distinguish swap/reassign helpers from pure null-and-free helpers.
        body_tail = clean_text[m.end():m.end() + 800]
        if len(dp_params) >= 2 and any(
            re.search(rf"\*\s*{re.escape(p)}\s*=\s*(?!NULL\b|nullptr\b|0\b)", body_tail)
            for p in dp_params
        ):
            mutating_dp_funcs[fn] = dp_params

    if not mutating_dp_funcs:
        return []

    hits: list[dict[str, Any]] = []
    for idx, clean_line in enumerate(clean_lines, start=1):
        if "{" in clean_line and "(" in clean_line and clean_line.strip().endswith("{"):
            continue
        for cm in CALL_SITE_RE.finditer(clean_line):
            fn = cm.group(1)
            if fn not in mutating_dp_funcs:
                continue
            args = [a.strip() for a in cm.group(2).split(",")]
            if any(a.startswith("&") for a in args):
                hits.append({
                    "source": "static_prefilter",
                    "rule_id": "STATIC_PTR_ALIASING_WRAPPER",
                    "file": rel_path,
                    "line": idx,
                    "severity": "HIGH",
                    "cwe_hints": ["CWE-401", "CWE-415"],
                    "card_ids": ["RESOURCE_PAIRING", "OWNERSHIP_LIFETIME"],
                    "message": (
                        f"Double-pointer mutating helper {fn}() called with address-of (&ptr) in heap-allocating code; "
                        "symbolically track which heap allocation each pointer aliases before and after wrapper/free calls."
                    ),
                    "code_line": lines[idx - 1].strip()[:180],
                })
    return hits


ALLOC_LINE_RE = re.compile(r"\b(?:malloc|calloc|realloc)\s*\(([^;]{1,180})\)")
INPUT_INT_RE = re.compile(r"\b(?:scanf|fscanf|sscanf|fgets|atoi|strtol|strtoul)\s*\(")
SMALL_CAP_RE = re.compile(r"(?:<=?\s*([1-9]\d{0,4})\b|MAX_[A-Z0-9_]*SIZE\b|MAX_[A-Z0-9_]*LEN\b|MAX_[A-Z0-9_]*BUF\b)")


def detect_unfreed_heap_alloc(lines: list[str], rel_path: str = "") -> list[dict[str, Any]]:
    """Flag C/C++ executables (with main) that allocate heap memory without any free() call (CWE-401)."""
    clean_lines = _strip_comments_preserve_lines(lines)
    clean_text = "\n".join(clean_lines)
    if not re.search(r"\bint\s+main\s*\(", clean_text):
        return []
    if re.search(r"\b(?:free\s*\(|unique_ptr|shared_ptr|std::vector)\b", clean_text):
        return []
    for idx, clean_line in enumerate(clean_lines, start=1):
        if ALLOC_LINE_RE.search(clean_line):
            return [{
                "source": "static_prefilter",
                "rule_id": "STATIC_MISSING_FREE",
                "file": rel_path,
                "line": idx,
                "severity": "HIGH",
                "cwe_hints": ["CWE-401"],
                "card_ids": ["RESOURCE_PAIRING"],
                "message": (
                    "Heap allocation (malloc/calloc/realloc) in executable with main() and zero free() calls; "
                    "verify whether allocated blocks are leaked before exit (CWE-401)."
                ),
                "code_line": lines[idx - 1].strip()[:180],
            }]
    return []


def detect_unbounded_alloc_loop(lines: list[str], rel_path: str = "") -> list[dict[str, Any]]:
    """Flag user-input-driven variable heap allocations lacking an explicit small upper bound (CWE-770/CWE-400)."""
    clean_lines = _strip_comments_preserve_lines(lines)
    clean_text = "\n".join(clean_lines)
    if not INPUT_INT_RE.search(clean_text):
        return []

    hits: list[dict[str, Any]] = []
    for idx, clean_line in enumerate(clean_lines, start=1):
        m = ALLOC_LINE_RE.search(clean_line)
        if not m:
            continue
        arg = m.group(1).strip()
        # Strip benign sizeof(...) factors and integer literals; see if a runtime variable drives allocation size.
        stripped = re.sub(r"\bsizeof\s*\([^)]+\)", "", arg)
        var_tokens = [
            tok for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", stripped)
            if not tok.isupper()
        ]
        if not var_tokens:
            continue
        win = "\n".join(clean_lines[max(0, idx - 12):min(len(clean_lines), idx + 4)])
        if SMALL_CAP_RE.search(win):
            continue
        hits.append({
            "source": "static_prefilter",
            "rule_id": "STATIC_UNBOUNDED_HEAP_ALLOC",
            "file": rel_path,
            "line": idx,
            "severity": "HIGH",
            "cwe_hints": ["CWE-770", "CWE-400"],
            "card_ids": ["CONTROL_LOGIC_AND_LOOP", "RESOURCE_PAIRING"],
            "message": (
                f"Variable-sized heap allocation ({arg}) in code reading untrusted input without an explicit small upper bound; "
                "verify unbounded allocation / memory exhaustion risk (CWE-770)."
            ),
            "code_line": lines[idx - 1].strip()[:180],
        })
        break
    return hits


def _run_optional_semgrep(repo: Path, target_paths: list[str]) -> list[dict[str, Any]]:
    if not shutil.which("semgrep") or not target_paths:
        return []
    try:
        res = subprocess.run(
            ["semgrep", "--config", "auto", "--json", "--quiet", *target_paths[:50]],
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if res.returncode not in (0, 1) or not res.stdout.strip():
            return []
        data = json.loads(res.stdout)
        out = []
        for item in data.get("results", []):
            meta = item.get("extra", {}).get("metadata", {})
            cwe_raw = meta.get("cwe", [])
            if isinstance(cwe_raw, str):
                cwe_raw = [cwe_raw]
            cwes = [m.group(0) for c in cwe_raw for m in [re.search(r"CWE-\d+", str(c))] if m]
            out.append({
                "source": "semgrep",
                "rule_id": item.get("check_id", "semgrep"),
                "file": Path(item.get("path", "")).as_posix(),
                "line": int(item.get("start", {}).get("line", 1)),
                "severity": item.get("extra", {}).get("severity", "MEDIUM"),
                "cwe_hints": cwes,
                "card_ids": [],
                "message": item.get("extra", {}).get("message", "")[:240],
                "code_line": item.get("extra", {}).get("lines", "").strip()[:180],
            })
        return out
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def run_static_prefilter(
    repo: Path,
    intake: dict[str, Any],
    rules_path: Path = DEFAULT_RULES_PATH,
    work_dir: Path | None = None,
    enable_optional_tools: bool = False,
) -> dict[str, Any]:
    repo = source_root(repo, intake)
    rules = json.loads(rules_path.read_text(encoding="utf-8")).get("rules", [])
    mode = intake.get("mode", "stock")

    hints: list[dict[str, Any]] = []
    target_paths: list[str] = []
    for entry in intake.get("target_files", []):
        rel = entry["path"]
        lang = entry["language"]
        fpath = repo / rel
        if not fpath.is_file():
            continue
        target_paths.append(rel)
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        file_hits = scan_lines_with_rules(lines, lang, rules, rel_path=rel)
        file_hits.extend(detect_swapped_call_args(lines, rel_path=rel))
        if lang in {"c", "cpp"}:
            file_hits.extend(detect_ptr_aliasing_leak_risk(lines, rel_path=rel))
            file_hits.extend(detect_unfreed_heap_alloc(lines, rel_path=rel))
            file_hits.extend(detect_unbounded_alloc_loop(lines, rel_path=rel))

        if mode == "mr":
            changed = set(entry.get("changed_lines", []))
            for h in file_hits:
                h["in_diff_lines"] = h["line"] in changed
        else:
            for h in file_hits:
                h["in_diff_lines"] = True
        hints.extend(file_hits)

    optional_used: list[str] = []
    if enable_optional_tools:
        sg_hits = _run_optional_semgrep(repo, target_paths)
        if sg_hits:
            optional_used.append("semgrep")
            hints.extend(sg_hits)

    report = {
        "schema_version": 1,
        "artifact_kind": "static_prefilter_hints",
        "mode": mode,
        "rules_loaded": len(rules),
        "optional_tools_used": optional_used,
        "hint_count": len(hints),
        "hints": hints,
    }
    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        (work_dir / "02b_static_hints.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--rules", default=DEFAULT_RULES_PATH, type=Path)
    parser.add_argument("--work-dir", default=None, type=Path)
    parser.add_argument("--enable-optional-tools", action="store_true")
    args = parser.parse_args()

    work_dir = args.work_dir or (args.repo / ".review_work")
    intake_path = args.intake or (work_dir / "00_intake.json")
    intake = json.loads(intake_path.read_text(encoding="utf-8"))
    report = run_static_prefilter(args.repo, intake, args.rules, work_dir, args.enable_optional_tools)
    print(json.dumps({
        "hint_count": report["hint_count"],
        "optional_tools_used": report["optional_tools_used"],
        "hints_path": (work_dir / "02b_static_hints.json").as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
