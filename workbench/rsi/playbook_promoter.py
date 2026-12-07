#!/usr/bin/env python3
"""RSI Anti-Overfit Hygiene Validator + Multi-Objective Pareto Holdout Gate for Memory Promotion."""
from __future__ import annotations

import argparse
import json
import math
import re
from pathlib import Path
from typing import Any

DEFAULT_MEMORY_DIR = Path(__file__).resolve().parents[2] / "skill" / "cwe-code-review" / "memory"

OVERFIT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("cve_id", re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)),
    ("file_line_ref", re.compile(r"\b[A-Za-z0-9_]+\.(?:java|c|cpp|cc|h|hpp):\d+\b")),
    ("windows_path", re.compile(r"(?:^|[\s\"'])[A-Za-z]:\\(?:[^\\\s\"']+\\)+[^\\\s\"']*")),
    ("unix_repo_path", re.compile(r"(?:^|[\s\"'])(?:/(?:home|Users|tmp|var|opt|srv|workspace|repo|data|src)/[A-Za-z0-9_./-]+|/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:java|c|cpp|cc|h|hpp)\b)")),
    ("benchmark_case_id", re.compile(r"\b(?:case|task|bug|test)[_-]?\d{3,}\b", re.IGNORECASE)),
]

PARETO_OBJECTIVES = ["f1", "cwe_exact_acc", "loc_line_acc", "comment_score", "repair_rate"]


def _collect_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for item in obj for s in _collect_strings(item)]
    if isinstance(obj, dict):
        return [s for val in obj.values() for s in _collect_strings(val)]
    return []


def check_anti_overfit_hygiene(proposal: dict[str, Any]) -> tuple[bool, list[str]]:
    """Reject DRAFT memory entries containing dataset-specific paths, line numbers, or CVE IDs."""
    violations: list[str] = []
    blob = "\n".join(_collect_strings(proposal))
    for label, pat in OVERFIT_PATTERNS:
        if pat.search(blob):
            violations.append(f"anti-overfit violation ({label})")
    summary = str(proposal.get("summary", "")).strip()
    if len(summary) < 12:
        violations.append("summary too short (<12 chars) to be a reusable pattern")
    return len(violations) == 0, violations


def evaluate_pareto_gate(
    baseline_metrics: dict[str, Any],
    candidate_metrics: dict[str, Any],
    epsilon: float = 0.005,
) -> dict[str, Any]:
    """Require strict improvement on >=1 objective and no regression > epsilon on any core objective."""
    base_overall = baseline_metrics.get("overall", baseline_metrics)
    cand_overall = candidate_metrics.get("overall", candidate_metrics)

    deltas: dict[str, float] = {}
    regressions: list[str] = []
    improvements: list[str] = []
    unavailable: list[str] = []
    incomplete = any(m.get("incomplete", 0) for m in (base_overall, cand_overall))

    for metric in PARETO_OBJECTIVES:
        vals = (base_overall.get(metric), cand_overall.get(metric))
        if not all(type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1 for v in vals):
            unavailable.append(metric)
            continue
        b, c = vals
        diff = round(c - b, 4)
        deltas[metric] = diff
        if diff < -epsilon:
            regressions.append(f"{metric}: {b:.4f} -> {c:.4f} ({diff:+.4f})")
        elif diff > epsilon:
            improvements.append(f"{metric}: {b:.4f} -> {c:.4f} ({diff:+.4f})")

    passed = bool(improvements) and not (regressions or unavailable or incomplete)
    return {
        "gate_passed": passed,
        "deltas": deltas,
        "improvements": improvements,
        "regressions": regressions,
        "unavailable": unavailable,
        "incomplete": bool(incomplete),
    }


def promote_drafts(
    drafts: list[dict[str, Any]],
    baseline_metrics: dict[str, Any],
    candidate_metrics: dict[str, Any],
    memory_dir: Path = DEFAULT_MEMORY_DIR,
    epsilon: float = 0.005,
    dry_run: bool = False,
) -> dict[str, Any]:
    gate = evaluate_pareto_gate(baseline_metrics, candidate_metrics, epsilon=epsilon)
    hygiene_results = []
    clean_drafts = []
    for idx, d in enumerate(drafts):
        ok, errs = check_anti_overfit_hygiene(d)
        hygiene_results.append({"index": idx, "passed": ok, "violations": errs})
        if ok:
            clean_drafts.append(d)

    promoted_ids: list[str] = []
    if gate["gate_passed"] and not dry_run:
        store_map = {
            "positive_patterns_java": ("positive_patterns_java.json", "pattern_id", "MEM-JAVA-POS-"),
            "positive_patterns_cpp": ("positive_patterns_cpp.json", "pattern_id", "MEM-CPP-POS-"),
            "fp_suppression_java": ("fp_suppression_java.json", "pattern_id", "MEM-JAVA-FP-"),
            "fp_suppression_cpp": ("fp_suppression_cpp.json", "pattern_id", "MEM-CPP-FP-"),
            "cwe_disambiguation": ("cwe_disambiguation.json", "rule_id", "CWE-DIS-"),
            "fix_recipes": ("fix_recipes.json", "recipe_id", "FIX-RSI-"),
        }
        for d in clean_drafts:
            store = d.get("target_store")
            if store not in store_map:
                continue
            fname, id_key, prefix = store_map[store]
            fpath = memory_dir / fname
            doc = json.loads(fpath.read_text(encoding="utf-8"))
            entries = doc.setdefault("entries", [])
            new_entry = {k: v for k, v in d.items() if k not in {"target_store", "state"}}
            new_entry["status"] = "promoted"
            if id_key not in new_entry:
                new_entry[id_key] = f"{prefix}{len(entries) + 1:03d}"
            existing_summaries = {e.get("summary") for e in entries}
            if new_entry.get("summary") not in existing_summaries:
                entries.append(new_entry)
                fpath.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                promoted_ids.append(new_entry[id_key])

    return {
        "schema_version": 1,
        "pareto_gate": gate,
        "hygiene_passed_count": len(clean_drafts),
        "hygiene_rejected_count": len(drafts) - len(clean_drafts),
        "hygiene_details": hygiene_results,
        "promoted_ids": promoted_ids,
        "dry_run": dry_run,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--drafts", required=True, type=Path)
    parser.add_argument("--baseline-metrics", required=True, type=Path)
    parser.add_argument("--candidate-metrics", required=True, type=Path)
    parser.add_argument("--memory-dir", default=DEFAULT_MEMORY_DIR, type=Path)
    parser.add_argument("--epsilon", default=0.005, type=float)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    drafts_raw = json.loads(args.drafts.read_text(encoding="utf-8"))
    drafts = drafts_raw.get("draft_proposals", drafts_raw) if isinstance(drafts_raw, dict) else drafts_raw
    base_m = json.loads(args.baseline_metrics.read_text(encoding="utf-8"))
    cand_m = json.loads(args.candidate_metrics.read_text(encoding="utf-8"))

    res = promote_drafts(drafts, base_m, cand_m, args.memory_dir, args.epsilon, args.dry_run)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
