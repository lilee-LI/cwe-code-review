#!/usr/bin/env python3
"""Large-scale deterministic audit of cwe-code-review against CASTLE-250, BenchmarkJava-200, and CWE-Bench-Java."""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SKILL_ROOT = PROJECT_ROOT / "skill" / "cwe-code-review"
SCRIPTS_DIR = SKILL_ROOT / "scripts"
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_context_slice
import static_prefilter


def norm_cwe(raw: str | int) -> str:
    m = re.search(r"(\d+)", str(raw))
    return f"CWE-{int(m.group(1))}" if m else str(raw).strip().upper()


def load_catalog_cwes() -> dict[str, dict[str, Any]]:
    cat = json.loads((SKILL_ROOT / "configs" / "cwe_catalog.json").read_text(encoding="utf-8"))
    return {c["cwe_id"].upper(): c for c in cat["cwes"]}


def audit_cwe_coverage(catalog: dict[str, dict[str, Any]]) -> dict[str, Any]:
    # 1. CASTLE-C250
    castle_doc = json.loads((BENCH_ROOT / "CASTLE-Benchmark" / "datasets" / "CASTLE-C250.json").read_text(encoding="utf-8"))
    castle_cwes = sorted({norm_cwe(t["cwe"]) for t in castle_doc["tests"]})

    # 2. OWASP BenchmarkJava
    bjava_rows = []
    with (BENCH_ROOT / "BenchmarkJava" / "expectedresults-1.2.csv").open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip() or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4:
                bjava_rows.append({
                    "name": parts[0],
                    "category": parts[1],
                    "vulnerable": parts[2].lower() == "true",
                    "cwe": norm_cwe(parts[3]),
                })
    bjava_cwes = sorted({r["cwe"] for r in bjava_rows})

    # 3. CWE-Bench-Java
    cwe_bench_cwes: set[str] = set()
    with (BENCH_ROOT / "cwe-bench-java" / "data" / "project_info.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            for c in str(row.get("cwe_id", "")).split(";"):
                if c.strip():
                    cwe_bench_cwes.add(norm_cwe(c))
    cwe_bench_sorted = sorted(cwe_bench_cwes)

    def summarize(target_cwes: list[str], lang_alias: set[str]) -> dict[str, Any]:
        covered = [c for c in target_cwes if c in catalog]
        lang_matched = [c for c in covered if set(catalog[c].get("languages", [])) & lang_alias]
        missing = [c for c in target_cwes if c not in catalog]
        return {
            "total_unique_cwes": len(target_cwes),
            "covered_in_catalog": len(covered),
            "language_matched": len(lang_matched),
            "coverage_rate": round(len(covered) / max(1, len(target_cwes)), 4),
            "missing_cwes": missing,
        }

    return {
        "catalog_total_cwes": len(catalog),
        "CASTLE_C250": summarize(castle_cwes, {"c", "cpp"}),
        "OWASP_BenchmarkJava": summarize(bjava_cwes, {"java"}),
        "CWE_Bench_Java": summarize(cwe_bench_sorted, {"java"}),
        "_bjava_rows": bjava_rows,
        "_castle_tests": castle_doc["tests"],
    }


def compute_binary_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in records if r["gt_vulnerable"] and r["pred_flagged"])
    fp = sum(1 for r in records if (not r["gt_vulnerable"]) and r["pred_flagged"])
    fn = sum(1 for r in records if r["gt_vulnerable"] and (not r["pred_flagged"]))
    tn = sum(1 for r in records if (not r["gt_vulnerable"]) and (not r["pred_flagged"]))
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "total": len(records),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "youden_index": round(rec - fpr, 4),
    }


def run_castle_audit(tests: list[dict[str, Any]], rules: list[dict[str, Any]]) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    fn_extracted_ok = 0
    cwe_hint_hit = 0
    tp_total = 0
    by_cwe: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for t in tests:
        fpath = BENCH_ROOT / "CASTLE-Benchmark" / "datasets" / "CASTLE-C250" / t["name"]
        text = fpath.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        spans = build_context_slice.extract_function_spans(text, "c")
        if spans:
            fn_extracted_ok += 1
        hits = static_prefilter.scan_lines_with_rules(lines, "c", rules, rel_path=t["name"])
        gt_cwe = norm_cwe(t["cwe"])
        gt_vuln = bool(t["vulnerable"])
        pred_flagged = len(hits) > 0
        if gt_vuln:
            tp_total += 1
            if any(gt_cwe in h.get("cwe_hints", []) for h in hits):
                cwe_hint_hit += 1
        rec = {"name": t["name"], "gt_cwe": gt_cwe, "gt_vulnerable": gt_vuln, "pred_flagged": pred_flagged, "hit_count": len(hits)}
        records.append(rec)
        by_cwe[gt_cwe].append(rec)

    overall = compute_binary_metrics(records)
    overall["function_extraction_rate"] = round(fn_extracted_ok / max(1, len(tests)), 4)
    overall["cwe_hint_hit_rate_on_vuln"] = round(cwe_hint_hit / max(1, tp_total), 4)

    return {
        "overall": overall,
        "by_cwe": {cwe: compute_binary_metrics(recs) for cwe, recs in sorted(by_cwe.items())},
    }


def select_stratified_bjava(rows: list[dict[str, Any]], target_tp: int = 100, target_fp: int = 100) -> list[dict[str, Any]]:
    by_cat_vuln: dict[tuple[str, bool], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_cat_vuln[(r["category"], r["vulnerable"])].append(r)

    cats = sorted({r["category"] for r in rows})
    selected: list[dict[str, Any]] = []

    def take_balanced(is_vuln: bool, quota: int) -> None:
        idx_map = {c: 0 for c in cats}
        added = 0
        while added < quota:
            progressed = False
            for c in cats:
                pool = by_cat_vuln[(c, is_vuln)]
                if idx_map[c] < len(pool):
                    selected.append(pool[idx_map[c]])
                    idx_map[c] += 1
                    added += 1
                    progressed = True
                    if added >= quota:
                        break
            if not progressed:
                break

    take_balanced(True, target_tp)
    take_balanced(False, target_fp)
    return selected


def run_bjava_audit(rows: list[dict[str, Any]], rules: list[dict[str, Any]]) -> dict[str, Any]:
    sample = select_stratified_bjava(rows, 100, 100)
    records: list[dict[str, Any]] = []
    fn_extracted_ok = 0
    cwe_hint_hit = 0
    tp_total = 0
    by_cwe: dict[str, list[dict[str, Any]]] = defaultdict(list)

    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"
    for r in sample:
        fpath = testcode_dir / f"{r['name']}.java"
        text = fpath.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        spans = build_context_slice.extract_function_spans(text, "java")
        if spans:
            fn_extracted_ok += 1
        hits = static_prefilter.scan_lines_with_rules(lines, "java", rules, rel_path=f"{r['name']}.java")
        gt_cwe = r["cwe"]
        gt_vuln = r["vulnerable"]
        pred_flagged = len(hits) > 0
        if gt_vuln:
            tp_total += 1
            if any(gt_cwe in h.get("cwe_hints", []) for h in hits):
                cwe_hint_hit += 1
        rec = {"name": r["name"], "category": r["category"], "gt_cwe": gt_cwe, "gt_vulnerable": gt_vuln, "pred_flagged": pred_flagged, "hit_count": len(hits)}
        records.append(rec)
        by_cwe[gt_cwe].append(rec)

    overall = compute_binary_metrics(records)
    overall["function_extraction_rate"] = round(fn_extracted_ok / max(1, len(sample)), 4)
    overall["cwe_hint_hit_rate_on_vuln"] = round(cwe_hint_hit / max(1, tp_total), 4)

    return {
        "overall": overall,
        "by_cwe": {cwe: compute_binary_metrics(recs) for cwe, recs in sorted(by_cwe.items())},
    }


def main() -> int:
    catalog = load_catalog_cwes()
    rules = json.loads((SKILL_ROOT / "configs" / "hazard_rules.json").read_text(encoding="utf-8"))["rules"]

    cov = audit_cwe_coverage(catalog)
    castle_tests = cov.pop("_castle_tests")
    bjava_rows = cov.pop("_bjava_rows")

    castle_audit = run_castle_audit(castle_tests, rules)
    bjava_audit = run_bjava_audit(bjava_rows, rules)

    report = {
        "cwe_catalog_coverage": cov,
        "castle_250_static_prefilter_audit": castle_audit,
        "benchmarkjava_200_static_prefilter_audit": bjava_audit,
    }
    out_path = BENCH_ROOT / "deterministic_audit_report.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("=== CWE COVERAGE ===")
    print(json.dumps(cov, ensure_ascii=False, indent=2))
    print("=== CASTLE-C250 (250 C programs) DETERMINISTIC PREFILTER ===")
    print(json.dumps(castle_audit["overall"], ensure_ascii=False, indent=2))
    print("=== OWASP BenchmarkJava (200 stratified Java cases) DETERMINISTIC PREFILTER ===")
    print(json.dumps(bjava_audit["overall"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
