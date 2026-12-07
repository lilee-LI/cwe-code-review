#!/usr/bin/env python3
"""Offline 6-dimension benchmark scorer for Java & C/C++ MR/Stock code review."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[2] / "skill" / "cwe-code-review" / "configs" / "cwe_catalog.json"


def _norm_file(path: str) -> str:
    return Path(path.strip()).as_posix().lstrip("./")


def _span_iou(a_s: int, a_e: int, b_s: int, b_e: int) -> float:
    inter = max(0, min(a_e, b_e) - max(a_s, b_s) + 1)
    union = max(a_e, b_e) - min(a_s, b_s) + 1
    return inter / union if union > 0 else 0.0


def _best_loc_match(pred: dict[str, Any], gt: dict[str, Any], tol: int) -> tuple[bool, float, bool]:
    """Return (matched_within_tol, best_iou, symbol_match)."""
    gt_loc = gt.get("root_cause_location") or {"file": gt.get("file", ""), "start_line": gt.get("start_line", 0), "end_line": gt.get("end_line", gt.get("start_line", 0)), "symbol": gt.get("symbol", "")}
    gt_file = _norm_file(str(gt_loc.get("file", "")))
    gt_s = int(gt_loc.get("start_line") or 0)
    gt_e = int(gt_loc.get("end_line") or gt_s)
    gt_sym = str(gt_loc.get("symbol", "")).strip()

    p_root = pred.get("root_cause_location") or {}
    p_sink = pred.get("sink_location") or {}
    best_iou = 0.0
    matched = False
    sym_match = False

    for p_loc in (p_root, p_sink):
        if not p_loc or not p_loc.get("file"):
            continue
        if _norm_file(str(p_loc.get("file", ""))) != gt_file:
            continue
        ps = int(p_loc.get("start_line") or 0)
        pe = int(p_loc.get("end_line") or ps)
        if gt_s <= 0:
            if gt.get("primary_cwe") and str(gt["primary_cwe"]).upper() == str(pred.get("primary_cwe", "")).upper():
                matched = True  # File + independently annotated CWE; no line accuracy credit.
        elif ps > 0 and not (pe + tol < gt_s or gt_e + tol < ps):
            matched = True
        best_iou = max(best_iou, _span_iou(ps, pe, gt_s, gt_e))
        if gt_sym and str(p_loc.get("symbol", "")).strip() == gt_sym:
            sym_match = True

    return matched, best_iou, sym_match


def _is_cwe_hierarchy_match(pred_cwe: str, gt_cwe: str, cwe_by_id: dict[str, dict[str, Any]], pred_chain: list[str]) -> bool:
    p = pred_cwe.upper()
    g = gt_cwe.upper()
    if p == g or g in [c.upper() for c in pred_chain]:
        return True
    # Check direct parent/child relationship in either direction
    p_node = cwe_by_id.get(p, {})
    g_node = cwe_by_id.get(g, {})
    return p_node.get("parent_cwe") == g or g_node.get("parent_cwe") == p


def _comment_completeness_score(pred: dict[str, Any]) -> float:
    score = 0.0
    if pred.get("primary_cwe"):
        score += 0.2
    loc = pred.get("root_cause_location") or {}
    if loc.get("file") and loc.get("start_line"):
        score += 0.2
    reason = pred.get("reason") or {}
    if len(str(reason.get("mechanism", "")).strip()) >= 25:
        score += 0.2
    if str(reason.get("trigger_example", "")).strip():
        score += 0.15
    if str(reason.get("impact", "")).strip():
        score += 0.05
    sol = pred.get("solution") or {}
    if len(str(sol.get("fix_guidance", "")).strip()) >= 15:
        score += 0.1
    if str(sol.get("patch_diff", "")).strip():
        score += 0.1
    return round(min(1.0, score), 4)


def score_cases(
    cases: list[dict[str, Any]],
    catalog_path: Path = DEFAULT_CATALOG_PATH,
    line_tolerance: int = 5,
) -> dict[str, Any]:
    """Score a list of {'case_id','language','mode','predicted':review_result,'ground_truth':[...]} items."""
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}

    def compute_bucket(bucket_cases: list[dict[str, Any]]) -> dict[str, Any]:
        tp = fp = fn = 0
        cwe_exact = cwe_hier = 0
        loc_file = loc_sym = sym_gt_count = loc_line = 0
        file_gt_count = line_gt_count = incomplete = 0
        iou_sum = 0.0
        comment_scores: list[float] = []
        repair_attempts = repair_clean = 0

        for case in bucket_cases:
            prediction = case.get("predicted")
            if (not isinstance(prediction, dict) or prediction.get("review_status", "complete") != "complete"
                    or not isinstance(prediction.get("findings"), list)
                    or not all(isinstance(p, dict) for p in prediction["findings"])):
                incomplete += 1
                continue
            preds = prediction["findings"]
            gts = list(case.get("ground_truth", []))
            used_preds: set[int] = set()
            gt_files = Counter(_norm_file(str((g.get("root_cause_location") or g)["file"]))
                               for g in gts if (g.get("root_cause_location") or g).get("file"))
            pred_files = Counter(_norm_file(str(p["root_cause_location"]["file"])) for p in preds
                                 if (p.get("root_cause_location") or {}).get("file"))
            loc_file += sum((gt_files & pred_files).values())

            for gt in gts:
                annotation = gt.get("root_cause_location") or gt
                file_gt_count += bool(annotation.get("file"))
                has_line = bool(annotation.get("file") and int(annotation.get("start_line") or 0) > 0)
                line_gt_count += has_line
                sym_gt_count += bool(annotation.get("symbol"))
                best_idx = None
                best_score = (-1, -1.0)
                gt_cwe = str(gt.get("primary_cwe", "")).upper()
                for pi, pred in enumerate(preds):
                    if pi in used_preds:
                        continue
                    loc_ok, iou, sym_ok = _best_loc_match(pred, gt, line_tolerance)
                    if not loc_ok:
                        continue
                    cwe_ok = 1 if str(pred.get("primary_cwe", "")).upper() == gt_cwe else 0
                    key = (cwe_ok, iou + (0.1 if sym_ok else 0.0))
                    if key > best_score:
                        best_score = key
                        best_idx = pi

                if best_idx is None:
                    fn += 1
                    continue

                used_preds.add(best_idx)
                tp += 1
                pred = preds[best_idx]
                loc_ok, iou, sym_ok = _best_loc_match(pred, gt, line_tolerance)
                if has_line and iou > 0:
                    loc_line += 1
                gt_sym = str((gt.get("root_cause_location") or {}).get("symbol", gt.get("symbol", ""))).strip()
                if gt_sym:
                    if sym_ok:
                        loc_sym += 1
                if has_line:
                    iou_sum += iou

                p_cwe = str(pred.get("primary_cwe", "")).upper()
                if p_cwe == gt_cwe:
                    cwe_exact += 1
                if _is_cwe_hierarchy_match(p_cwe, gt_cwe, cwe_by_id, pred.get("related_cwe_chain", [])):
                    cwe_hier += 1

                comment_scores.append(_comment_completeness_score(pred))
                g = pred.get("grounding") or {}
                if g.get("patch_status") and g.get("patch_status") != "NO_PATCH":
                    repair_attempts += 1
                    if g.get("patch_status") == "APPLIED_CLEAN" and g.get("patch_hazards_cleared") is not False:
                        repair_clean += 1

            fp += len(preds) - len(used_preds)
            for pi, pred in enumerate(preds):
                if pi not in used_preds:
                    comment_scores.append(_comment_completeness_score(pred))

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return {
            "case_count": len(bucket_cases),
            "incomplete": incomplete,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "cwe_exact_acc": round(cwe_exact / tp, 4) if tp else None,
            "cwe_hierarchy_acc": round(cwe_hier / tp, 4) if tp else None,
            "loc_file_acc": round(loc_file / file_gt_count, 4) if file_gt_count else None,
            "annotated_lines": line_gt_count,
            "loc_symbol_acc": round(loc_sym / sym_gt_count, 4) if sym_gt_count else None,
            "loc_line_acc": round(loc_line / line_gt_count, 4) if line_gt_count else None,
            "loc_mean_iou": round(iou_sum / line_gt_count, 4) if line_gt_count else None,
            "comment_score": round(sum(comment_scores) / len(comment_scores), 4) if comment_scores else None,
            "repair_rate": round(repair_clean / tp, 4) if tp else None,
            "patch_apply_rate": round(repair_clean / repair_attempts, 4) if repair_attempts else None,
        }

    return {
        "schema_version": 1,
        "overall": compute_bucket(cases),
        "by_language": {
            lang: compute_bucket([c for c in cases if c.get("language") == lang])
            for lang in sorted({c.get("language", "unknown") for c in cases})
        },
        "by_mode": {
            mode: compute_bucket([c for c in cases if c.get("mode") == mode])
            for mode in sorted({c.get("mode", "unknown") for c in cases})
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="JSON list of evaluation cases")
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    parser.add_argument("--line-tolerance", default=5, type=int)
    parser.add_argument("--output", default=None, type=Path)
    args = parser.parse_args()

    cases = json.loads(args.input.read_text(encoding="utf-8"))
    report = score_cases(cases, args.catalog, args.line_tolerance)
    if args.output:
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
