#!/usr/bin/env python3
"""RSI Level-1/2/3 Error Attribution: map dev-set failures into 8 actionable improvement classes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _norm_file(path: str) -> str:
    return Path(path.strip()).as_posix().lstrip("./")


def attribute_errors(cases: list[dict[str, Any]], line_tolerance: int = 5) -> dict[str, Any]:
    attributions: list[dict[str, Any]] = []
    draft_proposals: list[dict[str, Any]] = []
    counts: dict[str, int] = {}

    def record(case_id: str, lang: str, err_class: str, detail: str, proposal: dict[str, Any] | None = None) -> None:
        counts[err_class] = counts.get(err_class, 0) + 1
        attributions.append({
            "case_id": case_id,
            "language": lang,
            "error_class": err_class,
            "detail": detail,
        })
        if proposal is not None:
            draft_proposals.append(proposal)

    for case in cases:
        cid = case.get("case_id", "unknown")
        lang = case.get("language", "unknown")
        mode = case.get("mode", "stock")
        pred_doc = case.get("predicted") or {}
        if (not isinstance(pred_doc, dict) or not isinstance(pred_doc.get("findings"), list)
                or pred_doc.get("review_status", "complete") != "complete"):
            record(cid, lang, "INCOMPLETE_DELIVERY", "Missing or incomplete review artifact.")
            continue
        preds = pred_doc.get("findings", [])
        filtered = pred_doc.get("filtered_out", [])
        gts = case.get("ground_truth", [])
        used_preds: set[int] = set()

        for gt in gts:
            gt_loc = gt.get("root_cause_location") or {"file": gt.get("file", ""), "start_line": gt.get("start_line", 0), "end_line": gt.get("end_line", gt.get("start_line", 0))}
            gt_file = _norm_file(str(gt_loc.get("file", "")))
            gt_s = int(gt_loc.get("start_line") or 0)
            gt_e = int(gt_loc.get("end_line") or gt_s)
            gt_cwe = str(gt.get("primary_cwe", "")).upper()

            matched_idx = None
            for pi, p in enumerate(preds):
                if pi in used_preds:
                    continue
                for ploc in (p.get("root_cause_location") or {}, p.get("sink_location") or {}):
                    if _norm_file(str(ploc.get("file", ""))) == gt_file:
                        ps = int(ploc.get("start_line") or 0)
                        pe = int(ploc.get("end_line") or ps)
                        no_line_match = gt_s <= 0 and bool(gt_cwe) and str(p.get("primary_cwe", "")).upper() == gt_cwe
                        if no_line_match or (gt_s > 0 and ps > 0 and not (pe + line_tolerance < gt_s or gt_e + line_tolerance < ps)):
                            matched_idx = pi
                            break
                if matched_idx is not None:
                    break

            if matched_idx is None:
                # Check if it was discovered and then over-filtered by Falsifier/grounding
                was_filtered = any(str(f.get("primary_cwe", "")).upper() == gt_cwe for f in filtered)
                if was_filtered:
                    record(
                        cid, lang, "FN_OVER_FILTERED",
                        f"Ground-truth {gt_cwe} was discovered but filtered out during verification.",
                        {
                            "target_store": "falsifier_prompt_or_threshold",
                            "language": lang,
                            "cwe_ids": [gt_cwe],
                            "state": "DRAFT",
                            "summary": f"Relax over-strict falsifier heuristic for {gt_cwe} when feasible trigger exists.",
                        },
                    )
                else:
                    record(
                        cid, lang, "FN_DISCOVERY",
                        f"Missed {gt_cwe} defect mechanism in discovery stage.",
                        {
                            "target_store": f"positive_patterns_{'cpp' if lang in {'c','cpp'} else 'java'}",
                            "language": "cpp" if lang in {"c", "cpp"} else "java",
                            "cwe_ids": [gt_cwe],
                            "tags": [gt_cwe.lower(), "missed-recall"],
                            "summary": gt.get("abstract_pattern", f"Generalized {gt_cwe} defect pattern"),
                            "trigger_shape": gt.get("abstract_trigger_shape", "Abstract producer->missing_guard->sink pattern without repo-specific identifiers."),
                            "state": "DRAFT",
                        },
                    )
                continue

            used_preds.add(matched_idx)
            p = preds[matched_idx]
            p_cwe = str(p.get("primary_cwe", "")).upper()
            if p_cwe != gt_cwe:
                record(
                    cid, lang, "CWE_WRONG_GRANULARITY",
                    f"Predicted {p_cwe} instead of {gt_cwe}.",
                    {
                        "target_store": "cwe_disambiguation",
                        "language": "cpp" if lang in {"c", "cpp"} else "java",
                        "cwe_ids": sorted({p_cwe, gt_cwe}),
                        "summary": f"Disambiguate {p_cwe} vs {gt_cwe} by checking root-cause abstraction.",
                        "decision_rule": f"Prefer {gt_cwe} over {p_cwe} when the underlying root cause matches {gt_cwe} semantics.",
                        "state": "DRAFT",
                    },
                )

            p_root = p.get("root_cause_location") or {}
            ps = int(p_root.get("start_line") or 0)
            pe = int(p_root.get("end_line") or ps)
            if gt_s > 0 and (pe + line_tolerance < gt_s or gt_e + line_tolerance < ps):
                record(cid, lang, "LOC_DRIFT_OR_SINK", f"Root cause line {ps}-{pe} drifted from {gt_s}-{gt_e} (only sink matched).")

            g = p.get("grounding") or {}
            if g.get("patch_status") in {"APPLY_FAILED", "SYNTAX_UNBALANCED"} or g.get("patch_hazards_cleared") is False:
                record(cid, lang, "PATCH_APPLY_OR_LOGIC_FAIL", f"Patch verification status={g.get('patch_status')} cleared={g.get('patch_hazards_cleared')}")

            reason = p.get("reason") or {}
            if len(str(reason.get("mechanism", ""))) < 25 or not reason.get("trigger_example"):
                record(cid, lang, "COMMENT_INCOMPLETE", "Review comment missing concrete mechanism or trigger example.")

        for pi, p in enumerate(preds):
            if pi in used_preds:
                continue
            mr_rel = p.get("mr_relation", "")
            if mode == "mr" and mr_rel == "PRE_EXISTING_UNRELATED":
                record(cid, lang, "FP_PREEXISTING_MR", "Pre-existing unrelated bug leaked into MR output.")
            else:
                p_cwe = str(p.get("primary_cwe", "")).upper()
                record(
                    cid, lang, "FP_GUARD_MISSED",
                    f"False positive {p_cwe} reported.",
                    {
                        "target_store": f"fp_suppression_{'cpp' if lang in {'c','cpp'} else 'java'}",
                        "language": "cpp" if lang in {"c", "cpp"} else "java",
                        "cwe_ids": [p_cwe],
                        "tags": [p_cwe.lower(), "fp-suppression"],
                        "summary": f"Suppress false positive pattern for {p_cwe} when upstream guard holds.",
                        "safe_idiom": p.get("abstract_safe_idiom", "Verify dominating repo/framework guard before confirming."),
                        "state": "DRAFT",
                    },
                )

    return {
        "schema_version": 1,
        "artifact_kind": "rsi_error_attribution",
        "error_counts": counts,
        "attributions": attributions,
        "draft_proposals": draft_proposals,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Scored cases JSON")
    parser.add_argument("--line-tolerance", default=5, type=int)
    parser.add_argument("--output", default=None, type=Path)
    args = parser.parse_args()

    cases = json.loads(args.input.read_text(encoding="utf-8"))
    report = attribute_errors(cases, args.line_tolerance)
    if args.output:
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"error_counts": report["error_counts"], "draft_count": len(report["draft_proposals"])}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
