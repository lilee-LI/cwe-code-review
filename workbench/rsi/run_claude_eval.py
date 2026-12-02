#!/usr/bin/env python3
"""Live Claude CLI RSI Evaluator: executes Skill against blind Dev/Holdout splits and scores 6 dimensions."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SKILL_ROOT = PROJECT_ROOT / "skill" / "cwe-code-review"
DEFAULT_SUITE_ROOT = PROJECT_ROOT / "workbench" / "benchmarks" / "rsi_suite"
DEFAULT_RUNS_ROOT = PROJECT_ROOT / "workbench" / "benchmarks" / "rsi_runs"

for p in (PROJECT_ROOT / "workbench" / "eval", PROJECT_ROOT / "workbench" / "rsi"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import metrics_scorer
import error_attribution


def resolve_claude_bin() -> str:
    for candidate in ("claude.cmd", "claude"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    raise FileNotFoundError("Could not find claude.cmd or claude on PATH")


def build_case_prompt(case: dict[str, Any], skill_root: Path, work_dir: Path) -> str:
    repo = case["repo"]
    mode = case["mode"]
    lang = case["language"]
    target_file = case["file"]
    targets_flag = f' --targets "{target_file}"' if mode == "stock" else ""
    return (
        f"You are executing the `{skill_root.name}` skill on repository `{repo}`.\n"
        f"1. Read `{skill_root.as_posix()}/SKILL.md` and follow its exact pipeline and references for mode=`{mode}` and language=`{lang}`.\n"
        f"2. Target file under review: `{target_file}` (in `{repo}`).\n"
        f"3. Store all intermediate artifacts in `--work-dir \"{work_dir.as_posix()}\"`.\n"
        f"4. Run the Stage 0 unified preparation script in `{skill_root.as_posix()}/scripts/` in one shell call:\n"
        f"   `python \"{skill_root.as_posix()}/scripts/stage0_prepare.py\" --repo \"{repo}\" --mode {mode}{targets_flag} --work-dir \"{work_dir.as_posix()}\"`\n"
        f"5. Perform Stage 1 Dual-Track Discovery (inspecting callee-inlined slices plus `02c_memory_priors.json`, `01_repo_memory.json`, and any referenced files in `{repo}`), Stage 2 Adversarial Falsifier verification (strictly filter false positives & nitpicks!), Stage 3 Grounded CWE classification via `cwe_lookup.py`, and Stage 4 minimal unified diff synthesis.\n"
        f"6. Write candidates to `\"{work_dir.as_posix()}/04_verified_candidates.json\"`, run `verify_grounding.py`, fix any grounding/diff errors, and MUST finish by running `reduce_and_render.py` to generate:\n"
        f"   - `\"{work_dir.as_posix()}/REVIEW_COMMENTS.md\"`\n"
        f"   - `\"{work_dir.as_posix()}/review_result.json\"`\n"
        f"   - `\"{work_dir.as_posix()}/review_result.sarif\"` (pass `--out-sarif \"{work_dir.as_posix()}/review_result.sarif\"`)\n"
        f"If the code is safe or any static hint is a false positive, mark it `REFUTED` (or emit empty candidates) so `confirmed_count` is `0`.\n"
        f"Reply concisely with the final JSON path and confirmed_count once done."
    )


def run_one_case(
    case: dict[str, Any],
    claude_bin: str,
    skill_root: Path,
    run_dir: Path,
    timeout: int,
    force: bool,
) -> dict[str, Any]:
    cid = case["case_id"]
    repo = Path(case["repo"])
    case_out = run_dir / cid
    work_dir = case_out / ".review_work"
    if force and case_out.exists():
        shutil.rmtree(case_out, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    out_json = work_dir / "review_result.json"
    out_md = work_dir / "REVIEW_COMMENTS.md"
    if not force and out_json.is_file() and out_md.is_file():
        return {
            "case_id": cid,
            "status": "CACHED",
            "returncode": 0,
            "elapsed_s": 0.0,
            "work_dir": work_dir.as_posix(),
        }

    prompt = build_case_prompt(case, skill_root, work_dir)
    (case_out / "claude_prompt.txt").write_text(prompt, encoding="utf-8")

    cmd = [
        claude_bin,
        "-p",
        "--bare",
        "--no-session-persistence",
        "--permission-mode",
        "bypassPermissions",
        "--output-format",
        "text",
        "--add-dir",
        str(repo),
        str(skill_root),
    ]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            input=prompt,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        elapsed = round(time.monotonic() - t0, 2)
        (case_out / "claude_stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
        (case_out / "claude_stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
        rc = proc.returncode
        status = "OK" if (rc == 0 and out_json.is_file() and out_md.is_file()) else "INCOMPLETE"
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - t0, 2)
        (case_out / "claude_stdout.txt").write_text(str(exc.stdout or ""), encoding="utf-8")
        (case_out / "claude_stderr.txt").write_text(str(exc.stderr or "") + "\nTIMEOUT", encoding="utf-8")
        rc = -1
        status = "TIMEOUT"

    meta = {
        "case_id": cid,
        "status": status,
        "returncode": rc,
        "elapsed_s": elapsed,
        "has_json": out_json.is_file(),
        "has_md": out_md.is_file(),
        "work_dir": work_dir.as_posix(),
    }
    (case_out / "run_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


def evaluate_run(
    manifest: list[dict[str, Any]],
    gt_rows: list[dict[str, Any]],
    run_dir: Path,
    skill_root: Path,
) -> dict[str, Any]:
    gt_by_id = {g["case_id"]: g for g in gt_rows}
    catalog = json.loads((skill_root / "configs" / "cwe_catalog.json").read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog["cwes"]}

    tp = fp = fn = tn = 0
    strict_tp = strict_fp = strict_fn = 0
    cwe_exact = cwe_hier = 0
    patch_applied = patch_cleared = 0
    md_complete = 0
    scorer_cases: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []

    for entry in manifest:
        cid = entry["case_id"]
        gt = gt_by_id[cid]
        work_dir = run_dir / cid / ".review_work"
        out_json = work_dir / "review_result.json"
        out_md = work_dir / "REVIEW_COMMENTS.md"

        if out_json.is_file():
            try:
                pred_doc = json.loads(out_json.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pred_doc = {"findings": [], "filtered_out": []}
        else:
            pred_doc = {"findings": [], "filtered_out": []}

        findings = pred_doc.get("findings", [])
        pred_vuln = len(findings) > 0
        gt_vuln = bool(gt["vulnerable"])
        gt_cwe = str(gt.get("primary_cwe") or "").upper()

        md_ok = False
        if out_md.is_file():
            md_txt = out_md.read_text(encoding="utf-8", errors="replace")
            if not pred_vuln:
                md_ok = "代码缺陷检视意见列表" in md_txt
            else:
                md_ok = all(sec in md_txt for sec in ("CWE 缺陷分类", "缺陷定位", "缺陷原因", "解决方案"))
        if md_ok:
            md_complete += 1

        cwe_match = False
        hier_match = False
        if gt_vuln and pred_vuln:
            tp += 1
            for f in findings:
                pc = str(f.get("primary_cwe", "")).upper()
                chain = [str(x).upper() for x in f.get("related_cwe_chain", [])]
                if pc == gt_cwe:
                    cwe_match = True
                    hier_match = True
                    break
                if gt_cwe in chain or cwe_by_id.get(pc, {}).get("parent_cwe") == gt_cwe or cwe_by_id.get(gt_cwe, {}).get("parent_cwe") == pc:
                    hier_match = True
            if cwe_match:
                cwe_exact += 1
                strict_tp += 1
            else:
                strict_fp += 1
                strict_fn += 1
            if hier_match:
                cwe_hier += 1
            if any((f.get("grounding") or {}).get("patch_status") == "APPLIED_CLEAN" for f in findings):
                patch_applied += 1
            if any((f.get("grounding") or {}).get("patch_status") == "APPLIED_CLEAN" and (f.get("grounding") or {}).get("patch_hazards_cleared") is not False for f in findings):
                patch_cleared += 1
            outcome = "TP"
        elif (not gt_vuln) and pred_vuln:
            fp += 1
            strict_fp += 1
            outcome = "FP"
        elif gt_vuln and (not pred_vuln):
            fn += 1
            strict_fn += 1
            outcome = "FN"
        else:
            tn += 1
            cwe_match = True
            hier_match = True
            outcome = "TN"

        details.append({
            "case_id": cid,
            "language": gt["language"],
            "mode": gt["mode"],
            "gt_vulnerable": gt_vuln,
            "gt_cwe": gt["primary_cwe"],
            "pred_cwes": [f.get("primary_cwe") for f in findings],
            "outcome": outcome,
            "cwe_exact_match": cwe_match,
            "cwe_hier_match": hier_match,
            "md_complete": md_ok,
            "patch_statuses": [(f.get("grounding") or {}).get("patch_status") for f in findings],
        })

        gt_items = []
        if gt_vuln:
            gt_line = gt["lines"][0] if gt["lines"] else (findings[0]["root_cause_location"]["start_line"] if findings and findings[0].get("root_cause_location") else 1)
            gt_items.append({
                "primary_cwe": gt_cwe,
                "root_cause_location": {
                    "file": gt["file"],
                    "start_line": gt_line,
                    "end_line": gt["lines"][-1] if gt["lines"] else gt_line,
                },
            })
        scorer_cases.append({
            "case_id": cid,
            "language": gt["language"],
            "mode": gt["mode"],
            "predicted": pred_doc,
            "ground_truth": gt_items,
        })

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    sp = strict_tp / (strict_tp + strict_fp) if (strict_tp + strict_fp) else 0.0
    sr = strict_tp / (strict_tp + strict_fn) if (strict_tp + strict_fn) else 0.0
    sf1 = 2 * sp * sr / (sp + sr) if (sp + sr) else 0.0

    scorer_report = metrics_scorer.score_cases(scorer_cases, catalog_path=skill_root / "configs" / "cwe_catalog.json", line_tolerance=10)
    attr_report = error_attribution.attribute_errors(scorer_cases, line_tolerance=10)

    # Combine file-level F1 with scorer metrics for Pareto gate
    overall_pareto = dict(scorer_report["overall"])
    overall_pareto["file_f1"] = round(f1, 4)
    overall_pareto["strict_cwe_f1"] = round(sf1, 4)
    overall_pareto["cwe_exact_acc"] = round(cwe_exact / tp, 4) if tp else 0.0
    overall_pareto["cwe_hierarchy_acc"] = round(cwe_hier / tp, 4) if tp else 0.0
    overall_pareto["repair_rate"] = round(patch_cleared / max(1, tp + fn), 4)

    eval_report = {
        "schema_version": 1,
        "run_dir": run_dir.as_posix(),
        "file_level": {
            "total": len(manifest),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "cwe_exact_on_tp": round(cwe_exact / tp, 4) if tp else 0.0,
            "cwe_hier_on_tp": round(cwe_hier / tp, 4) if tp else 0.0,
            "md_completeness_rate": round(md_complete / max(1, len(manifest)), 4),
            "patch_applied_on_tp": round(patch_applied / tp, 4) if tp else 0.0,
            "patch_cleared_on_tp": round(patch_cleared / tp, 4) if tp else 0.0,
        },
        "strict_cwe_matched": {
            "tp": strict_tp, "fp": strict_fp, "fn": strict_fn, "tn": tn,
            "precision": round(sp, 4), "recall": round(sr, 4), "f1": round(sf1, 4),
        },
        "overall": overall_pareto,
        "metrics_scorer": scorer_report,
        "case_details": details,
    }
    (run_dir / "eval_report.json").write_text(json.dumps(eval_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run_dir / "error_attribution.json").write_text(json.dumps(attr_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return eval_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite-dir", default=DEFAULT_SUITE_ROOT, type=Path)
    parser.add_argument("--split", required=True, choices=["dev", "holdout"])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--skill-root", default=DEFAULT_SKILL_ROOT, type=Path)
    parser.add_argument("--runs-root", default=DEFAULT_RUNS_ROOT, type=Path)
    parser.add_argument("--parallel", default=4, type=int)
    parser.add_argument("--timeout", default=720, type=int)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    claude_bin = resolve_claude_bin()
    manifest = json.loads((args.suite_dir / f"{args.split}_manifest.json").read_text(encoding="utf-8"))
    gt_rows = json.loads((args.suite_dir / "gt" / f"hidden_gt_{args.split}.json").read_text(encoding="utf-8"))
    run_dir = args.runs_root / args.tag
    run_dir.mkdir(parents=True, exist_ok=True)

    metas: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
        futs = [
            pool.submit(run_one_case, c, claude_bin, args.skill_root.resolve(), run_dir, args.timeout, args.force)
            for c in manifest
        ]
        for fut in concurrent.futures.as_completed(futs):
            m = fut.result()
            metas.append(m)
            print(f"[{args.tag}] {m['case_id']} -> {m['status']} ({m['elapsed_s']}s)", flush=True)

    report = evaluate_run(manifest, gt_rows, run_dir, args.skill_root.resolve())
    report["execution_metas"] = sorted(metas, key=lambda x: x["case_id"])
    (run_dir / "eval_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== {args.tag} SUMMARY ===")
    print(json.dumps({
        "file_level": report["file_level"],
        "strict_cwe_matched": report["strict_cwe_matched"],
        "overall": report["overall"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
