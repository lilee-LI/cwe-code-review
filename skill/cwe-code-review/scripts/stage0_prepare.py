#!/usr/bin/env python3
"""Stage 0 Unified Orchestrator: run intake, repo memory, slicing (with callee inlining), static prefilter, and memory retrieval in one call."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_context_slice
import build_repo_memory
import inspect_repo
import memory_retrieve
import static_prefilter


def run_stage0(
    repo: Path,
    mode: str = "auto",
    base: str | None = None,
    head: str | None = None,
    diff_file: Path | None = None,
    targets: list[str] | None = None,
    work_dir: Path | None = None,
    max_slice_lines: int = 300,
    max_stock_slices: int = 6,
) -> dict[str, Any]:
    repo = repo.resolve()
    work_dir = (work_dir or (repo / ".review_work")).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    timings_ms: dict[str, float] = {}

    t0 = time.monotonic()
    intake = inspect_repo.inspect_repository(
        repo=repo,
        mode=mode,
        base=base,
        head=head,
        diff_file=diff_file,
        targets=targets,
        work_dir=work_dir,
    )
    timings_ms["inspect_repo"] = round((time.monotonic() - t0) * 1000, 2)

    t1 = time.monotonic()
    repo_mem = build_repo_memory.build_repo_memory(
        repo=repo,
        intake_path=work_dir / "00_intake.json",
        work_dir=work_dir,
    )
    timings_ms["build_repo_memory"] = round((time.monotonic() - t1) * 1000, 2)

    t2 = time.monotonic()
    slices_manifest = build_context_slice.build_context_slices(
        repo=repo,
        intake=intake,
        work_dir=work_dir,
        max_slice_lines=max_slice_lines,
        max_stock_slices=max_stock_slices,
    )
    timings_ms["build_context_slice"] = round((time.monotonic() - t2) * 1000, 2)

    t3 = time.monotonic()
    prefilter = static_prefilter.run_static_prefilter(
        repo=repo,
        intake=intake,
        work_dir=work_dir,
    )
    timings_ms["static_prefilter"] = round((time.monotonic() - t3) * 1000, 2)

    t4 = time.monotonic()
    priors_by_lang: dict[str, Any] = {}
    hint_cwes = sorted({c for h in prefilter.get("hints", []) for c in h.get("cwe_hints", [])})
    hint_terms = sorted({h.get("rule_id", "").lower().replace("_", " ") for h in prefilter.get("hints", []) if h.get("rule_id")})
    slice_syms = sorted({
        sym for s in slices_manifest.get("slices", [])
        for sym in [s.get("symbol", "")]
        if sym and not sym.startswith("<")
    })[:12]
    query_str = " ".join(hint_terms + slice_syms + list(intake.get("frameworks", []))).strip()
    cwe_str = " ".join(hint_cwes)

    detected_langs = sorted({"cpp" if l in {"c", "cpp"} else "java" for l in intake.get("languages", [])}) or ["java", "cpp"]
    mode_val = intake.get("mode", "all")
    for lg in detected_langs:
        if hint_cwes:
            retrieved = memory_retrieve.retrieve_memory(
                language=lg,
                query=query_str,
                sinks=cwe_str,
                cwe=cwe_str,
                top_k=5,
                mode=mode_val,
            )
            priors_by_lang[lg] = {
                "schema_version": retrieved.get("schema_version", 1),
                "language": retrieved.get("language", lg),
                "mode": retrieved.get("mode", mode_val),
                "query": retrieved.get("query", query_str),
                "positive_patterns": retrieved.get("positive_patterns", []),
                "cwe_disambiguation": retrieved.get("cwe_disambiguation", []),
            }
        else:
            priors_by_lang[lg] = {
                "schema_version": 1,
                "language": lg,
                "mode": mode_val,
                "query": query_str,
                "positive_patterns": [],
                "cwe_disambiguation": [],
            }
    priors_doc = {
        "schema_version": 1,
        "artifact_kind": "stage0_memory_priors",
        "mode": mode_val,
        "query": query_str,
        "hint_cwes": hint_cwes,
        "by_language": priors_by_lang,
    }
    (work_dir / "02c_memory_priors.json").write_text(json.dumps(priors_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    timings_ms["memory_retrieve"] = round((time.monotonic() - t4) * 1000, 2)
    timings_ms["total"] = round(sum(timings_ms.values()), 2)

    max_risk = max((int(s.get("risk_score", 0)) for s in slices_manifest.get("slices", [])), default=0)
    total_changed = sum(len(tf.get("changed_lines", [])) for tf in intake.get("target_files", []))
    total_deleted = sum(len(tf.get("deleted_hunks", [])) for tf in intake.get("target_files", []))
    hint_count = int(prefilter.get("hint_count", 0))

    if hint_count == 0 and (
        max_risk == 0
        or (intake.get("mode") == "mr" and total_changed <= 15 and total_deleted == 0 and max_risk == 0)
    ):
        routing_tier = "fast_low_risk"
    else:
        routing_tier = "deep_audit"

    summary = {
        "schema_version": 1,
        "artifact_kind": "stage0_summary",
        "mode": intake["mode"],
        "languages": intake.get("languages", []),
        "target_file_count": len(intake.get("target_files", [])),
        "slice_count": slices_manifest["slice_count"],
        "omitted_low_risk_count": len(slices_manifest.get("omitted_low_risk_slices", [])),
        "inlined_callee_count": sum(len(s.get("inlined_callees", [])) for s in slices_manifest.get("slices", [])),
        "validators_found": len(repo_mem.get("sanitizers_and_validators", [])),
        "hint_count": hint_count,
        "hint_cwes": hint_cwes,
        "max_slice_risk": max_risk,
        "routing_tier": routing_tier,
        "timings_ms": timings_ms,
        "artifacts": {
            "intake": (work_dir / "00_intake.json").as_posix(),
            "repo_memory": (work_dir / "01_repo_memory.json").as_posix(),
            "context_slices": (work_dir / "02_context_slices.json").as_posix(),
            "static_hints": (work_dir / "02b_static_hints.json").as_posix(),
            "memory_priors": (work_dir / "02c_memory_priors.json").as_posix(),
        },
    }
    (work_dir / "00_stage0_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--mode", default="auto", choices=["auto", "mr", "stock"])
    parser.add_argument("--base", default=None)
    parser.add_argument("--head", default=None)
    parser.add_argument("--diff-file", default=None, type=Path)
    parser.add_argument("--targets", nargs="*", default=None)
    parser.add_argument("--work-dir", default=None, type=Path)
    parser.add_argument("--max-slice-lines", default=300, type=int)
    parser.add_argument("--max-stock-slices", default=6, type=int)
    args = parser.parse_args()

    summary = run_stage0(
        repo=args.repo,
        mode=args.mode,
        base=args.base,
        head=args.head,
        diff_file=args.diff_file,
        targets=args.targets,
        work_dir=args.work_dir,
        max_slice_lines=args.max_slice_lines,
        max_stock_slices=args.max_stock_slices,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
