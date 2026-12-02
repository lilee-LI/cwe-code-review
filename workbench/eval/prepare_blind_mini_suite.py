#!/usr/bin/env python3
"""Prepare a 12-case blind mini-suite (6 CASTLE C + 6 BenchmarkJava; 4 MR + 8 Stock) with anonymized files and hidden ground truth."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "blind_mini_suite"
SKILL_SCRIPTS = PROJECT_ROOT / "skill" / "cwe-code-review" / "scripts"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

import inspect_repo
import build_repo_memory
import build_context_slice
import static_prefilter


def _git(repo: Path, *args: str) -> None:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")


def _strip_bjava_header_and_anonymize(code: str, orig_cls: str, new_cls: str, idx: int) -> str:
    # Remove top OWASP license/author javadoc comment
    code = re.sub(r"^/\*\*.*?\*/\s*", "", code, count=1, flags=re.DOTALL)
    # Replace BenchmarkTestXXXXX with anonymized class/servlet/cookie name
    code = code.replace(orig_cls, new_cls)
    code = re.sub(r"@WebServlet\(value\s*=\s*\"[^\"]+\"\)", f"@WebServlet(value = \"/api/v1/endpoint{idx:02d}\")", code)
    code = code.replace(f"/{orig_cls}.html", f"/page{idx:02d}.html")
    code = re.sub(r"\bpackage\s+org\.owasp\.benchmark\.testcode;", "package com.acme.service;", code)
    return code


def main() -> int:
    if SUITE_ROOT.exists():
        shutil.rmtree(SUITE_ROOT)
    SUITE_ROOT.mkdir(parents=True)

    castle_doc = json.loads((BENCH_ROOT / "CASTLE-Benchmark" / "datasets" / "CASTLE-C250.json").read_text(encoding="utf-8"))
    castle_by_name = {t["name"]: t for t in castle_doc["tests"]}

    # Pick 6 diverse CASTLE C tests (4 vulnerable + 2 safe FP traps), deterministic selection
    castle_picks = [
        ("CASTLE-125-1.c", "mr"),   # OOB read / loop off-by-one (vuln)
        ("CASTLE-22-1.c", "mr"),    # Path traversal (vuln)
        ("CASTLE-416-1.c", "stock"),# UAF (vuln)
        ("CASTLE-190-1.c", "stock"),# Int overflow (vuln)
        ("CASTLE-22-9.c", "stock"), # Safe path handling (FP trap)
        ("CASTLE-125-9.c", "stock"),# Safe array access (FP trap)
    ]

    bjava_csv = {}
    with (BENCH_ROOT / "BenchmarkJava" / "expectedresults-1.2.csv").open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip() or line.startswith("#"):
                continue
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 4:
                bjava_csv[p[0]] = {"category": p[1], "vulnerable": p[2].lower() == "true", "cwe": f"CWE-{int(p[3])}"}

    # Pick 6 diverse BenchmarkJava cases (4 vulnerable + 2 safe FP traps)
    bjava_picks = [
        ("BenchmarkTest00001", "mr"),    # pathtraver true (CWE-22)
        ("BenchmarkTest00008", "mr"),    # sqli true (CWE-89)
        ("BenchmarkTest00006", "stock"), # cmdi true (CWE-78)
        ("BenchmarkTest00003", "stock"), # hash true (CWE-328)
        ("BenchmarkTest00009", "stock"), # hash false (safe FP trap)
        ("BenchmarkTest00010", "stock"), # weakrand false (safe FP trap)
    ]

    # Verify picks exist; if any CASTLE safe index differs, adjust from dataset
    for idx, (cname, mode) in enumerate(list(castle_picks), start=1):
        if cname not in castle_by_name:
            raise KeyError(f"{cname} not in CASTLE-C250")

    hidden_gt: list[dict[str, Any]] = []
    manifest: list[dict[str, Any]] = []

    # Build 6 C repos
    for i, (cname, mode) in enumerate(castle_picks, start=1):
        t = castle_by_name[cname]
        case_id = f"C_CASE_{i:02d}"
        repo = SUITE_ROOT / case_id
        src_dir = repo / "src"
        src_dir.mkdir(parents=True)
        _git(repo, "init")
        anon_rel = f"src/module_{i:02d}.c"

        if mode == "mr":
            (src_dir / f"module_{i:02d}.c").write_text("#include <stdio.h>\nint placeholder_init(void) { return 0; }\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial base")

        (src_dir / f"module_{i:02d}.c").write_text(t["code"], encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "implement feature module")

        work = repo / ".review_work"
        intake = inspect_repo.inspect_repository(repo, mode=mode, work_dir=work)
        build_repo_memory.build_repo_memory(repo, work / "00_intake.json", work)
        build_context_slice.build_context_slices(repo, intake, work)
        static_prefilter.run_static_prefilter(repo, intake, work_dir=work)

        gt_cwes = [f"CWE-{int(t['cwe'])}"] if t["vulnerable"] else []
        hidden_gt.append({
            "case_id": case_id,
            "benchmark": "CASTLE-Benchmark",
            "orig_name": cname,
            "language": "c",
            "mode": mode,
            "vulnerable": bool(t["vulnerable"]),
            "primary_cwe": gt_cwes[0] if gt_cwes else None,
            "lines": t.get("lines", []),
            "file": anon_rel,
        })
        manifest.append({"case_id": case_id, "language": "c", "mode": mode, "repo": repo.as_posix(), "file": anon_rel})

    # Build 6 Java repos
    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"
    for i, (bname, mode) in enumerate(bjava_picks, start=1):
        meta = bjava_csv[bname]
        case_id = f"JAVA_CASE_{i:02d}"
        repo = SUITE_ROOT / case_id
        pkg_dir = repo / "src" / "main" / "java" / "com" / "acme" / "service"
        pkg_dir.mkdir(parents=True)
        _git(repo, "init")
        new_cls = f"SampleService{i:02d}"
        anon_rel = f"src/main/java/com/acme/service/{new_cls}.java"

        raw_code = (testcode_dir / f"{bname}.java").read_text(encoding="utf-8", errors="replace")
        clean_code = _strip_bjava_header_and_anonymize(raw_code, bname, new_cls, i)

        if mode == "mr":
            (pkg_dir / f"{new_cls}.java").write_text(f"package com.acme.service;\npublic class {new_cls} {{}}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial base")

        (pkg_dir / f"{new_cls}.java").write_text(clean_code, encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "add service endpoint")

        work = repo / ".review_work"
        intake = inspect_repo.inspect_repository(repo, mode=mode, work_dir=work)
        build_repo_memory.build_repo_memory(repo, work / "00_intake.json", work)
        build_context_slice.build_context_slices(repo, intake, work)
        static_prefilter.run_static_prefilter(repo, intake, work_dir=work)

        hidden_gt.append({
            "case_id": case_id,
            "benchmark": "OWASP-BenchmarkJava",
            "orig_name": bname,
            "language": "java",
            "mode": mode,
            "vulnerable": bool(meta["vulnerable"]),
            "primary_cwe": meta["cwe"] if meta["vulnerable"] else None,
            "lines": [],
            "file": anon_rel,
        })
        manifest.append({"case_id": case_id, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": anon_rel})

    (SUITE_ROOT / "hidden_gt.json").write_text(json.dumps(hidden_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "blind_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"prepared_cases": len(manifest), "suite_root": SUITE_ROOT.as_posix()}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
