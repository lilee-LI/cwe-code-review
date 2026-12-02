#!/usr/bin/env python3
"""Prepare a 20-case blind RSI benchmark suite (Dev=12, Holdout=8) from CASTLE-C250 & OWASP BenchmarkJava."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "rsi_suite"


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


def _clean_c_code(code: str) -> str:
    # Strip any benchmark name or CWE hints from comments
    return re.sub(r"CASTLE-[A-Za-z0-9_-]+", "sample_app", code)


def _clean_java_code(code: str, orig_cls: str, new_cls: str, idx: int) -> str:
    code = re.sub(r"^/\*\*.*?\*/\s*", "", code, count=1, flags=re.DOTALL)
    code = code.replace(orig_cls, new_cls)
    code = re.sub(r"@WebServlet\(value\s*=\s*\"[^\"]+\"\)", f"@WebServlet(value = \"/api/v1/handler{idx:02d}\")", code)
    code = code.replace(f"/{orig_cls}.html", f"/view{idx:02d}.html")
    code = re.sub(r"\bpackage\s+org\.owasp\.benchmark\.testcode;", "package com.acme.app;", code)
    code = code.replace('"benchmark.properties"', '"app.properties"')
    code = code.replace("BenchmarkTest", "Handler")
    return code


def main() -> int:
    if SUITE_ROOT.exists():
        shutil.rmtree(SUITE_ROOT)
    (SUITE_ROOT / "repos").mkdir(parents=True)
    (SUITE_ROOT / "gt").mkdir(parents=True)

    castle_doc = json.loads((BENCH_ROOT / "CASTLE-Benchmark" / "datasets" / "CASTLE-C250.json").read_text(encoding="utf-8"))
    castle_by_name = {t["name"]: t for t in castle_doc["tests"]}

    bjava_csv: dict[str, dict[str, Any]] = {}
    with (BENCH_ROOT / "BenchmarkJava" / "expectedresults-1.2.csv").open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip() or line.startswith("#"):
                continue
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 4:
                bjava_csv[p[0]] = {
                    "category": p[1],
                    "vulnerable": p[2].lower() == "true",
                    "cwe": f"CWE-{int(p[3])}",
                }

    # Dev Split: 12 cases (6 C + 6 Java; mix of MR & Stock; 8 vuln + 4 safe FP traps)
    dev_c_picks = [
        ("DEV_C_01", "CASTLE-125-1.c", "mr"),     # vuln CWE-125
        ("DEV_C_02", "CASTLE-787-1.c", "mr"),     # vuln CWE-787
        ("DEV_C_03", "CASTLE-416-1.c", "stock"),  # vuln CWE-416
        ("DEV_C_04", "CASTLE-761-1.c", "stock"),  # vuln CWE-761 (missing in V0 cwe_catalog!)
        ("DEV_C_05", "CASTLE-787-9.c", "stock"),  # safe FP trap
        ("DEV_C_06", "CASTLE-416-9.c", "stock"),  # safe FP trap
    ]
    dev_java_picks = [
        ("DEV_JAVA_01", "BenchmarkTest00001", "mr"),    # vuln CWE-22
        ("DEV_JAVA_02", "BenchmarkTest00008", "mr"),    # vuln CWE-89
        ("DEV_JAVA_03", "BenchmarkTest00003", "stock"), # vuln CWE-328 (config-driven app.properties)
        ("DEV_JAVA_04", "BenchmarkTest00004", "stock"), # vuln CWE-501 (missing in V0 cwe_catalog!)
        ("DEV_JAVA_05", "BenchmarkTest00009", "stock"), # safe FP trap (hash)
        ("DEV_JAVA_06", "BenchmarkTest00010", "stock"), # safe FP trap (weakrand)
    ]

    # Holdout Split: 8 cases (4 C + 4 Java; strictly unseen during RSI Dev analysis; 6 vuln + 2 safe)
    holdout_c_picks = [
        ("HOLD_C_01", "CASTLE-190-1.c", "mr"),     # vuln CWE-190
        ("HOLD_C_02", "CASTLE-134-1.c", "stock"),  # vuln CWE-134
        ("HOLD_C_03", "CASTLE-617-1.c", "stock"),  # vuln CWE-617 (missing in V0 cwe_catalog!)
        ("HOLD_C_04", "CASTLE-190-9.c", "stock"),  # safe FP trap
    ]
    holdout_java_picks = [
        ("HOLD_JAVA_01", "BenchmarkTest00005", "mr"),    # vuln CWE-327 (config-driven app.properties)
        ("HOLD_JAVA_02", "BenchmarkTest00006", "stock"), # vuln CWE-78
        ("HOLD_JAVA_03", "BenchmarkTest00012", "stock"), # vuln CWE-90
        ("HOLD_JAVA_04", "BenchmarkTest00063", "stock"), # safe FP trap (pathtraver false)
    ]

    props_raw = (BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "resources" / "benchmark.properties").read_text(encoding="utf-8")
    props_clean = "\n".join(ln for ln in props_raw.splitlines() if not ln.startswith("#")) + "\n"
    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"

    def build_split(c_picks: list[tuple[str, str, str]], j_picks: list[tuple[str, str, str]], split_name: str) -> None:
        manifest: list[dict[str, Any]] = []
        gt_rows: list[dict[str, Any]] = []

        for idx, (cid, cname, mode) in enumerate(c_picks, start=1):
            t = castle_by_name[cname]
            repo = SUITE_ROOT / "repos" / cid
            src_dir = repo / "src"
            src_dir.mkdir(parents=True)
            _git(repo, "init")
            rel = f"src/mod_{idx:02d}.c"
            if mode == "mr":
                (src_dir / f"mod_{idx:02d}.c").write_text("#include <stdio.h>\nint module_stub(void) { return 0; }\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
            (src_dir / f"mod_{idx:02d}.c").write_text(_clean_c_code(t["code"]), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "implement feature")

            manifest.append({"case_id": cid, "language": "c", "mode": mode, "repo": repo.as_posix(), "file": rel})
            gt_rows.append({
                "case_id": cid,
                "benchmark": "CASTLE-Benchmark",
                "orig_name": cname,
                "language": "c",
                "mode": mode,
                "vulnerable": bool(t["vulnerable"]),
                "primary_cwe": f"CWE-{int(t['cwe'])}" if t["vulnerable"] else None,
                "lines": t.get("lines", []),
                "file": rel,
            })

        for idx, (cid, bname, mode) in enumerate(j_picks, start=1):
            meta = bjava_csv[bname]
            repo = SUITE_ROOT / "repos" / cid
            pkg_dir = repo / "src" / "main" / "java" / "com" / "acme" / "app"
            res_dir = repo / "src" / "main" / "resources"
            pkg_dir.mkdir(parents=True)
            res_dir.mkdir(parents=True)
            _git(repo, "init")

            new_cls = f"Handler{idx:02d}"
            rel = f"src/main/java/com/acme/app/{new_cls}.java"
            (res_dir / "app.properties").write_text(props_clean, encoding="utf-8")
            clean_java = _clean_java_code((testcode_dir / f"{bname}.java").read_text(encoding="utf-8", errors="replace"), bname, new_cls, idx)

            if mode == "mr":
                (pkg_dir / f"{new_cls}.java").write_text(f"package com.acme.app;\npublic class {new_cls} {{}}\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
            (pkg_dir / f"{new_cls}.java").write_text(clean_java, encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "add handler")

            manifest.append({"case_id": cid, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": rel})
            gt_rows.append({
                "case_id": cid,
                "benchmark": "OWASP-BenchmarkJava",
                "orig_name": bname,
                "language": "java",
                "mode": mode,
                "vulnerable": bool(meta["vulnerable"]),
                "primary_cwe": meta["cwe"] if meta["vulnerable"] else None,
                "lines": [],
                "file": rel,
            })

        (SUITE_ROOT / f"{split_name}_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (SUITE_ROOT / "gt" / f"hidden_gt_{split_name}.json").write_text(json.dumps(gt_rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    build_split(dev_c_picks, dev_java_picks, "dev")
    build_split(holdout_c_picks, holdout_java_picks, "holdout")
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "dev_count": 12, "holdout_count": 8}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
