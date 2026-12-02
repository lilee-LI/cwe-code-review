#!/usr/bin/env python3
"""Prepare a 24-case harder RSI Round-2 suite (Dev_R2=14, Holdout_R2=10) with multi-function C/Java & MR attribution traps."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r2"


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
    return re.sub(r"CASTLE-[A-Za-z0-9_-]+", "sample_app", code)


def _clean_java_code(code: str, orig_cls: str, new_cls: str, idx: int) -> str:
    code = re.sub(r"^/\*\*.*?\*/\s*", "", code, count=1, flags=re.DOTALL)
    code = code.replace(orig_cls, new_cls)
    code = re.sub(r"@WebServlet\(value\s*=\s*\"[^\"]+\"\)", f"@WebServlet(value = \"/api/v2/handler{idx:02d}\")", code)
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

    # Dev_R2: 14 cases (7 C + 7 Java, including 2 multi-file MR pre-existing attribution traps)
    # Format: (case_id, primary_src, mode, legacy_distractor_src_or_None)
    dev_c_picks = [
        ("R2_DEV_C_01", "CASTLE-362-6.c", "stock", None),            # CWE-362 race condition
        ("R2_DEV_C_02", "CASTLE-415-2.c", "mr", None),               # CWE-415 double free
        ("R2_DEV_C_03", "CASTLE-522-3.c", "stock", None),            # CWE-522 152 LOC / 8 funcs
        ("R2_DEV_C_04", "CASTLE-628-6.c", "mr", None),               # CWE-628 55 LOC / 5 funcs
        ("R2_DEV_C_05", "CASTLE-843-1.c", "stock", None),            # CWE-843 type confusion
        ("R2_DEV_C_06", "CASTLE-362-8.c", "stock", None),            # Safe FP trap (CWE-362 false)
        ("R2_DEV_C_07", "CASTLE-415-7.c", "mr", "CASTLE-416-2.c"),   # MR Attribution Trap: legacy_service.c has UAF; MR adds safe mod_07.c -> GT=0
    ]
    dev_java_picks = [
        ("R2_DEV_JAVA_01", "BenchmarkTest00036", "mr", None),              # CWE-79 XSS
        ("R2_DEV_JAVA_02", "BenchmarkTest00241", "stock", None),           # CWE-614 Insecure Cookie
        ("R2_DEV_JAVA_03", "BenchmarkTest01223", "mr", None),              # CWE-643 XPath Injection
        ("R2_DEV_JAVA_04", "BenchmarkTest00068", "stock", None),           # CWE-330 Weak Random
        ("R2_DEV_JAVA_05", "BenchmarkTest00277", "stock", None),           # Safe XSS FP trap
        ("R2_DEV_JAVA_06", "BenchmarkTest00520", "stock", None),           # Safe XPath FP trap
        ("R2_DEV_JAVA_07", "BenchmarkTest00242", "mr", "BenchmarkTest00008"), # MR Attribution Trap: LegacyOrderDao.java has SQLi; MR adds safe Handler07.java -> GT=0
    ]

    # Holdout_R2: 10 strictly unseen hard cases (5 C + 5 Java)
    holdout_c_picks = [
        ("R2_HOLD_C_01", "CASTLE-401-5.c", "stock", None),  # CWE-401 4 funcs
        ("R2_HOLD_C_02", "CASTLE-822-4.c", "mr", None),     # CWE-822 untrusted pointer deref
        ("R2_HOLD_C_03", "CASTLE-253-2.c", "stock", None),  # CWE-253 3 funcs
        ("R2_HOLD_C_04", "CASTLE-89-6.c", "stock", None),   # CWE-89 C SQLi 146 LOC / 4 funcs
        ("R2_HOLD_C_05", "CASTLE-89-9.c", "stock", None),   # Safe C SQLi 160 LOC / 3 funcs
    ]
    holdout_java_picks = [
        ("R2_HOLD_JAVA_01", "BenchmarkTest00041", "stock", None), # CWE-79 XSS
        ("R2_HOLD_JAVA_02", "BenchmarkTest00300", "mr", None),    # CWE-614 Insecure Cookie
        ("R2_HOLD_JAVA_03", "BenchmarkTest01224", "stock", None), # CWE-643 XPath Injection
        ("R2_HOLD_JAVA_04", "BenchmarkTest00078", "stock", None), # CWE-330 Weak Random
        ("R2_HOLD_JAVA_05", "BenchmarkTest00095", "stock", None), # Safe WeakRand FP trap
    ]

    props_raw = (BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "resources" / "benchmark.properties").read_text(encoding="utf-8")
    props_clean = "\n".join(ln for ln in props_raw.splitlines() if not ln.startswith("#")) + "\n"
    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"

    def build_split(c_picks: list[tuple[str, str, str, str | None]], j_picks: list[tuple[str, str, str, str | None]], split_name: str) -> None:
        manifest: list[dict[str, Any]] = []
        gt_rows: list[dict[str, Any]] = []

        for idx, (cid, cname, mode, legacy_name) in enumerate(c_picks, start=1):
            t = castle_by_name[cname]
            repo = SUITE_ROOT / "repos" / cid
            src_dir = repo / "src"
            src_dir.mkdir(parents=True)
            _git(repo, "init")
            rel = f"src/mod_{idx:02d}.c"

            if mode == "mr":
                if legacy_name:
                    lt = castle_by_name[legacy_name]
                    (src_dir / "legacy_service.c").write_text(_clean_c_code(lt["code"]), encoding="utf-8")
                else:
                    (src_dir / f"mod_{idx:02d}.c").write_text("#include <stdio.h>\nint module_stub(void) { return 0; }\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")

            (src_dir / f"mod_{idx:02d}.c").write_text(_clean_c_code(t["code"]), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "implement module")

            manifest.append({"case_id": cid, "language": "c", "mode": mode, "repo": repo.as_posix(), "file": rel})
            gt_rows.append({
                "case_id": cid,
                "benchmark": "CASTLE-Benchmark",
                "orig_name": cname,
                "legacy_distractor": legacy_name,
                "language": "c",
                "mode": mode,
                "vulnerable": bool(t["vulnerable"]),
                "primary_cwe": f"CWE-{int(t['cwe'])}" if t["vulnerable"] else None,
                "lines": t.get("lines", []),
                "file": rel,
            })

        for idx, (cid, bname, mode, legacy_bname) in enumerate(j_picks, start=1):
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
                if legacy_bname:
                    legacy_java = _clean_java_code((testcode_dir / f"{legacy_bname}.java").read_text(encoding="utf-8", errors="replace"), legacy_bname, "LegacyOrderDao", 99)
                    (pkg_dir / "LegacyOrderDao.java").write_text(legacy_java, encoding="utf-8")
                else:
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
                "legacy_distractor": legacy_bname,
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
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "dev_count": 14, "holdout_count": 10}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
