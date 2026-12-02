#!/usr/bin/env python3
"""Prepare a 32-case blind RSI Round-4 suite (Dev_R4=16, Holdout_R4=16) with CASTLE C, BenchmarkJava, 4 Real C/C++ CVE repos & 4 Real Java CVE repos."""
from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r4"


def _git(repo: Path, *args: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _git_must(repo: Path, *args: str) -> None:
    res = _git(repo, *args)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")


def _clean_c_code(code: str) -> str:
    return re.sub(r"CASTLE-[A-Za-z0-9_-]+", "sample_app", code)


def _clean_java_code(code: str, orig_cls: str, new_cls: str, idx: int) -> str:
    code = re.sub(r"^/\*\*.*?\*/\s*", "", code, count=1, flags=re.DOTALL)
    code = code.replace(orig_cls, new_cls)
    code = re.sub(r"@WebServlet\(value\s*=\s*\"[^\"]+\"\)", f'@WebServlet(value = "/api/v4/handler{idx:02d}")', code)
    code = code.replace(f"/{orig_cls}.html", f"/view4_{idx:02d}.html")
    code = re.sub(r"\bpackage\s+org\.owasp\.benchmark\.testcode;", "package com.acme.app;", code)
    code = code.replace('"benchmark.properties"', '"app.properties"')
    code = code.replace("BenchmarkTest", "Handler")
    return code


def _clone_real_repo_blind(url: str, tag: str, sha: str | None, dest: Path) -> None:
    """Shallow-clone by tag (fallback to SHA fetch), strip .git & re-init single clean commit."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", tag, url, str(dest)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
        check=False,
    )
    if res.returncode != 0:
        if not sha:
            raise RuntimeError(f"Failed to clone {url} tag={tag}: {res.stderr}")
        dest.mkdir(parents=True, exist_ok=True)
        _git_must(dest, "init")
        _git_must(dest, "remote", "add", "origin", url)
        fetch_res = _git(dest, "fetch", "--depth", "1", "origin", sha, timeout=240)
        if fetch_res.returncode != 0:
            raise RuntimeError(f"Failed to clone {url} tag={tag} sha={sha}: {res.stderr}\n{fetch_res.stderr}")
        _git_must(dest, "checkout", "FETCH_HEAD")

    shutil.rmtree(dest / ".git", ignore_errors=True)
    _git_must(dest, "init")
    _git_must(dest, "add", ".")
    _git_must(dest, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial repository snapshot")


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

    cwe_bench_projs: dict[str, dict[str, str]] = {}
    with (BENCH_ROOT / "cwe-bench-java" / "data" / "project_info.csv").open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            cwe_bench_projs[row["project_slug"]] = row

    # Dev_R4: 7 CASTLE C + 2 Real C/C++ CVE + 5 BenchmarkJava + 2 Real Java CVE = 16 cases
    dev_c_picks = [
        ("R4_DEV_C_01", "CASTLE-125-2.c", "stock", None),
        ("R4_DEV_C_02", "CASTLE-190-2.c", "mr", None),
        ("R4_DEV_C_03", "CASTLE-415-1.c", "stock", None),
        ("R4_DEV_C_04", "CASTLE-416-2.c", "mr", None),
        ("R4_DEV_C_05", "CASTLE-761-2.c", "stock", None),
        ("R4_DEV_C_06", "CASTLE-401-7.c", "stock", None),  # Safe FP trap
        ("R4_DEV_C_07", "CASTLE-770-7.c", "stock", None),  # Safe FP trap
    ]
    dev_real_c_picks = [
        ("R4_DEV_REAL_C_01", "cJSON_v1.7.16", "https://github.com/DaveGamble/cJSON.git", "v1.7.16", "c", "cJSON.c", "CWE-476"),
        ("R4_DEV_REAL_C_02", "libexpat_R_2_4_4", "https://github.com/libexpat/libexpat.git", "R_2_4_4", "c", "expat/lib/xmlparse.c", "CWE-190"),
    ]
    dev_java_picks = [
        ("R4_DEV_JAVA_01", "BenchmarkTest00002", "stock", None),           # CWE-22
        ("R4_DEV_JAVA_02", "BenchmarkTest00007", "mr", None),              # CWE-78
        ("R4_DEV_JAVA_03", "BenchmarkTest00018", "stock", None),           # CWE-89
        ("R4_DEV_JAVA_04", "BenchmarkTest00054", "stock", None),           # Safe crypto
        ("R4_DEV_JAVA_05", "BenchmarkTest00064", "mr", "BenchmarkTest00013"), # Safe MR Attribution Trap
    ]
    dev_real_java_picks = [
        ("R4_DEV_REAL_JAVA_01", "srikanth-lingala__zip4j_CVE-2018-1002202_1.3.2",
         "src/main/java/net/lingala/zip4j/unzip/Unzip.java", "CWE-22"),
        ("R4_DEV_REAL_JAVA_02", "perwendel__spark_CVE-2016-9177_2.5.1",
         "src/main/java/spark/resource/ClassPathResourceHandler.java", "CWE-22"),
    ]

    # Holdout_R4: 7 CASTLE C + 2 Real C/C++ CVE + 5 BenchmarkJava + 2 Real Java CVE = 16 cases
    hold_c_picks = [
        ("R4_HOLD_C_01", "CASTLE-401-1.c", "stock", None),
        ("R4_HOLD_C_02", "CASTLE-253-1.c", "stock", None),
        ("R4_HOLD_C_03", "CASTLE-770-1.c", "mr", None),
        ("R4_HOLD_C_04", "CASTLE-134-2.c", "stock", None),
        ("R4_HOLD_C_05", "CASTLE-787-2.c", "mr", None),
        ("R4_HOLD_C_06", "CASTLE-253-7.c", "stock", None),  # Safe FP trap
        ("R4_HOLD_C_07", "CASTLE-787-7.c", "stock", None),  # Safe FP trap
    ]
    hold_real_c_picks = [
        ("R4_HOLD_REAL_C_01", "zlib_v1.2.12", "https://github.com/madler/zlib.git", "v1.2.12", "c", "inflate.c", "CWE-787"),
        ("R4_HOLD_REAL_C_02", "tinyxml2_8.0.0", "https://github.com/leethomason/tinyxml2.git", "8.0.0", "cpp", "tinyxml2.cpp", "CWE-835"),
    ]
    hold_java_picks = [
        ("R4_HOLD_JAVA_01", "BenchmarkTest00021", "stock", None),           # CWE-90
        ("R4_HOLD_JAVA_02", "BenchmarkTest00031", "mr", None),              # CWE-501
        ("R4_HOLD_JAVA_03", "BenchmarkTest00087", "stock", None),           # CWE-614
        ("R4_HOLD_JAVA_04", "BenchmarkTest00042", "stock", None),           # Safe weakrand
        ("R4_HOLD_JAVA_05", "BenchmarkTest00052", "mr", None),              # Safe sqli
    ]
    hold_real_java_picks = [
        ("R4_HOLD_REAL_JAVA_01", "zeroturnaround__zt-zip_CVE-2018-1002201_1.12",
         "src/main/java/org/zeroturnaround/zip/ZipUtil.java", "CWE-22"),
        ("R4_HOLD_REAL_JAVA_02", "jmrozanec__cron-utils_CVE-2021-41269_9.1.5",
         "src/main/java/com/cronutils/validation/CronValidator.java", "CWE-94"),
    ]

    props_raw = (BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "resources" / "benchmark.properties").read_text(encoding="utf-8")
    props_clean = "\n".join(ln for ln in props_raw.splitlines() if not ln.startswith("#")) + "\n"
    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"

    def build_split(c_picks, real_c_picks, j_picks, real_j_picks, split_name: str) -> None:
        manifest: list[dict[str, Any]] = []
        gt_rows: list[dict[str, Any]] = []

        for idx, (cid, cname, mode, legacy_name) in enumerate(c_picks, start=1):
            t = castle_by_name[cname]
            repo = SUITE_ROOT / "repos" / cid
            src_dir = repo / "src"
            src_dir.mkdir(parents=True)
            _git_must(repo, "init")
            rel = f"src/mod_{idx:02d}.c"
            if mode == "mr":
                if legacy_name:
                    lt = castle_by_name[legacy_name]
                    (src_dir / "legacy_service.c").write_text(_clean_c_code(lt["code"]), encoding="utf-8")
                else:
                    (src_dir / f"mod_{idx:02d}.c").write_text("#include <stdio.h>\nint module_stub(void) { return 0; }\n", encoding="utf-8")
                _git_must(repo, "add", ".")
                _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
            (src_dir / f"mod_{idx:02d}.c").write_text(_clean_c_code(t["code"]), encoding="utf-8")
            _git_must(repo, "add", ".")
            _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "implement module")

            manifest.append({"case_id": cid, "language": "c", "mode": mode, "repo": repo.as_posix(), "file": rel})
            gt_rows.append({
                "case_id": cid, "benchmark": "CASTLE-Benchmark", "orig_name": cname,
                "legacy_distractor": legacy_name, "language": "c", "mode": mode,
                "vulnerable": bool(t["vulnerable"]),
                "primary_cwe": f"CWE-{int(t['cwe'])}" if t["vulnerable"] else None,
                "lines": t.get("lines", []), "file": rel,
            })

        for cid, slug, url, tag, lang, target_rel, expected_cwe in real_c_picks:
            repo = SUITE_ROOT / "repos" / cid
            print(f"Fetching real C/C++ CVE repo {cid} ({slug})...", flush=True)
            _clone_real_repo_blind(url, tag, None, repo)
            if not (repo / target_rel).is_file():
                raise FileNotFoundError(f"Expected target {target_rel} not found in {repo}")
            manifest.append({"case_id": cid, "language": lang, "mode": "stock", "repo": repo.as_posix(), "file": target_rel})
            gt_rows.append({
                "case_id": cid, "benchmark": "Real-OSS-CVE-CPP", "orig_name": slug,
                "language": lang, "mode": "stock", "vulnerable": True,
                "primary_cwe": expected_cwe, "lines": [], "file": target_rel,
            })

        for idx, (cid, bname, mode, legacy_bname) in enumerate(j_picks, start=1):
            meta = bjava_csv[bname]
            repo = SUITE_ROOT / "repos" / cid
            pkg_dir = repo / "src" / "main" / "java" / "com" / "acme" / "app"
            res_dir = repo / "src" / "main" / "resources"
            pkg_dir.mkdir(parents=True)
            res_dir.mkdir(parents=True)
            _git_must(repo, "init")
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
                _git_must(repo, "add", ".")
                _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
            (pkg_dir / f"{new_cls}.java").write_text(clean_java, encoding="utf-8")
            _git_must(repo, "add", ".")
            _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "add handler")

            manifest.append({"case_id": cid, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": rel})
            gt_rows.append({
                "case_id": cid, "benchmark": "OWASP-BenchmarkJava", "orig_name": bname,
                "legacy_distractor": legacy_bname, "language": "java", "mode": mode,
                "vulnerable": bool(meta["vulnerable"]),
                "primary_cwe": meta["cwe"] if meta["vulnerable"] else None,
                "lines": [], "file": rel,
            })

        for cid, slug, target_rel, expected_cwe in real_j_picks:
            info = cwe_bench_projs[slug]
            repo = SUITE_ROOT / "repos" / cid
            print(f"Fetching real Java CVE repo {cid} ({slug})...", flush=True)
            _clone_real_repo_blind(info["github_url"], info["github_tag"], info["buggy_commit_id"], repo)
            if not (repo / target_rel).is_file():
                raise FileNotFoundError(f"Expected target {target_rel} not found in {repo}")
            manifest.append({"case_id": cid, "language": "java", "mode": "stock", "repo": repo.as_posix(), "file": target_rel})
            gt_rows.append({
                "case_id": cid, "benchmark": "CWE-Bench-Java", "orig_name": slug,
                "language": "java", "mode": "stock", "vulnerable": True,
                "primary_cwe": expected_cwe, "lines": [], "file": target_rel,
            })

        (SUITE_ROOT / f"{split_name}_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (SUITE_ROOT / "gt" / f"hidden_gt_{split_name}.json").write_text(json.dumps(gt_rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    build_split(dev_c_picks, dev_real_c_picks, dev_java_picks, dev_real_java_picks, "dev")
    build_split(hold_c_picks, hold_real_c_picks, hold_java_picks, hold_real_java_picks, "holdout")
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "dev_count": 16, "holdout_count": 16}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
