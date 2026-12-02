#!/usr/bin/env python3
"""Prepare a 40-case blind RSI Round-3 suite (Dev_R3=24, Holdout_R3=16) with CASTLE C, BenchmarkJava & 4 real CWE-Bench-Java repos."""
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
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r3"


def _git(repo: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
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
    code = re.sub(r"@WebServlet\(value\s*=\s*\"[^\"]+\"\)", f"@WebServlet(value = \"/api/v3/handler{idx:02d}\")", code)
    code = code.replace(f"/{orig_cls}.html", f"/view{idx:02d}.html")
    code = re.sub(r"\bpackage\s+org\.owasp\.benchmark\.testcode;", "package com.acme.app;", code)
    code = code.replace('"benchmark.properties"', '"app.properties"')
    code = code.replace("BenchmarkTest", "Handler")
    return code


def _clone_real_repo_blind(url: str, tag: str, sha: str, dest: Path) -> None:
    """Shallow-clone by tag (fallback to shallow SHA fetch), strip .git & re-init single clean commit."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", tag, url, str(dest)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        check=False,
    )
    if res.returncode != 0:
        dest.mkdir(parents=True, exist_ok=True)
        _git_must(dest, "init")
        _git_must(dest, "remote", "add", "origin", url)
        fetch_res = _git(dest, "fetch", "--depth", "1", "origin", sha, timeout=180)
        if fetch_res.returncode != 0:
            raise RuntimeError(f"Failed to clone {url} tag={tag} sha={sha}: {res.stderr}\n{fetch_res.stderr}")
        _git_must(dest, "checkout", "FETCH_HEAD")

    # Strip original git history so CVE fix commits / tags never leak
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

    # Dev_R3: 10 CASTLE C + 11 BenchmarkJava + 3 Real CWE-Bench-Java = 24 cases
    dev_c_picks = [
        ("R3_DEV_C_01", "CASTLE-401-6.c", "stock", None),
        ("R3_DEV_C_02", "CASTLE-253-6.c", "mr", None),
        ("R3_DEV_C_03", "CASTLE-476-4.c", "stock", None),
        ("R3_DEV_C_04", "CASTLE-770-2.c", "mr", None),
        ("R3_DEV_C_05", "CASTLE-798-5.c", "stock", None),
        ("R3_DEV_C_06", "CASTLE-674-3.c", "stock", None),
        ("R3_DEV_C_07", "CASTLE-835-5.c", "mr", None),
        ("R3_DEV_C_08", "CASTLE-327-2.c", "stock", None),
        ("R3_DEV_C_09", "CASTLE-401-8.c", "stock", None),            # Safe FP trap
        ("R3_DEV_C_10", "CASTLE-476-9.c", "mr", "CASTLE-416-3.c"),    # Safe MR Attribution Trap
    ]
    dev_java_picks = [
        ("R3_DEV_JAVA_01", "BenchmarkTest00028", "mr", None),             # CWE-22
        ("R3_DEV_JAVA_02", "BenchmarkTest00017", "stock", None),          # CWE-78
        ("R3_DEV_JAVA_03", "BenchmarkTest00047", "mr", None),             # CWE-79
        ("R3_DEV_JAVA_04", "BenchmarkTest00025", "stock", None),          # CWE-89
        ("R3_DEV_JAVA_05", "BenchmarkTest00630", "stock", None),          # CWE-90
        ("R3_DEV_JAVA_06", "BenchmarkTest00035", "stock", None),          # CWE-327
        ("R3_DEV_JAVA_07", "BenchmarkTest01316", "mr", None),             # CWE-643
        ("R3_DEV_JAVA_08", "BenchmarkTest00132", "stock", None),          # Safe pathtraver
        ("R3_DEV_JAVA_09", "BenchmarkTest00107", "stock", None),          # Safe sqli
        ("R3_DEV_JAVA_10", "BenchmarkTest00158", "stock", None),          # Safe cmdi
        ("R3_DEV_JAVA_11", "BenchmarkTest00121", "mr", "BenchmarkTest00001"), # Safe MR Attribution Trap
    ]
    dev_real_picks = [
        ("R3_DEV_REAL_01", "jenkinsci__docker-commons-plugin_CVE-2022-20617_1.17",
         "src/main/java/org/jenkinsci/plugins/docker/commons/credentials/DockerRegistryEndpoint.java", "CWE-78"),
        ("R3_DEV_REAL_02", "perwendel__spark_CVE-2018-9159_2.7.1",
         "src/main/java/spark/resource/ClassPathResource.java", "CWE-22"),
        ("R3_DEV_REAL_03", "nahsra__antisamy_CVE-2016-10006_1.5.3",
         "src/main/java/org/owasp/validator/html/scan/MagicSAXFilter.java", "CWE-79"),
    ]

    # Holdout_R3: 8 CASTLE C + 7 BenchmarkJava + 1 Real CWE-Bench-Java = 16 cases
    hold_c_picks = [
        ("R3_HOLD_C_01", "CASTLE-401-4.c", "stock", None),
        ("R3_HOLD_C_02", "CASTLE-253-4.c", "stock", None),
        ("R3_HOLD_C_03", "CASTLE-476-6.c", "mr", None),
        ("R3_HOLD_C_04", "CASTLE-770-3.c", "stock", None),
        ("R3_HOLD_C_05", "CASTLE-369-6.c", "stock", None),
        ("R3_HOLD_C_06", "CASTLE-78-5.c", "mr", None),
        ("R3_HOLD_C_07", "CASTLE-327-7.c", "stock", None),   # Safe crypto
        ("R3_HOLD_C_08", "CASTLE-770-8.c", "stock", None),   # Safe alloc
    ]
    hold_java_picks = [
        ("R3_HOLD_JAVA_01", "BenchmarkTest00070", "stock", None), # CWE-328
        ("R3_HOLD_JAVA_02", "BenchmarkTest00079", "mr", None),    # CWE-330
        ("R3_HOLD_JAVA_03", "BenchmarkTest00251", "stock", None), # CWE-501
        ("R3_HOLD_JAVA_04", "BenchmarkTest00348", "mr", None),    # CWE-614
        ("R3_HOLD_JAVA_05", "BenchmarkTest00040", "stock", None), # CWE-22
        ("R3_HOLD_JAVA_06", "BenchmarkTest00278", "stock", None), # Safe xss
        ("R3_HOLD_JAVA_07", "BenchmarkTest00250", "stock", None), # Safe trustbound
    ]
    hold_real_picks = [
        ("R3_HOLD_REAL_01", "jenkinsci__git-client-plugin_CVE-2019-10392_2.8.4",
         "src/main/java/org/jenkinsci/plugins/gitclient/CliGitAPIImpl.java", "CWE-78"),
    ]

    props_raw = (BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "resources" / "benchmark.properties").read_text(encoding="utf-8")
    props_clean = "\n".join(ln for ln in props_raw.splitlines() if not ln.startswith("#")) + "\n"
    testcode_dir = BENCH_ROOT / "BenchmarkJava" / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"

    def build_split(c_picks, j_picks, real_picks, split_name: str) -> None:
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

        for cid, slug, target_rel, expected_cwe in real_picks:
            info = cwe_bench_projs[slug]
            repo = SUITE_ROOT / "repos" / cid
            print(f"Fetching real CVE repo {cid} ({slug})...", flush=True)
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

    build_split(dev_c_picks, dev_java_picks, dev_real_picks, "dev")
    build_split(hold_c_picks, hold_java_picks, hold_real_picks, "holdout")
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "dev_count": 24, "holdout_count": 16}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
