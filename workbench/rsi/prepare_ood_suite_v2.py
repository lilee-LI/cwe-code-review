#!/usr/bin/env python3
"""Prepare 16-case zero-overlap out-of-distribution Java + C/C++ validation suite (ood_suite_v2)."""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "ood_suite_v2"
SCRIPTS_DIR = PROJECT_ROOT / "skill" / "cwe-code-review" / "scripts"

FORBIDDEN_LEAK_RE = re.compile(
    r"\b(?:CWE[-_ ]?\d+|POTENTIAL\s+FLAW|FLAW|badSource|goodSink|goodG2B|goodB2G|bad\(\)|good\(\)|std_testcase|VUL4J)\b|漏洞触发点|越界读取漏洞|存在.*?漏洞",
    re.IGNORECASE,
)


def _rmtree(p: Path) -> None:
    if not p.exists():
        return

    def _onexc(fn, path, exc):
        os.chmod(path, stat.S_IWRITE)
        fn(path)

    shutil.rmtree(p, onexc=_onexc)


def _git(repo: Path, *args: str, timeout: int = 240) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _git_must(repo: Path, *args: str, timeout: int = 240) -> str:
    res = _git(repo, *args, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {res.stderr or res.stdout}")
    return res.stdout


def _git_show_repo(repo_dir: Path, rel_path: str) -> str:
    return _git_must(repo_dir, "show", f"HEAD:{rel_path}")


def _scrub_c_comments(code: str) -> str:
    def clean_block(m: re.Match[str]) -> str:
        txt = m.group(0)
        if re.search(r"CWE|FLAW|bad|good|漏洞|脆弱|恶意|越界|溢出|双重释放", txt, re.IGNORECASE):
            return ""
        return txt

    code = re.sub(r"/\*.*?\*/", clean_block, code, flags=re.DOTALL)
    out_lines = []
    for ln in code.splitlines():
        if "//" in ln:
            head, comment = ln.split("//", 1)
            if re.search(r"CWE|FLAW|bad|good|漏洞|脆弱|修复点|越界|溢出|双重释放", comment, re.IGNORECASE):
                ln = head.rstrip()
        out_lines.append(ln)
    return "\n".join(out_lines) + "\n"


def _scrub_java_comments(code: str) -> str:
    def clean_block(m: re.Match[str]) -> str:
        txt = m.group(0)
        if re.search(r"CWE|FLAW|VUL4J|漏洞|风险|攻击|Evil|SecCode", txt, re.IGNORECASE):
            return ""
        return txt

    code = re.sub(r"/\*.*?\*/", clean_block, code, flags=re.DOTALL)
    out_lines = []
    for ln in code.splitlines():
        if "//" in ln:
            head, comment = ln.split("//", 1)
            if re.search(r"CWE|FLAW|VUL4J|漏洞|风险|未校验|安全问题", comment, re.IGNORECASE):
                ln = head.rstrip()
        out_lines.append(ln)
    return "\n".join(out_lines) + "\n"


def _assert_clean_file(path: Path) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    m = FORBIDDEN_LEAK_RE.search(text)
    if m:
        raise AssertionError(f"Forbidden leak token {m.group(0)!r} found in {path}")


def _normalize_cwe(cwe_raw: str | None) -> str | None:
    if not cwe_raw:
        return None
    cwe = cwe_raw.strip().upper()
    if cwe.startswith("CWE-"):
        return f"CWE-{int(cwe.split('-')[1])}"
    return cwe


def _collect_prior_orig_names() -> set[str]:
    used: set[str] = set()
    for gtf in list(BENCH_ROOT.glob("rsi_suite*/gt/*.json")) + list(BENCH_ROOT.glob("ood_suite*/gt/*.json")):
        if gtf.resolve().is_relative_to(SUITE_ROOT.resolve()):
            continue
        for row in json.loads(gtf.read_text(encoding="utf-8")):
            if row.get("orig_name"):
                used.add(str(row["orig_name"]))
    return used


def _fetch_two_commit_repo(cid: str, git_url: str, fix_sha: str, target_rel: str | None, mode: str) -> tuple[Path, str]:
    repo = SUITE_ROOT / "repos" / cid
    stage_dir = SUITE_ROOT / "_stage" / cid
    _rmtree(stage_dir)
    _rmtree(repo)
    stage_dir.mkdir(parents=True, exist_ok=True)

    _git_must(stage_dir, "init")
    _git_must(stage_dir, "config", "core.longpaths", "true")
    _git_must(stage_dir, "remote", "add", "origin", git_url)
    _git_must(stage_dir, "fetch", "--depth", "2", "origin", fix_sha, timeout=300)

    diff_names = [
        ln.strip()
        for ln in _git_must(stage_dir, "diff", "--name-only", "FETCH_HEAD~1", "FETCH_HEAD").splitlines()
        if ln.strip().endswith(".java") and "Test" not in ln and "/test/" not in ln
    ]
    resolved_rel = target_rel or (diff_names[0] if diff_names else "")
    if not resolved_rel:
        raise RuntimeError(f"Could not resolve target .java file for {cid}")

    if mode == "stock":
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        target_path = repo / resolved_rel
        if not target_path.is_file():
            raise FileNotFoundError(f"Missing target {resolved_rel} in {cid}")
        orig_text = target_path.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_LEAK_RE.search(orig_text):
            target_path.write_text(_scrub_java_comments(orig_text), encoding="utf-8")
        _assert_clean_file(target_path)
        _git_must(repo, "init")
        _git_must(repo, "config", "core.longpaths", "true")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "repository snapshot")
    else:
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD")
        patched_contents: dict[str, str] = {}
        for rel_item in diff_names:
            p_item = stage_dir / rel_item
            if p_item.is_file():
                text = p_item.read_text(encoding="utf-8", errors="replace")
                if FORBIDDEN_LEAK_RE.search(text):
                    text = _scrub_java_comments(text)
                patched_contents[rel_item] = text
        if resolved_rel not in patched_contents:
            raise FileNotFoundError(f"Missing patched target {resolved_rel} in {cid}")
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        for rel_item, patched_text in patched_contents.items():
            t_item = repo / rel_item
            if t_item.is_file():
                orig_content = t_item.read_text(encoding="utf-8", errors="replace")
                if FORBIDDEN_LEAK_RE.search(orig_content):
                    t_item.write_text(_scrub_java_comments(orig_content), encoding="utf-8")
        _git_must(repo, "init")
        _git_must(repo, "config", "core.longpaths", "true")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial snapshot")
        for rel_item, patched_text in patched_contents.items():
            t_item = repo / rel_item
            t_item.parent.mkdir(parents=True, exist_ok=True)
            t_item.write_text(patched_text, encoding="utf-8")
            _assert_clean_file(t_item)
        _git_must(repo, "add", *patched_contents.keys())
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "apply module update")
        diff_check = _git_must(repo, "diff", "--name-only", "HEAD~1", "HEAD").strip()
        if not diff_check:
            raise RuntimeError(f"Empty MR diff generated for {cid}")

    return repo, resolved_rel


def _build_cwebench_case(
    cid: str,
    row: dict[str, str],
    target_rel: str | None,
    mode: str,
    vulnerable: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    fix_sha = row["fix_commit_ids"].split(";")[0].strip()
    git_url = row["github_url"].rstrip("/")
    if not git_url.endswith(".git"):
        git_url += ".git"
    repo, resolved_rel = _fetch_two_commit_repo(cid, git_url, fix_sha, target_rel, mode)
    manifest = {"case_id": cid, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": resolved_rel}
    gt = {
        "case_id": cid,
        "benchmark": "cwe-bench-java",
        "orig_name": row["project_slug"],
        "language": "java",
        "mode": mode,
        "vulnerable": vulnerable,
        "primary_cwe": _normalize_cwe(row["cwe_id"]) if vulnerable else None,
        "lines": [],
        "file": resolved_rel,
    }
    return manifest, gt


def _build_vul4j_case(
    cid: str,
    vul_info: dict[str, str],
    target_rel_override: str | None,
    mode: str,
    vulnerable: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    fix_sha = vul_info["human_patch"].rstrip("/").split("/")[-1]
    if len(fix_sha) < 40:
        req = urllib.request.Request(vul_info["human_patch"].rstrip("/") + ".patch", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            first_line = resp.read(256).decode("utf-8", errors="replace").splitlines()[0]
        m_sha = re.search(r"\b([0-9a-f]{40})\b", first_line)
        if m_sha:
            fix_sha = m_sha.group(1)

    parts = vul_info["human_patch"].rstrip("/").split("/")
    git_url = "/".join(parts[:5]) + ".git" if len(parts) >= 5 else f"https://github.com/{vul_info['repo_slug']}.git"
    repo, resolved_rel = _fetch_two_commit_repo(cid, git_url, fix_sha, target_rel_override, mode)
    manifest = {"case_id": cid, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": resolved_rel}
    gt = {
        "case_id": cid,
        "benchmark": "Vul4J",
        "orig_name": f"{vul_info['vul_id']}_{vul_info['cve_id']}",
        "language": "java",
        "mode": mode,
        "vulnerable": vulnerable,
        "primary_cwe": _normalize_cwe(vul_info["cwe_id"]) if vulnerable else None,
        "lines": [],
        "file": resolved_rel,
    }
    return manifest, gt


def _build_sven_case(
    cid: str,
    jsonl_rel: str,
    row_idx: int,
    mode: str,
    vulnerable: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    sven_dir = BENCH_ROOT / "sven"
    row = json.loads(_git_show_repo(sven_dir, jsonl_rel).splitlines()[row_idx])
    orig_file = row["file_name"]
    ext = Path(orig_file).suffix.lower()
    lang = "cpp" if ext in {".cpp", ".cc", ".cxx"} else "c"
    cwe = _normalize_cwe(row["vul_type"])

    hdr = (
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\n#include <stdbool.h>\n\n"
        if lang == "c"
        else "#include <cstddef>\n#include <cstdint>\n#include <cstring>\n#include <memory>\n#include <string>\n\n"
    )
    rel = f"src/component{ext}"
    repo = SUITE_ROOT / "repos" / cid
    _rmtree(repo)
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")

    before_code = hdr + _scrub_c_comments(row["func_src_before"])
    after_code = hdr + _scrub_c_comments(row["func_src_after"])

    if mode == "stock":
        (repo / rel).write_text(before_code if vulnerable else after_code, encoding="utf-8")
        _assert_clean_file(repo / rel)
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
    else:
        (repo / rel).write_text(before_code, encoding="utf-8")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
        (repo / rel).write_text(after_code if not vulnerable else before_code, encoding="utf-8")
        _assert_clean_file(repo / rel)
        _git_must(repo, "add", rel)
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "update component")
        diff_check = _git_must(repo, "diff", "--name-only", "HEAD~1", "HEAD").strip()
        if not diff_check:
            raise RuntimeError(f"Empty MR diff generated for {cid}")

    manifest = {"case_id": cid, "language": lang, "mode": mode, "repo": repo.as_posix(), "file": rel}
    gt = {
        "case_id": cid,
        "benchmark": "ETH-SRI-SVEN",
        "orig_name": f"{cwe}_{orig_file}::{row['func_name']}",
        "language": lang,
        "mode": mode,
        "vulnerable": vulnerable,
        "primary_cwe": cwe if vulnerable else None,
        "lines": [],
        "file": rel,
    }
    return manifest, gt


def main() -> int:
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    import stage0_prepare

    _rmtree(SUITE_ROOT)
    (SUITE_ROOT / "repos").mkdir(parents=True, exist_ok=True)
    (SUITE_ROOT / "gt").mkdir(parents=True, exist_ok=True)

    prior_used = _collect_prior_orig_names()

    cb_rows: dict[str, dict[str, str]] = {}
    with (BENCH_ROOT / "cwe-bench-java" / "data" / "project_info.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            cb_rows[r["project_slug"]] = r

    vul_rows: dict[str, dict[str, str]] = {}
    with (BENCH_ROOT / "vul4j" / "dataset" / "vul4j_dataset.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            vul_rows[r["vul_id"]] = r

    # 16 completely unseen real-world cases: 8 Java (5 vuln stock + 3 safe mr) + 8 C/C++ (5 vuln stock + 3 safe mr)
    specs: list[tuple[str, list[tuple[str, tuple[Any, ...]]]]] = [
        ("OOD2_JAVA_01", [
            ("cb", ("square__retrofit_CVE-2018-1000850_2.4.0", None, "stock", True)),
            ("vul4j", ("VUL4J-18", None, "stock", True)),
            ("cb", ("apache__camel_CVE-2018-8041_2.20.3", None, "stock", True)),
        ]),
        ("OOD2_JAVA_02", [
            ("vul4j", ("VUL4J-24", None, "stock", True)),
            ("vul4j", ("VUL4J-78", None, "stock", True)),
            ("cb", ("nahsra__antisamy_CVE-2017-14735_1.5.6", None, "stock", True)),
        ]),
        ("OOD2_JAVA_03", [
            ("vul4j", ("VUL4J-48", None, "stock", True)),
            ("vul4j", ("VUL4J-16", None, "stock", True)),
            ("cb", ("apache__tika_CVE-2018-11762_1.18", None, "stock", True)),
        ]),
        ("OOD2_JAVA_04", [
            ("vul4j", ("VUL4J-22", None, "stock", True)),
            ("vul4j", ("VUL4J-21", None, "stock", True)),
            ("cb", ("apache__activemq_CVE-2020-11998_5.15.12", None, "stock", True)),
        ]),
        ("OOD2_JAVA_05", [
            ("vul4j", ("VUL4J-38", None, "stock", True)),
            ("vul4j", ("VUL4J-23", None, "stock", True)),
            ("cb", ("x-stream__xstream_CVE-2013-7285_1.4.6", None, "stock", True)),
        ]),
        ("OOD2_JAVA_06", [
            ("vul4j", ("VUL4J-11", None, "mr", False)),
            ("vul4j", ("VUL4J-60", None, "mr", False)),
            ("cb", ("apache__jspwiki_CVE-2019-10077_2.11.0.M3", None, "mr", False)),
        ]),
        ("OOD2_JAVA_07", [
            ("vul4j", ("VUL4J-49", None, "mr", False)),
            ("vul4j", ("VUL4J-36", None, "mr", False)),
            ("cb", ("apache__struts_CVE-2020-17530_2.5.25", None, "mr", False)),
        ]),
        ("OOD2_JAVA_08", [
            ("vul4j", ("VUL4J-57", None, "mr", False)),
            ("vul4j", ("VUL4J-52", None, "mr", False)),
            ("cb", ("spring-projects__spring-framework_CVE-2022-22965_5.2.19.RELEASE", None, "mr", False)),
        ]),
        ("OOD2_CPP_01", [("sven", ("data_train_val/train/cwe-022.jsonl", 21, "stock", True))]),
        ("OOD2_CPP_02", [("sven", ("data_train_val/train/cwe-416.jsonl", 37, "stock", True))]),
        ("OOD2_CPP_03", [("sven", ("data_train_val/train/cwe-787.jsonl", 11, "stock", True))]),
        ("OOD2_CPP_04", [("sven", ("data_train_val/train/cwe-476.jsonl", 12, "mr", False))]),
        ("OOD2_C_01", [("sven", ("data_train_val/train/cwe-190.jsonl", 10, "stock", True))]),
        ("OOD2_C_02", [("sven", ("data_train_val/train/cwe-416.jsonl", 4, "stock", True))]),
        ("OOD2_C_03", [("sven", ("data_train_val/train/cwe-022.jsonl", 6, "mr", False))]),
        ("OOD2_C_04", [("sven", ("data_train_val/train/cwe-787.jsonl", 1, "mr", False))]),
    ]

    def orig_for(kind: str, params: tuple[Any, ...]) -> str:
        if kind == "cb":
            return params[0]
        if kind == "vul4j":
            r = vul_rows[params[0]]
            return f"{r['vul_id']}_{r['cve_id']}"
        return ""

    def build_one(cid: str, kind: str, params: tuple[Any, ...]) -> tuple[dict[str, Any], dict[str, Any]]:
        if kind == "cb":
            slug, trel, mode, vuln = params
            return _build_cwebench_case(cid, cb_rows[slug], trel, mode, vuln)
        if kind == "vul4j":
            vid, trel, mode, vuln = params
            return _build_vul4j_case(cid, vul_rows[vid], trel, mode, vuln)
        if kind == "sven":
            jf, idx, mode, vuln = params
            return _build_sven_case(cid, jf, idx, mode, vuln)
        raise ValueError(f"Unknown case kind: {kind}")

    manifest_list: list[dict[str, Any]] = []
    gt_list: list[dict[str, Any]] = []
    for cid, candidates in specs:
        built: tuple[dict[str, Any], dict[str, Any]] | None = None
        last_err: Exception | None = None
        for kind, params in candidates:
            pre_orig = orig_for(kind, params)
            if pre_orig and pre_orig in prior_used:
                print(f"Skipping already-used candidate {pre_orig} for {cid}", flush=True)
                continue
            print(f"Building {cid} ({kind}:{params[0]})...", flush=True)
            try:
                m, g = build_one(cid, kind, params)
                if g["orig_name"] in prior_used:
                    raise AssertionError(f"Overlap detected for {cid}: orig_name={g['orig_name']!r}")
                built = (m, g)
                break
            except Exception as exc:
                last_err = exc
                print(f"  Candidate {kind}:{params[0]} failed for {cid}: {exc}", flush=True)
        if built is None:
            raise RuntimeError(f"All candidates failed for {cid}: {last_err}")
        m, g = built
        prior_used.add(g["orig_name"])
        manifest_list.append(m)
        gt_list.append(g)

    _rmtree(SUITE_ROOT / "_stage")
    (SUITE_ROOT / "holdout_manifest.json").write_text(json.dumps(manifest_list, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_holdout.json").write_text(json.dumps(gt_list, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Stage 0 smoke-verify every generated repo in a temporary work_dir
    with tempfile.TemporaryDirectory(prefix="ood2_smoke_") as tmp:
        tmp_root = Path(tmp)
        for case in manifest_list:
            wdir = tmp_root / case["case_id"]
            s0 = stage0_prepare.run_stage0(
                repo=Path(case["repo"]),
                mode=case["mode"],
                targets=[case["file"]] if case["mode"] == "stock" else None,
                work_dir=wdir,
            )
            assert s0["slice_count"] >= 1, f"Empty slices on {case['case_id']}"
            print(f"Stage0 OK: {case['case_id']} ({case['language']}/{case['mode']}) slices={s0['slice_count']} hints={s0['hint_count']}", flush=True)

    summary = {
        "total": len(manifest_list),
        "vuln": sum(1 for g in gt_list if g["vulnerable"]),
        "safe": sum(1 for g in gt_list if not g["vulnerable"]),
        "java": sum(1 for g in gt_list if g["language"] == "java"),
        "cpp_or_c": sum(1 for g in gt_list if g["language"] in {"c", "cpp"}),
        "overlap_count": 0,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
