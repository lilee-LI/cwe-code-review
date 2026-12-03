#!/usr/bin/env python3
"""Prepare 24-case RSI Round-7 suite (Dev_R7=12, Holdout_R7=12) with unused C++, C, and Java CVEs."""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r7"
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
    for gtf in list(BENCH_ROOT.glob("rsi_suite*/gt/*.json")) + list(BENCH_ROOT.glob("ood_suite_v1/gt/*.json")):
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
        patched_path = stage_dir / resolved_rel
        if not patched_path.is_file():
            raise FileNotFoundError(f"Missing patched target {resolved_rel} in {cid}")
        patched_content = patched_path.read_text(encoding="utf-8", errors="replace")
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        target_path = repo / resolved_rel
        orig_content = target_path.read_text(encoding="utf-8", errors="replace")
        if FORBIDDEN_LEAK_RE.search(orig_content):
            target_path.write_text(_scrub_java_comments(orig_content), encoding="utf-8")
        if FORBIDDEN_LEAK_RE.search(patched_content):
            patched_content = _scrub_java_comments(patched_content)
        _git_must(repo, "init")
        _git_must(repo, "config", "core.longpaths", "true")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial snapshot")
        target_path.write_text(patched_content, encoding="utf-8")
        _assert_clean_file(target_path)
        _git_must(repo, "add", resolved_rel)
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

    dev_specs: list[tuple[str, str, tuple[Any, ...], tuple[Any, ...] | None]] = [
        ("R7_DEV_JAVA_01", "cb", ("dromara__hutool_CVE-2018-17297_4.1.11", None, "stock", True), ("cb", "xwiki__xwiki-commons_CVE-2022-24897_12.6.6", None, "stock", True)),
        ("R7_DEV_JAVA_02", "cb", ("asf__commons-text_CVE-2022-42889_1.9", None, "stock", True), ("vul4j", "VUL4J-60", None, "stock", True)),
        ("R7_DEV_JAVA_03", "vul4j", ("VUL4J-12", None, "stock", True), ("vul4j", "VUL4J-50", None, "stock", True)),
        ("R7_DEV_JAVA_04", "vul4j", ("VUL4J-61", None, "stock", True), ("vul4j", "VUL4J-78", None, "stock", True)),
        ("R7_DEV_JAVA_05", "vul4j", ("VUL4J-79", None, "mr", False), ("vul4j", "VUL4J-60", None, "mr", False)),
        ("R7_DEV_JAVA_06", "cb", ("asf__commons-io_CVE-2021-29425_2.6", None, "mr", False), ("vul4j", "VUL4J-50", None, "mr", False)),
        ("R7_DEV_CPP_01", "sven", ("data_train_val/train/cwe-190.jsonl", 23, "stock", True), None),
        ("R7_DEV_CPP_02", "sven", ("data_train_val/train/cwe-787.jsonl", 8, "stock", True), None),
        ("R7_DEV_CPP_03", "sven", ("data_train_val/train/cwe-125.jsonl", 57, "mr", False), None),
        ("R7_DEV_C_01", "sven", ("data_train_val/train/cwe-416.jsonl", 6, "stock", True), None),
        ("R7_DEV_C_02", "sven", ("data_train_val/train/cwe-125.jsonl", 3, "stock", True), None),
        ("R7_DEV_C_03", "sven", ("data_train_val/train/cwe-190.jsonl", 2, "mr", False), None),
    ]

    hold_specs: list[tuple[str, str, tuple[Any, ...], tuple[Any, ...] | None]] = [
        ("R7_HOLD_JAVA_01", "vul4j", ("VUL4J-76", None, "stock", True), ("cb", "xwiki__xwiki-commons_CVE-2022-24897_12.6.6", None, "stock", True)),
        ("R7_HOLD_JAVA_02", "cb", ("SpringSource__spring-security-oauth_CVE-2018-1260_2.3.2.RELEASE", None, "stock", True), ("vul4j", "VUL4J-78", None, "stock", True)),
        ("R7_HOLD_JAVA_03", "vul4j", ("VUL4J-13", None, "stock", True), ("vul4j", "VUL4J-50", None, "stock", True)),
        ("R7_HOLD_JAVA_04", "vul4j", ("VUL4J-64", None, "stock", True), ("vul4j", "VUL4J-60", None, "stock", True)),
        ("R7_HOLD_JAVA_05", "vul4j", ("VUL4J-65", None, "mr", False), ("vul4j", "VUL4J-69", None, "mr", False)),
        ("R7_HOLD_JAVA_06", "cb", ("vert-x3__vertx-web_CVE-2018-12542_3.5.3.CR1", None, "mr", False), ("vul4j", "VUL4J-78", None, "mr", False)),
        ("R7_HOLD_CPP_01", "sven", ("data_train_val/train/cwe-787.jsonl", 34, "stock", True), None),
        ("R7_HOLD_CPP_02", "sven", ("data_train_val/train/cwe-476.jsonl", 13, "stock", True), None),
        ("R7_HOLD_CPP_03", "sven", ("data_train_val/train/cwe-125.jsonl", 48, "mr", False), None),
        ("R7_HOLD_C_01", "sven", ("data_train_val/train/cwe-787.jsonl", 5, "stock", True), None),
        ("R7_HOLD_C_02", "sven", ("data_train_val/train/cwe-476.jsonl", 3, "stock", True), None),
        ("R7_HOLD_C_03", "sven", ("data_train_val/train/cwe-190.jsonl", 3, "mr", False), None),
    ]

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

    def build_split(specs: list[tuple[str, str, tuple[Any, ...], tuple[Any, ...] | None]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        manifest_list: list[dict[str, Any]] = []
        gt_list: list[dict[str, Any]] = []
        for cid, kind, params, backup in specs:
            print(f"Building {cid} ({kind}:{params[0]})...", flush=True)
            try:
                m, g = build_one(cid, kind, params)
            except Exception as exc:
                if backup is None:
                    raise
                b_kind, *b_params = backup
                print(f"  Fallback {cid} -> {b_kind}:{b_params[0]} due to: {exc}", flush=True)
                m, g = build_one(cid, b_kind, tuple(b_params))
            if g["orig_name"] in prior_used:
                raise AssertionError(f"Overlap detected for {cid}: orig_name={g['orig_name']!r}")
            prior_used.add(g["orig_name"])
            manifest_list.append(m)
            gt_list.append(g)
        return manifest_list, gt_list

    dev_manifest, dev_gt = build_split(dev_specs)
    hold_manifest, hold_gt = build_split(hold_specs)

    _rmtree(SUITE_ROOT / "_stage")
    (SUITE_ROOT / "dev_manifest.json").write_text(json.dumps(dev_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "holdout_manifest.json").write_text(json.dumps(hold_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_dev.json").write_text(json.dumps(dev_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_holdout.json").write_text(json.dumps(hold_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Smoke-check Stage 0 on 1 Java MR + 1 C++ Stock case (written to temporary work_dir inside _stage_smoke and removed)
    smoke_dir = SUITE_ROOT / "_stage_smoke"
    for case in [dev_manifest[4], dev_manifest[6]]:
        wdir = smoke_dir / case["case_id"]
        s0 = stage0_prepare.run_stage0(
            repo=Path(case["repo"]),
            mode=case["mode"],
            targets=[case["file"]] if case["mode"] == "stock" else None,
            work_dir=wdir,
        )
        assert s0["slice_count"] >= 1, f"Empty slices on {case['case_id']}"
        print(f"Smoke OK: {case['case_id']} mode={s0['mode']} slices={s0['slice_count']} hints={s0['hint_count']} tier={s0['routing_tier']}")
    _rmtree(smoke_dir)

    summary = {
        "dev_count": len(dev_manifest),
        "dev_vuln": sum(1 for g in dev_gt if g["vulnerable"]),
        "dev_safe": sum(1 for g in dev_gt if not g["vulnerable"]),
        "holdout_count": len(hold_manifest),
        "holdout_vuln": sum(1 for g in hold_gt if g["vulnerable"]),
        "holdout_safe": sum(1 for g in hold_gt if not g["vulnerable"]),
        "overlap_count": 0,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
