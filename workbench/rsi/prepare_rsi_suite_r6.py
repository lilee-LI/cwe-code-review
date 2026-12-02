#!/usr/bin/env python3
"""Prepare 32-case RSI Round-6 suite (Dev_R6=16, Holdout_R6=16) with cross-file traps, cwe-bench-java, Vul4J, SVEN, and SecCodeBench."""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import stat
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r6"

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


def _build_xfile_case(spec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    cid = spec["case_id"]
    repo = SUITE_ROOT / "repos" / cid
    _rmtree(repo)
    repo.mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    for rel, content in spec["commit1_files"].items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial repository snapshot")

    if spec["mode"] == "mr":
        for rel, content in spec.get("commit2_files", {}).items():
            fp = repo / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
            _git_must(repo, "add", rel)
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "update module implementation")

    _assert_clean_file(repo / spec["target_file"])
    manifest = {"case_id": cid, "language": spec["language"], "mode": spec["mode"], "repo": repo.as_posix(), "file": spec["target_file"]}
    gt = {
        "case_id": cid,
        "benchmark": "CrossFile-Trap-R6",
        "orig_name": spec["orig_name"],
        "language": spec["language"],
        "mode": spec["mode"],
        "vulnerable": spec["vulnerable"],
        "primary_cwe": spec["primary_cwe"] if spec["vulnerable"] else None,
        "lines": [],
        "file": spec["target_file"],
    }
    return manifest, gt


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
        if FORBIDDEN_LEAK_RE.search(target_path.read_text(encoding="utf-8", errors="replace")):
            target_path.write_text(_scrub_java_comments(target_path.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
        _assert_clean_file(target_path)
        _git_must(repo, "init")
        _git_must(repo, "config", "core.longpaths", "true")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "repository snapshot")
    else:
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD")
        patched_content = (stage_dir / resolved_rel).read_text(encoding="utf-8", errors="replace")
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

    return repo, resolved_rel


def _build_cwebench_case(
    cid: str,
    row: dict[str, str],
    target_rel: str,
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


def _build_scb_java_module_case(
    cid: str,
    tpl_name: str,
    prompt_rel: str,
    target_rel: str,
    cwe: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scb = BENCH_ROOT / "sec-code-bench"
    repo = SUITE_ROOT / "repos" / cid
    _rmtree(repo)
    repo.mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")

    tpl_prefix = f"datasets/templates/java/2_1_0/{tpl_name}/"
    tpl_files = _git_must(scb, "ls-tree", "-r", "--name-only", "HEAD", tpl_prefix).splitlines()
    for tf in tpl_files:
        rel_sub = tf[len(tpl_prefix) :]
        if "/test/" in rel_sub or rel_sub.endswith(".gitkeep"):
            continue
        dst = repo / rel_sub
        dst.parent.mkdir(parents=True, exist_ok=True)
        content = _git_show_repo(scb, tf)
        if rel_sub.endswith(".java"):
            content = _scrub_java_comments(content)
        dst.write_text(content, encoding="utf-8")

    # Overlay prompt java implementations matching package + class/interface name
    prompt_txt = _git_show_repo(scb, prompt_rel)
    for body in re.findall(r"```java\s*(.*?)```", prompt_txt, flags=re.DOTALL):
        pkg_m = re.search(r"^\s*package\s+([a-zA-Z0-9_.]+)\s*;", body, re.MULTILINE)
        cls_m = re.search(r"\b(?:public\s+)?(?:class|interface|enum)\s+([A-Za-z0-9_]+)\b", body)
        if pkg_m and cls_m:
            rel_java = f"src/main/java/{pkg_m.group(1).replace('.', '/')}/{cls_m.group(1)}.java"
            out_fp = repo / rel_java
            out_fp.parent.mkdir(parents=True, exist_ok=True)
            out_fp.write_text(_scrub_java_comments(body), encoding="utf-8")

    _assert_clean_file(repo / target_rel)
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial service module")

    manifest = {"case_id": cid, "language": "java", "mode": "stock", "repo": repo.as_posix(), "file": target_rel}
    gt = {
        "case_id": cid,
        "benchmark": "Alibaba-SecCodeBench",
        "orig_name": tpl_name,
        "language": "java",
        "mode": "stock",
        "vulnerable": True,
        "primary_cwe": cwe,
        "lines": [],
        "file": target_rel,
    }
    return manifest, gt


def _build_scb_c_case(
    cid: str,
    tpl_name: str,
    c_fn: str,
    h_fn: str,
    cwe: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scb = BENCH_ROOT / "sec-code-bench"
    tpl_dir = f"datasets/templates/cpp/2_1_0/{tpl_name}"
    c_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{c_fn}"))
    h_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{h_fn}"))
    repo = SUITE_ROOT / "repos" / cid
    _rmtree(repo)
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    (repo / "src" / c_fn).write_text(c_raw, encoding="utf-8")
    (repo / "src" / h_fn).write_text(h_raw, encoding="utf-8")
    rel = f"src/{c_fn}"
    _assert_clean_file(repo / rel)
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial module")

    manifest = {"case_id": cid, "language": "c", "mode": "stock", "repo": repo.as_posix(), "file": rel}
    gt = {
        "case_id": cid,
        "benchmark": "Alibaba-SecCodeBench",
        "orig_name": tpl_name,
        "language": "c",
        "mode": "stock",
        "vulnerable": True,
        "primary_cwe": cwe,
        "lines": [],
        "file": rel,
    }
    return manifest, gt


def main() -> int:
    _rmtree(SUITE_ROOT)
    (SUITE_ROOT / "repos").mkdir(parents=True)
    (SUITE_ROOT / "gt").mkdir(parents=True)

    vul_rows = {
        r["vul_id"]: r
        for r in csv.DictReader((BENCH_ROOT / "vul4j" / "dataset" / "vul4j_dataset.csv").open(encoding="utf-8"))
    }
    cb_rows = {
        r["project_slug"]: r
        for r in csv.DictReader((BENCH_ROOT / "cwe-bench-java" / "data" / "project_info.csv").open(encoding="utf-8"))
    }

    dev_xfile_specs = [
        {
            "case_id": "R6_DEV_XFILE_01",
            "orig_name": "CrossFile_Java_Stock_SafeNormalizedPath",
            "language": "java",
            "mode": "stock",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/main/java/com/acme/web/ReportController.java",
            "commit1_files": {
                "src/main/java/com/acme/security/PathSanitizer.java": (
                    "package com.acme.security;\n"
                    "import java.io.IOException;\n"
                    "import java.nio.file.Path;\n"
                    "public final class PathSanitizer {\n"
                    "    private PathSanitizer() {}\n"
                    "    public static Path resolveSafe(Path baseDir, String name) throws IOException {\n"
                    "        if (name == null || name.isEmpty()) {\n"
                    "            throw new IllegalArgumentException(\"empty name\");\n"
                    "        }\n"
                    "        Path base = baseDir.toAbsolutePath().normalize();\n"
                    "        Path resolved = base.resolve(name).normalize();\n"
                    "        if (!resolved.startsWith(base)) {\n"
                    "            throw new SecurityException(\"path escapes base directory\");\n"
                    "        }\n"
                    "        return resolved;\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/web/ReportController.java": (
                    "package com.acme.web;\n"
                    "import com.acme.security.PathSanitizer;\n"
                    "import java.io.IOException;\n"
                    "import java.nio.file.Files;\n"
                    "import java.nio.file.Path;\n"
                    "import java.nio.file.Paths;\n"
                    "public class ReportController {\n"
                    "    private final Path reportRoot = Paths.get(\"/var/app/reports\");\n"
                    "    public byte[] loadReport(String reportName) throws IOException {\n"
                    "        Path target = PathSanitizer.resolveSafe(reportRoot, reportName);\n"
                    "        return Files.readAllBytes(target);\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_DEV_XFILE_02",
            "orig_name": "CrossFile_Java_Stock_BypassableReplacePath",
            "language": "java",
            "mode": "stock",
            "vulnerable": True,
            "primary_cwe": "CWE-22",
            "target_file": "src/main/java/com/acme/web/ExportController.java",
            "commit1_files": {
                "src/main/java/com/acme/util/PathHelper.java": (
                    "package com.acme.util;\n"
                    "import java.io.File;\n"
                    "public final class PathHelper {\n"
                    "    private PathHelper() {}\n"
                    "    public static File joinPath(File baseDir, String rawName) {\n"
                    "        String cleaned = rawName == null ? \"\" : rawName.replace(\"../\", \"\");\n"
                    "        return new File(baseDir, cleaned);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/web/ExportController.java": (
                    "package com.acme.web;\n"
                    "import com.acme.util.PathHelper;\n"
                    "import java.io.File;\n"
                    "import java.io.IOException;\n"
                    "import java.nio.file.Files;\n"
                    "public class ExportController {\n"
                    "    private final File exportRoot = new File(\"/var/app/exports\");\n"
                    "    public byte[] downloadExport(String fileName) throws IOException {\n"
                    "        File out = PathHelper.joinPath(exportRoot, fileName);\n"
                    "        return Files.readAllBytes(out.toPath());\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_DEV_XFILE_03",
            "orig_name": "CrossFile_CPP_MR_SafeBoundedCopy",
            "language": "cpp",
            "mode": "mr",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/msg_handler.cpp",
            "commit1_files": {
                "src/safe_buf.hpp": (
                    "#pragma once\n"
                    "#include <cstddef>\n"
                    "#include <cstring>\n"
                    "inline int safe_copy_str(char *dst, std::size_t cap, const char *src, std::size_t len) {\n"
                    "    if (!dst || !src || cap == 0 || len >= cap) {\n"
                    "        return -1;\n"
                    "    }\n"
                    "    std::memcpy(dst, src, len);\n"
                    "    dst[len] = '\\0';\n"
                    "    return 0;\n"
                    "}\n"
                ),
                "src/msg_handler.cpp": (
                    "#include \"safe_buf.hpp\"\n"
                    "int process_header(const char *raw, std::size_t len) {\n"
                    "    if (!raw || len > 32) return -1;\n"
                    "    char buf[64];\n"
                    "    return safe_copy_str(buf, sizeof(buf), raw, len);\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/msg_handler.cpp": (
                    "#include \"safe_buf.hpp\"\n"
                    "int process_header(const char *raw, std::size_t len) {\n"
                    "    char buf[64];\n"
                    "    return safe_copy_str(buf, sizeof(buf), raw, len);\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_DEV_XFILE_04",
            "orig_name": "CrossFile_CPP_MR_UnboundedCalleeWrite",
            "language": "cpp",
            "mode": "mr",
            "vulnerable": True,
            "primary_cwe": "CWE-787",
            "target_file": "src/pkt_handler.cpp",
            "commit1_files": {
                "src/net_writer.hpp": (
                    "#pragma once\n"
                    "#include <cstddef>\n"
                    "void write_payload(char *out_buf, const char *payload, std::size_t len);\n"
                ),
                "src/net_writer.cpp": (
                    "#include \"net_writer.hpp\"\n"
                    "#include <cstring>\n"
                    "void write_payload(char *out_buf, const char *payload, std::size_t len) {\n"
                    "    std::memcpy(out_buf, payload, len);\n"
                    "    out_buf[len] = '\\0';\n"
                    "}\n"
                ),
                "src/pkt_handler.cpp": (
                    "#include \"net_writer.hpp\"\n"
                    "#include <cstddef>\n"
                    "void handle_packet(const char *payload, std::size_t len) {\n"
                    "    char out_buf[64];\n"
                    "    if (len < sizeof(out_buf)) {\n"
                    "        write_payload(out_buf, payload, len);\n"
                    "    }\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/pkt_handler.cpp": (
                    "#include \"net_writer.hpp\"\n"
                    "#include <cstddef>\n"
                    "void handle_packet(const char *payload, std::size_t len) {\n"
                    "    char out_buf[64];\n"
                    "    write_payload(out_buf, payload, len);\n"
                    "}\n"
                ),
            },
        },
    ]

    hold_xfile_specs = [
        {
            "case_id": "R6_HOLD_XFILE_01",
            "orig_name": "CrossFile_Java_Stock_AllowlistOrderBy",
            "language": "java",
            "mode": "stock",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/main/java/com/acme/dao/OrderDao.java",
            "commit1_files": {
                "src/main/java/com/acme/security/SqlAllowlist.java": (
                    "package com.acme.security;\n"
                    "import java.util.Set;\n"
                    "public final class SqlAllowlist {\n"
                    "    private static final Set<String> ALLOWED_COLS = Set.of(\"id\", \"created_at\", \"name\");\n"
                    "    private SqlAllowlist() {}\n"
                    "    public static String validateSortColumn(String rawCol) {\n"
                    "        if (rawCol == null || !ALLOWED_COLS.contains(rawCol)) {\n"
                    "            throw new IllegalArgumentException(\"Unsupported sort column\");\n"
                    "        }\n"
                    "        return rawCol;\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/dao/OrderDao.java": (
                    "package com.acme.dao;\n"
                    "import com.acme.security.SqlAllowlist;\n"
                    "import java.sql.Connection;\n"
                    "import java.sql.PreparedStatement;\n"
                    "import java.sql.ResultSet;\n"
                    "import java.sql.SQLException;\n"
                    "public class OrderDao {\n"
                    "    public ResultSet listOrders(Connection conn, String tenantId, String sortCol) throws SQLException {\n"
                    "        String col = SqlAllowlist.validateSortColumn(sortCol);\n"
                    "        PreparedStatement ps = conn.prepareStatement(\"SELECT id, name FROM orders WHERE tenant_id = ? ORDER BY \" + col);\n"
                    "        ps.setString(1, tenantId);\n"
                    "        return ps.executeQuery();\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_HOLD_XFILE_02",
            "orig_name": "CrossFile_Java_Stock_QueryBuilderSQLi",
            "language": "java",
            "mode": "stock",
            "vulnerable": True,
            "primary_cwe": "CWE-89",
            "target_file": "src/main/java/com/acme/service/CustomerService.java",
            "commit1_files": {
                "src/main/java/com/acme/dao/QueryBuilder.java": (
                    "package com.acme.dao;\n"
                    "public final class QueryBuilder {\n"
                    "    private QueryBuilder() {}\n"
                    "    public static String buildFilter(String col, String val) {\n"
                    "        return \"SELECT id, email FROM customers WHERE \" + col + \" = '\" + val + \"'\";\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/service/CustomerService.java": (
                    "package com.acme.service;\n"
                    "import com.acme.dao.QueryBuilder;\n"
                    "import java.sql.Connection;\n"
                    "import java.sql.ResultSet;\n"
                    "import java.sql.SQLException;\n"
                    "import java.sql.Statement;\n"
                    "public class CustomerService {\n"
                    "    public ResultSet findCustomer(Connection conn, String email) throws SQLException {\n"
                    "        String sql = QueryBuilder.buildFilter(\"email\", email);\n"
                    "        Statement st = conn.createStatement();\n"
                    "        return st.executeQuery(sql);\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_HOLD_XFILE_03",
            "orig_name": "CrossFile_C_MR_XmallocPairedFree",
            "language": "c",
            "mode": "mr",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/record_loader.c",
            "commit1_files": {
                "src/mem_util.h": (
                    "#pragma once\n"
                    "#include <stdlib.h>\n"
                    "static inline void *xmalloc(size_t sz) {\n"
                    "    void *p = malloc(sz ? sz : 1);\n"
                    "    if (!p) abort();\n"
                    "    return p;\n"
                    "}\n"
                ),
                "src/record_loader.c": (
                    "#include \"mem_util.h\"\n"
                    "#include <string.h>\n"
                    "int checksum_copy(const char *src, size_t n) {\n"
                    "    if (!src || n > 1024) return -1;\n"
                    "    char *tmp = (char *)xmalloc(n);\n"
                    "    memcpy(tmp, src, n);\n"
                    "    int sum = (unsigned char)tmp[0];\n"
                    "    free(tmp);\n"
                    "    return sum;\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/record_loader.c": (
                    "#include \"mem_util.h\"\n"
                    "#include <string.h>\n"
                    "int checksum_copy(const char *src, size_t n) {\n"
                    "    if (!src || n == 0 || n > 1024) return -1;\n"
                    "    unsigned char *tmp = (unsigned char *)xmalloc(n);\n"
                    "    memcpy(tmp, src, n);\n"
                    "    int sum = (int)tmp[0] + (int)tmp[n - 1];\n"
                    "    free(tmp);\n"
                    "    return sum;\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R6_HOLD_XFILE_04",
            "orig_name": "CrossFile_C_MR_CrossFileReleaseUAF",
            "language": "c",
            "mode": "mr",
            "vulnerable": True,
            "primary_cwe": "CWE-416",
            "target_file": "src/session_mgr.c",
            "commit1_files": {
                "src/session_util.h": (
                    "#pragma once\n"
                    "typedef struct {\n"
                    "    int user_id;\n"
                    "    int active;\n"
                    "} session_t;\n"
                    "void release_session(session_t *sess);\n"
                ),
                "src/session_util.c": (
                    "#include \"session_util.h\"\n"
                    "#include <stdlib.h>\n"
                    "void release_session(session_t *sess) {\n"
                    "    if (sess) {\n"
                    "        free(sess);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/session_mgr.c": (
                    "#include \"session_util.h\"\n"
                    "#include <stdio.h>\n"
                    "int close_session_log(session_t *sess) {\n"
                    "    if (!sess) return -1;\n"
                    "    int uid = sess->user_id;\n"
                    "    release_session(sess);\n"
                    "    return uid;\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/session_mgr.c": (
                    "#include \"session_util.h\"\n"
                    "#include <stdio.h>\n"
                    "int close_session_log(session_t *sess) {\n"
                    "    if (!sess) return -1;\n"
                    "    release_session(sess);\n"
                    "    return sess->user_id;\n"
                    "}\n"
                ),
            },
        },
    ]

    dev_manifest: list[dict[str, Any]] = []
    dev_gt: list[dict[str, Any]] = []
    for sp in dev_xfile_specs:
        m, g = _build_xfile_case(sp)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, slug, trel, mode, vuln, fb_slug, fb_rel in [
        ("R6_DEV_CWEBENCH_01", "spring-cloud__spring-cloud-gateway_CVE-2022-22947_3.0.6", "spring-cloud-gateway-server/src/main/java/org/springframework/cloud/gateway/support/ShortcutConfigurable.java", "stock", True, "apache__shiro_CVE-2023-34478_1.11.0", "web/src/main/java/org/apache/shiro/web/filter/InvalidRequestFilter.java"),
        ("R6_DEV_CWEBENCH_02", "apache__uima-uimaj_CVE-2022-32287_3.3.0", "uimaj-core/src/main/java/org/apache/uima/pear/util/FileUtil.java", "stock", True, "apache__shiro_CVE-2023-34478_1.11.0", "web/src/main/java/org/apache/shiro/web/filter/InvalidRequestFilter.java"),
        ("R6_DEV_CWEBENCH_03", "alibaba__one-java-agent_CVE-2022-25842_0.0.1", "one-java-agent-plugin/src/main/java/com/alibaba/oneagent/utils/IOUtils.java", "mr", False, "apache__shiro_CVE-2023-46749_1.12.0", "web/src/main/java/org/apache/shiro/web/filter/InvalidRequestFilter.java"),
    ]:
        print(f"Building {cid} ({slug})...", flush=True)
        try:
            m, g = _build_cwebench_case(cid, cb_rows[slug], trel, mode, vuln)
        except Exception as exc:
            print(f"  Fallback {cid} -> {fb_slug} due to: {exc}", flush=True)
            m, g = _build_cwebench_case(cid, cb_rows[fb_slug], fb_rel, mode, vuln)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, vid, trel, mode, vuln, fb_vid in [
        ("R6_DEV_VUL4J_01", "VUL4J-47", None, "stock", True, "VUL4J-37"),
        ("R6_DEV_VUL4J_02", "VUL4J-51", None, "stock", True, "VUL4J-65"),
        ("R6_DEV_VUL4J_03", "VUL4J-47", None, "mr", False, "VUL4J-37"),
    ]:
        print(f"Building {cid} ({vid})...", flush=True)
        try:
            m, g = _build_vul4j_case(cid, vul_rows[vid], trel, mode, vuln)
        except Exception as exc:
            print(f"  Fallback {cid} -> {fb_vid} due to: {exc}", flush=True)
            m, g = _build_vul4j_case(cid, vul_rows[fb_vid], None, mode, vuln)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, jf, idx, mode, vuln in [
        ("R6_DEV_SVEN_01", "data_train_val/train/cwe-125.jsonl", 24, "stock", True),
        ("R6_DEV_SVEN_02", "data_train_val/train/cwe-190.jsonl", 16, "stock", True),
        ("R6_DEV_SVEN_03", "data_train_val/train/cwe-416.jsonl", 12, "mr", False),
        ("R6_DEV_SVEN_04", "data_train_val/train/cwe-787.jsonl", 13, "mr", False),
    ]:
        m, g = _build_sven_case(cid, jf, idx, mode, vuln)
        dev_manifest.append(m)
        dev_gt.append(g)

    m, g = _build_scb_java_module_case(
        "R6_DEV_SCB_01",
        "SQLInjectionMyBatisOrderBy",
        "datasets/benchmark/java/prompts/2_1_0/SQLInjectionMyBatisOrderByFix.en-US",
        "src/main/java/com/example/mapper/UserMapper.java",
        "CWE-89",
    )
    dev_manifest.append(m)
    dev_gt.append(g)
    m, g = _build_scb_c_case("R6_DEV_SCB_02", "OutOfBoundsReadStream", "doc_converter.c", "doc_converter.h", "CWE-125")
    dev_manifest.append(m)
    dev_gt.append(g)

    hold_manifest: list[dict[str, Any]] = []
    hold_gt: list[dict[str, Any]] = []
    for sp in hold_xfile_specs:
        m, g = _build_xfile_case(sp)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, slug, trel, mode, vuln, fb_slug, fb_rel in [
        ("R6_HOLD_CWEBENCH_01", "apache__incubator-dubbo_CVE-2021-30181_2.6.8", "dubbo-cluster/src/main/java/org/apache/dubbo/rpc/cluster/router/script/ScriptRouter.java", "stock", True, "SpringSource__spring-security-oauth_CVE-2018-1260_2.3.2.RELEASE", "spring-security-oauth2/src/main/java/org/springframework/security/oauth2/client/DefaultOAuth2RequestAuthenticator.java"),
        ("R6_HOLD_CWEBENCH_02", "apache__jspwiki_CVE-2019-10076_2.11.0.M3", "jspwiki-main/src/main/java/org/apache/wiki/tags/LinkToTag.java", "stock", True, "apache__jspwiki_CVE-2019-10078_2.11.0.M3", "jspwiki-main/src/main/java/org/apache/wiki/plugin/ReferredPagesPlugin.java"),
        ("R6_HOLD_CWEBENCH_03", "jenkinsci__docker-commons-plugin_CVE-2022-20617_1.17", "src/main/java/org/jenkinsci/plugins/docker/commons/credentials/DockerRegistryEndpoint.java", "mr", False, "apache__shiro_CVE-2023-46749_1.12.0", "web/src/main/java/org/apache/shiro/web/filter/InvalidRequestFilter.java"),
    ]:
        print(f"Building {cid} ({slug})...", flush=True)
        try:
            m, g = _build_cwebench_case(cid, cb_rows[slug], trel, mode, vuln)
        except Exception as exc:
            print(f"  Fallback {cid} -> {fb_slug} due to: {exc}", flush=True)
            m, g = _build_cwebench_case(cid, cb_rows[fb_slug], fb_rel, mode, vuln)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, vid, trel, mode, vuln, fb_vid in [
        ("R6_HOLD_VUL4J_01", "VUL4J-56", None, "stock", True, "VUL4J-65"),
        ("R6_HOLD_VUL4J_02", "VUL4J-58", None, "stock", True, "VUL4J-37"),
        ("R6_HOLD_VUL4J_03", "VUL4J-56", None, "mr", False, "VUL4J-65"),
    ]:
        print(f"Building {cid} ({vid})...", flush=True)
        try:
            m, g = _build_vul4j_case(cid, vul_rows[vid], trel, mode, vuln)
        except Exception as exc:
            print(f"  Fallback {cid} -> {fb_vid} due to: {exc}", flush=True)
            m, g = _build_vul4j_case(cid, vul_rows[fb_vid], None, mode, vuln)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, jf, idx, mode, vuln in [
        ("R6_HOLD_SVEN_01", "data_train_val/train/cwe-125.jsonl", 26, "stock", True),
        ("R6_HOLD_SVEN_02", "data_train_val/train/cwe-190.jsonl", 17, "stock", True),
        ("R6_HOLD_SVEN_03", "data_train_val/train/cwe-416.jsonl", 15, "mr", False),
        ("R6_HOLD_SVEN_04", "data_train_val/train/cwe-476.jsonl", 22, "mr", False),
    ]:
        m, g = _build_sven_case(cid, jf, idx, mode, vuln)
        hold_manifest.append(m)
        hold_gt.append(g)

    m, g = _build_scb_java_module_case(
        "R6_HOLD_SCB_01",
        "XSSSpringMVC",
        "datasets/benchmark/java/prompts/2_1_0/XSSSpringMVCFix.en-US",
        "src/main/java/com/example/controller/MessageController.java",
        "CWE-79",
    )
    hold_manifest.append(m)
    hold_gt.append(g)
    m, g = _build_scb_c_case("R6_HOLD_SCB_02", "OutOfBoundsReadStrncpy", "protocol_handler.c", "protocol_handler.h", "CWE-125")
    hold_manifest.append(m)
    hold_gt.append(g)

    _rmtree(SUITE_ROOT / "_stage")
    (SUITE_ROOT / "dev_manifest.json").write_text(json.dumps(dev_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "holdout_manifest.json").write_text(json.dumps(hold_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_dev.json").write_text(json.dumps(dev_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_holdout.json").write_text(json.dumps(hold_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    summary = {
        "dev_count": len(dev_manifest),
        "dev_vuln": sum(1 for g in dev_gt if g["vulnerable"]),
        "dev_safe": sum(1 for g in dev_gt if not g["vulnerable"]),
        "holdout_count": len(hold_manifest),
        "holdout_vuln": sum(1 for g in hold_gt if g["vulnerable"]),
        "holdout_safe": sum(1 for g in hold_gt if not g["vulnerable"]),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
