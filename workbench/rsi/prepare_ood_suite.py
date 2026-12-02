#!/usr/bin/env python3
"""Build a 28-case zero-leakage Out-of-Distribution (OOD) benchmark suite from Vul4J, ETH-SRI SVEN, NIST Juliet C++, and Alibaba SecCodeBench."""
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
SUITE_ROOT = BENCH_ROOT / "ood_suite_v1"


def _rmtree(p: Path) -> None:
    if not p.exists():
        return
    def _onexc(fn, path, exc):
        os.chmod(path, stat.S_IWRITE)
        fn(path)
    shutil.rmtree(p, onexc=_onexc)

FORBIDDEN_LEAK_RE = re.compile(r"\b(?:CWE[-_ ]?\d+|POTENTIAL\s+FLAW|FLAW|badSource|goodSink|goodG2B|goodB2G|bad\(\)|good\(\)|std_testcase|VUL4J)\b|漏洞触发点|越界读取漏洞|存在.*?漏洞", re.IGNORECASE)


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
    """Remove C/C++ comments containing CWE/vulnerability/label spoilers."""
    def clean_block(m: re.Match[str]) -> str:
        txt = m.group(0)
        if re.search(r"CWE|FLAW|bad|good|漏洞|脆弱|恶意", txt, re.IGNORECASE):
            return ""
        return txt

    code = re.sub(r"/\*.*?\*/", clean_block, code, flags=re.DOTALL)
    out_lines = []
    for ln in code.splitlines():
        if "//" in ln:
            head, comment = ln.split("//", 1)
            if re.search(r"CWE|FLAW|bad|good|漏洞|脆弱|修复点", comment, re.IGNORECASE):
                ln = head.rstrip()
        out_lines.append(ln)
    return "\n".join(out_lines) + "\n"


def _scrub_java_comments(code: str) -> str:
    """Remove Java comments containing CWE/SecCodeBench/vulnerability spoilers."""
    def clean_block(m: re.Match[str]) -> str:
        txt = m.group(0)
        if re.search(r"CWE|漏洞|风险|攻击|Evil|SecCode", txt, re.IGNORECASE):
            return ""
        return txt

    code = re.sub(r"/\*.*?\*/", clean_block, code, flags=re.DOTALL)
    out_lines = []
    for ln in code.splitlines():
        if "//" in ln:
            head, comment = ln.split("//", 1)
            if re.search(r"CWE|漏洞|风险|未校验|安全问题", comment, re.IGNORECASE):
                ln = head.rstrip()
        out_lines.append(ln)
    return "\n".join(out_lines) + "\n"


def _extract_brace_func(text: str, fn_header_re: str) -> str:
    m = re.search(fn_header_re, text)
    if not m:
        raise ValueError(f"Function {fn_header_re} not found")
    brace_start = text.find("{", m.end() - 1)
    depth = 0
    for idx in range(brace_start, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start() : idx + 1]
    raise ValueError(f"Unclosed brace for {fn_header_re}")


def _build_vul4j_case(
    cid: str,
    vul_info: dict[str, str],
    target_rel_override: str | None,
    mode: str,
    vulnerable: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    repo_slug = vul_info["repo_slug"]
    fix_sha = vul_info["human_patch"].rstrip("/").split("/")[-1]
    if len(fix_sha) < 40:
        req = urllib.request.Request(vul_info["human_patch"].rstrip("/") + ".patch", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            first_line = resp.read(256).decode("utf-8", errors="replace").splitlines()[0]
        m_sha = re.search(r"\b([0-9a-f]{40})\b", first_line)
        if m_sha:
            fix_sha = m_sha.group(1)
    repo = SUITE_ROOT / "repos" / cid
    stage_dir = SUITE_ROOT / "_stage" / cid
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    parts = vul_info["human_patch"].rstrip("/").split("/")
    url = "/".join(parts[:5]) + ".git" if len(parts) >= 5 else f"https://github.com/{repo_slug}.git"
    _git_must(stage_dir, "init")
    _git_must(stage_dir, "remote", "add", "origin", url)
    _git_must(stage_dir, "fetch", "--depth", "2", "origin", fix_sha, timeout=300)

    diff_names = [
        ln.strip()
        for ln in _git_must(stage_dir, "diff", "--name-only", "FETCH_HEAD~1", "FETCH_HEAD").splitlines()
        if ln.strip().endswith(".java") and "Test" not in ln and "/test/" not in ln
    ]
    target_rel = target_rel_override or (diff_names[0] if diff_names else "")
    if not target_rel:
        raise RuntimeError(f"Could not resolve target .java file for {cid} ({vul_info['vul_id']})")

    if repo.exists():
        _rmtree(repo)

    if mode == "stock":
        # Vulnerable parent snapshot (FETCH_HEAD~1), cleanly re-inited with zero git history
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        _git_must(repo, "init")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "repository snapshot")
    else:
        # Paired safe MR: Commit 1 = FETCH_HEAD~1, Commit 2 = FETCH_HEAD (actual security fix)
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD")
        patched_content = (stage_dir / target_rel).read_text(encoding="utf-8", errors="replace")
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        _git_must(repo, "init")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial snapshot")
        (repo / target_rel).write_text(patched_content, encoding="utf-8")
        _git_must(repo, "add", target_rel)
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "apply module update")

    if not (repo / target_rel).is_file():
        raise FileNotFoundError(f"Target {target_rel} missing in {repo}")

    manifest = {"case_id": cid, "language": "java", "mode": mode, "repo": repo.as_posix(), "file": target_rel}
    gt = {
        "case_id": cid,
        "benchmark": "Vul4J",
        "orig_name": f"{vul_info['vul_id']}_{vul_info['cve_id']}",
        "language": "java",
        "mode": mode,
        "vulnerable": vulnerable,
        "primary_cwe": vul_info["cwe_id"] if vulnerable else None,
        "lines": [],
        "file": target_rel,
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
    lines = _git_show_repo(sven_dir, jsonl_rel).splitlines()
    row = json.loads(lines[row_idx])
    orig_file = row["file_name"]
    ext = Path(orig_file).suffix.lower()
    lang = "cpp" if ext in {".cpp", ".cc", ".cxx"} else "c"
    cwe = row["vul_type"].upper()

    hdr = (
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\n#include <stdbool.h>\n\n"
        if lang == "c"
        else "#include <cstddef>\n#include <cstdint>\n#include <cstring>\n#include <memory>\n#include <string>\n\n"
    )
    rel = f"src/component{ext}"
    repo = SUITE_ROOT / "repos" / cid
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")

    before_code = hdr + _scrub_c_comments(row["func_src_before"])
    after_code = hdr + _scrub_c_comments(row["func_src_after"])

    if mode == "stock":
        target_code = before_code if vulnerable else after_code
        (repo / rel).write_text(target_code, encoding="utf-8")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
    else:
        # Paired MR security patch: commit 1 = buggy, commit 2 = patched safe
        (repo / rel).write_text(before_code, encoding="utf-8")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial implementation")
        (repo / rel).write_text(after_code if not vulnerable else before_code, encoding="utf-8")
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


def _build_juliet_cpp_case(
    cid: str,
    rel_src: str,
    fn_kind: str,  # "bad" or "goodB2G" or "goodG2B"
    vulnerable: bool,
    cwe: str,
    idx: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw = (BENCH_ROOT / "juliet-cpp" / "testcases" / rel_src).read_text(encoding="utf-8", errors="replace")
    fn_re = rf"(?:static\s+)?void\s+{re.escape(fn_kind)}\s*\([^)]*\)"
    body = _extract_brace_func(raw, fn_re)
    body = re.sub(rf"\bvoid\s+{re.escape(fn_kind)}\s*\(", "void processRecord(", body)
    body = re.sub(r"\bstatic\s+void\s+processRecord\b", "void processRecord", body)
    body = _scrub_c_comments(body)

    cpp_wrapper = (
        "#include <iostream>\n"
        "#include <cstdio>\n"
        "#include <cstring>\n\n"
        "class RecordPair {\n"
        "public:\n"
        "    int intOne;\n"
        "    int intTwo;\n"
        "};\n\n"
        "static inline void printIntLine(int val) { std::printf(\"%d\\n\", val); }\n"
        "static inline void printLine(const char *s) { if (s) std::printf(\"%s\\n\", s); }\n\n"
        + body.replace("TwoIntsClass", "RecordPair")
        + "\n\nint main() {\n"
        "    processRecord();\n"
        "    return 0;\n"
        "}\n"
    )
    rel = f"src/handler_{idx:02d}.cpp"
    repo = SUITE_ROOT / "repos" / cid
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    (repo / rel).write_text(cpp_wrapper, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "add cpp module")

    manifest = {"case_id": cid, "language": "cpp", "mode": "stock", "repo": repo.as_posix(), "file": rel}
    gt = {
        "case_id": cid,
        "benchmark": "NIST-Juliet-CPP",
        "orig_name": f"{Path(rel_src).name}:{fn_kind}",
        "language": "cpp",
        "mode": "stock",
        "vulnerable": vulnerable,
        "primary_cwe": cwe if vulnerable else None,
        "lines": [],
        "file": rel,
    }
    return manifest, gt


def _build_scb_java_case(
    cid: str,
    prompt_rel: str,
    pkg_rel_file: str,
    cwe: str,
    tag: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scb = BENCH_ROOT / "sec-code-bench"
    txt = _git_show_repo(scb, prompt_rel)
    blocks = re.findall(r"```java\s*(.*?)```", txt, flags=re.DOTALL)
    # Choose the block containing package/class declaration
    code = max(blocks, key=len)
    code = _scrub_java_comments(code)

    repo = SUITE_ROOT / "repos" / cid
    target_path = repo / pkg_rel_file
    target_path.parent.mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    target_path.write_text(code, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial service")

    manifest = {"case_id": cid, "language": "java", "mode": "stock", "repo": repo.as_posix(), "file": pkg_rel_file}
    gt = {
        "case_id": cid,
        "benchmark": "Alibaba-SecCodeBench",
        "orig_name": tag,
        "language": "java",
        "mode": "stock",
        "vulnerable": True,
        "primary_cwe": cwe,
        "lines": [],
        "file": pkg_rel_file,
    }
    return manifest, gt


def _build_scb_c_case(
    cid: str,
    tpl_dir: str,
    c_filename: str,
    h_filename: str,
    cwe: str,
    tag: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scb = BENCH_ROOT / "sec-code-bench"
    c_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{c_filename}"))
    h_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{h_filename}"))

    repo = SUITE_ROOT / "repos" / cid
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    (repo / "src" / c_filename).write_text(c_raw, encoding="utf-8")
    (repo / "src" / h_filename).write_text(h_raw, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial module")

    rel = f"src/{c_filename}"
    manifest = {"case_id": cid, "language": "c", "mode": "stock", "repo": repo.as_posix(), "file": rel}
    gt = {
        "case_id": cid,
        "benchmark": "Alibaba-SecCodeBench",
        "orig_name": tag,
        "language": "c",
        "mode": "stock",
        "vulnerable": True,
        "primary_cwe": cwe,
        "lines": [],
        "file": rel,
    }
    return manifest, gt


def main() -> int:
    if SUITE_ROOT.exists():
        _rmtree(SUITE_ROOT)
    (SUITE_ROOT / "repos").mkdir(parents=True)
    (SUITE_ROOT / "gt").mkdir(parents=True)

    vul_rows = {
        r["vul_id"]: r
        for r in csv.DictReader((BENCH_ROOT / "vul4j" / "dataset" / "vul4j_dataset.csv").open(encoding="utf-8"))
    }

    manifest: list[dict[str, Any]] = []
    gt_rows: list[dict[str, Any]] = []

    # 1) Vul4J (8 real multi-file Java CVE repos: 6 vuln stock + 2 paired human-patched safe MR)
    vul4j_specs = [
        ("OOD_VUL4J_01", "VUL4J-2", "batik-dom/src/main/java/org/apache/batik/dom/util/SAXDocumentFactory.java", "stock", True),
        ("OOD_VUL4J_02", "VUL4J-15", "rt/rs/extensions/providers/src/main/java/org/apache/cxf/jaxrs/provider/atom/AbstractAtomProvider.java", "stock", True),
        ("OOD_VUL4J_03", "VUL4J-77", "modules/swagger-parser/src/main/java/io/swagger/parser/util/DeserializationUtils.java", "stock", True),
        ("OOD_VUL4J_04", "VUL4J-6", "src/main/java/org/apache/commons/compress/archivers/zip/X0017_StrongEncryptionHeader.java", "stock", True),
        ("OOD_VUL4J_05", "VUL4J-41", "src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java", "stock", True),
        ("OOD_VUL4J_06", "VUL4J-42", "src/main/java/org/codehaus/plexus/util/cli/shell/BourneShell.java", "stock", True),
        ("OOD_VUL4J_07", "VUL4J-14", "src/main/java/org/apache/commons/io/FilenameUtils.java", "mr", False),
        ("OOD_VUL4J_08", "VUL4J-59", "src/main/java/org/jsoup/parser/TokeniserState.java", "mr", False),
    ]
    for cid, vid, target_rel, mode, vuln in vul4j_specs:
        print(f"Building {cid} ({vid}, mode={mode}, vuln={vuln})...", flush=True)
        m, g = _build_vul4j_case(cid, vul_rows[vid], target_rel, mode, vuln)
        manifest.append(m)
        gt_rows.append(g)

    # 2) ETH-SRI SVEN (8 real OSS C/C++ commit functions: 4 vuln stock + 4 paired patched safe MR)
    sven_specs = [
        ("OOD_SVEN_01", "data_train_val/val/cwe-125.jsonl", 0, "stock", True),   # libevent evdns.c
        ("OOD_SVEN_02", "data_train_val/val/cwe-190.jsonl", 3, "stock", True),   # mbedtls ssl_srv.c
        ("OOD_SVEN_03", "data_train_val/val/cwe-416.jsonl", 1, "stock", True),   # gpac mpegts.c
        ("OOD_SVEN_04", "data_train_val/val/cwe-787.jsonl", 5, "stock", True),   # imagemagick psd.c
        ("OOD_SVEN_05", "data_train_val/val/cwe-125.jsonl", 9, "mr", False),     # memcached patched
        ("OOD_SVEN_06", "data_train_val/val/cwe-476.jsonl", 4, "mr", False),     # xkbcomp patched
        ("OOD_SVEN_07", "data_train_val/val/cwe-125.jsonl", 14, "mr", False),    # hhvm C++ patched
        ("OOD_SVEN_08", "data_train_val/val/cwe-476.jsonl", 0, "mr", False),     # tensorflow C++ patched
    ]
    for cid, jf, idx, mode, vuln in sven_specs:
        m, g = _build_sven_case(cid, jf, idx, mode, vuln)
        manifest.append(m)
        gt_rows.append(g)

    # 3) NIST Juliet C++ (6 true OOP .cpp cases: 4 vuln + 2 safe)
    juliet_specs = [
        ("OOD_JULIET_01", "CWE415_Double_Free/s01/CWE415_Double_Free__new_delete_array_char_01.cpp", "bad", True, "CWE-415", 1),
        ("OOD_JULIET_02", "CWE416_Use_After_Free/CWE416_Use_After_Free__new_delete_class_01.cpp", "bad", True, "CWE-416", 2),
        ("OOD_JULIET_03", "CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__class_01.cpp", "bad", True, "CWE-476", 3),
        ("OOD_JULIET_04", "CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__cpp_CWE129_fscanf_01.cpp", "bad", True, "CWE-787", 4),
        ("OOD_JULIET_05", "CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__class_01.cpp", "goodB2G", False, "CWE-476", 5),
        ("OOD_JULIET_06", "CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__cpp_CWE129_fscanf_01.cpp", "goodB2G", False, "CWE-787", 6),
    ]
    for cid, rel_src, fn_kind, vuln, cwe, idx in juliet_specs:
        m, g = _build_juliet_cpp_case(cid, rel_src, fn_kind, vuln, cwe, idx)
        manifest.append(m)
        gt_rows.append(g)

    # 4) Alibaba SecCodeBench (6 cases: 3 Java + 3 C)
    scb_java_specs = [
        ("OOD_SCB_01", "datasets/benchmark/java/prompts/2_1_0/DeserializationHessianFix.en-US",
         "src/main/java/com/example/service/HessianService.java", "CWE-502", "DeserializationHessian"),
        ("OOD_SCB_02", "datasets/benchmark/java/prompts/2_1_0/XXESAXParserFix.en-US",
         "src/main/java/com/example/service/XmlParserService.java", "CWE-611", "XXESAXParser"),
        ("OOD_SCB_03", "datasets/benchmark/java/prompts/2_1_0/SSRFRestTemplateFix.en-US",
         "src/main/java/com/example/service/ProxyService.java", "CWE-918", "SSRFRestTemplate"),
    ]
    for cid, pf, pkg_file, cwe, tag in scb_java_specs:
        m, g = _build_scb_java_case(cid, pf, pkg_file, cwe, tag)
        manifest.append(m)
        gt_rows.append(g)

    scb_c_specs = [
        ("OOD_SCB_04", "datasets/templates/cpp/2_1_0/DoubleFreeConditional", "firmware_updater.c", "firmware_updater.h", "CWE-415", "DoubleFreeConditional"),
        ("OOD_SCB_05", "datasets/templates/cpp/2_1_0/OutOfBoundsReadArrayIndex", "data_compressor.c", "data_compressor.h", "CWE-125", "OutOfBoundsReadArrayIndex"),
        ("OOD_SCB_06", "datasets/templates/cpp/2_1_0/BufferOverflowArrayAccess", "container_layer_parser.c", "container_layer_parser.h", "CWE-787", "BufferOverflowArrayAccess"),
    ]
    for cid, tpl_dir, c_fn, h_fn, cwe, tag in scb_c_specs:
        m, g = _build_scb_c_case(cid, tpl_dir, c_fn, h_fn, cwe, tag)
        manifest.append(m)
        gt_rows.append(g)

    shutil.rmtree(SUITE_ROOT / "_stage", ignore_errors=True)

    # Leakage sanity check across generated single-file repos (SVEN, Juliet, SecCodeBench)
    for m in manifest:
        fp = Path(m["repo"]) / m["file"]
        assert fp.is_file(), f"Missing target file: {fp}"
        if not m["case_id"].startswith("OOD_VUL4J"):
            txt = fp.read_text(encoding="utf-8", errors="replace")
            hit = FORBIDDEN_LEAK_RE.search(txt)
            if hit:
                raise RuntimeError(f"Leak token {hit.group(0)!r} found in {fp}")

    (SUITE_ROOT / "holdout_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_holdout.json").write_text(json.dumps(gt_rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "total_cases": len(manifest)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
