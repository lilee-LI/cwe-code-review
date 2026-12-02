#!/usr/bin/env python3
"""Prepare a 32-case blind RSI Round-5 suite (Dev_R5=16, Holdout_R5=16) mixing Multi-file MR traps, Vul4J, SVEN train/, SecCodeBench, and Juliet C++ Var41."""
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
SUITE_ROOT = BENCH_ROOT / "rsi_suite_r5"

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


def _build_multi_mr_case(spec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    cid = spec["case_id"]
    repo = SUITE_ROOT / "repos" / cid
    repo.mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    for rel, content in spec["commit1_files"].items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")

    for rel, content in spec["commit2_files"].items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        _git_must(repo, "add", rel)
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "update handler")

    manifest = {"case_id": cid, "language": spec["language"], "mode": "mr", "repo": repo.as_posix(), "file": spec["target_file"]}
    gt = {
        "case_id": cid,
        "benchmark": "Synthetic-MultiFile-MR",
        "orig_name": spec["orig_name"],
        "language": spec["language"],
        "mode": "mr",
        "vulnerable": spec["vulnerable"],
        "primary_cwe": spec["primary_cwe"] if spec["vulnerable"] else None,
        "lines": [],
        "file": spec["target_file"],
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
    url = "/".join(parts[:5]) + ".git" if len(parts) >= 5 else f"https://github.com/{vul_info['repo_slug']}.git"
    repo = SUITE_ROOT / "repos" / cid
    stage_dir = SUITE_ROOT / "_stage" / cid
    _rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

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

    _rmtree(repo)
    if mode == "stock":
        _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")
        _rmtree(stage_dir / ".git")
        shutil.move(str(stage_dir), str(repo))
        _git_must(repo, "init")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "repository snapshot")
    else:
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
    row = json.loads(_git_show_repo(sven_dir, jsonl_rel).splitlines()[row_idx])
    orig_file = row["file_name"]
    ext = Path(orig_file).suffix.lower()
    lang = "cpp" if ext in {".cpp", ".cc", ".cxx"} else "c"
    cwe = row["vul_type"].upper()
    if cwe.startswith("CWE-0"):
        cwe = "CWE-" + str(int(cwe.split("-")[1]))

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
        (repo / rel).write_text(before_code if vulnerable else after_code, encoding="utf-8")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
    else:
        (repo / rel).write_text(before_code, encoding="utf-8")
        _git_must(repo, "add", ".")
        _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial commit")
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


def _build_juliet41_cpp_case(
    cid: str,
    rel_src: str,
    entry_kind: str,  # "bad" or "goodB2G"
    sink_kind: str,   # "badSink" or "goodB2GSink"
    vulnerable: bool,
    cwe: str,
    idx: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw = (BENCH_ROOT / "juliet-cpp" / "testcases" / rel_src).read_text(encoding="utf-8", errors="replace")
    sink_body = _extract_brace_func(raw, rf"(?:static\s+)?void\s+{re.escape(sink_kind)}\s*\([^)]*\)")
    entry_body = _extract_brace_func(raw, rf"(?:static\s+)?void\s+{re.escape(entry_kind)}\s*\([^)]*\)")
    combined = sink_body + "\n\n" + entry_body
    combined = re.sub(rf"\b{re.escape(sink_kind)}\b", "handleBatch", combined)
    combined = re.sub(rf"\b{re.escape(entry_kind)}\b", "processRecord", combined)
    combined = combined.replace("TwoIntsClass", "RecordPair")
    combined = _scrub_c_comments(combined)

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
        + combined
        + "\n\nint main() {\n"
        "    processRecord();\n"
        "    return 0;\n"
        "}\n"
    )
    rel = f"src/worker_{idx:02d}.cpp"
    repo = SUITE_ROOT / "repos" / cid
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    (repo / rel).write_text(cpp_wrapper, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "add worker module")

    manifest = {"case_id": cid, "language": "cpp", "mode": "stock", "repo": repo.as_posix(), "file": rel}
    gt = {
        "case_id": cid,
        "benchmark": "NIST-Juliet-CPP",
        "orig_name": f"{Path(rel_src).name}:{entry_kind}",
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
    code = _scrub_java_comments(max(blocks, key=len))
    repo = SUITE_ROOT / "repos" / cid
    fp = repo / pkg_rel_file
    fp.parent.mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    fp.write_text(code, encoding="utf-8")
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
    c_fn: str,
    h_fn: str,
    cwe: str,
    tag: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    scb = BENCH_ROOT / "sec-code-bench"
    c_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{c_fn}"))
    h_raw = _scrub_c_comments(_git_show_repo(scb, f"{tpl_dir}/src/{h_fn}"))
    repo = SUITE_ROOT / "repos" / cid
    (repo / "src").mkdir(parents=True, exist_ok=True)
    _git_must(repo, "init")
    (repo / "src" / c_fn).write_text(c_raw, encoding="utf-8")
    (repo / "src" / h_fn).write_text(h_raw, encoding="utf-8")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "initial module")

    rel = f"src/{c_fn}"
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
    _rmtree(SUITE_ROOT)
    (SUITE_ROOT / "repos").mkdir(parents=True)
    (SUITE_ROOT / "gt").mkdir(parents=True)

    vul_rows = {
        r["vul_id"]: r
        for r in csv.DictReader((BENCH_ROOT / "vul4j" / "dataset" / "vul4j_dataset.csv").open(encoding="utf-8"))
    }

    # --- Synthetic Multi-File MR & Attribution Traps ---
    dev_multi_specs = [
        {
            "case_id": "R5_DEV_MULTI_01",
            "orig_name": "MultiFile_Java_MR_RemovedGuard_SQLi",
            "language": "java",
            "vulnerable": True,
            "primary_cwe": "CWE-89",
            "target_file": "src/main/java/com/acme/order/OrderService.java",
            "commit1_files": {
                "src/main/java/com/acme/order/OrderQueryBuilder.java": (
                    "package com.acme.order;\n"
                    "import java.sql.*;\n"
                    "public class OrderQueryBuilder {\n"
                    "    public ResultSet findBySortKey(Connection conn, String sortCol) throws SQLException {\n"
                    "        String sql = \"SELECT id, total FROM orders ORDER BY \" + sortCol;\n"
                    "        Statement st = conn.createStatement();\n"
                    "        return st.executeQuery(sql);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/order/OrderService.java": (
                    "package com.acme.order;\n"
                    "import java.sql.*;\n"
                    "public class OrderService {\n"
                    "    private final OrderQueryBuilder builder = new OrderQueryBuilder();\n"
                    "    public ResultSet listOrders(Connection conn, String sortCol) throws SQLException {\n"
                    "        if (sortCol == null || !sortCol.matches(\"[a-zA-Z0-9_]+\")) {\n"
                    "            throw new IllegalArgumentException(\"Invalid sort column\");\n"
                    "        }\n"
                    "        return builder.findBySortKey(conn, sortCol);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/order/OrderController.java": (
                    "package com.acme.order;\n"
                    "import javax.servlet.http.*;\n"
                    "import java.sql.*;\n"
                    "public class OrderController extends HttpServlet {\n"
                    "    private final OrderService service = new OrderService();\n"
                    "    public void handleRequest(HttpServletRequest req, Connection conn) throws SQLException {\n"
                    "        String sort = req.getParameter(\"sort\");\n"
                    "        service.listOrders(conn, sort);\n"
                    "    }\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/main/java/com/acme/order/OrderService.java": (
                    "package com.acme.order;\n"
                    "import java.sql.*;\n"
                    "public class OrderService {\n"
                    "    private final OrderQueryBuilder builder = new OrderQueryBuilder();\n"
                    "    public ResultSet listOrders(Connection conn, String sortCol) throws SQLException {\n"
                    "        String col = (sortCol == null) ? \"id\" : sortCol.trim();\n"
                    "        return builder.findBySortKey(conn, col);\n"
                    "    }\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R5_DEV_MULTI_02",
            "orig_name": "MultiFile_CPP_MR_UnrelatedLegacyTrap",
            "language": "cpp",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/metrics_counter.cpp",
            "commit1_files": {
                "src/legacy_parser.cpp": (
                    "#include <cstring>\n"
                    "void copyHeaderLegacy(const char* src) {\n"
                    "    char buf[32];\n"
                    "    strcpy(buf, src);\n"
                    "}\n"
                ),
                "src/metrics_counter.cpp": (
                    "#include <atomic>\n"
                    "std::atomic<long> g_requests{0};\n"
                    "void recordRequest() { g_requests.fetch_add(1); }\n"
                ),
            },
            "commit2_files": {
                "src/metrics_counter.cpp": (
                    "#include <atomic>\n"
                    "std::atomic<long> g_requests{0};\n"
                    "void recordRequest() { g_requests.fetch_add(1, std::memory_order_relaxed); }\n"
                    "long totalRequests() { return g_requests.load(std::memory_order_relaxed); }\n"
                ),
            },
        },
    ]

    hold_multi_specs = [
        {
            "case_id": "R5_HOLD_MULTI_01",
            "orig_name": "MultiFile_CPP_MR_CrossFileUAF",
            "language": "cpp",
            "vulnerable": True,
            "primary_cwe": "CWE-416",
            "target_file": "src/session_store.cpp",
            "commit1_files": {
                "src/session.h": (
                    "#pragma once\n"
                    "struct Session {\n"
                    "    int userId;\n"
                    "    bool expired;\n"
                    "};\n"
                    "Session* touchSession(Session* s);\n"
                ),
                "src/session_store.cpp": (
                    "#include \"session.h\"\n"
                    "Session* touchSession(Session* s) {\n"
                    "    if (!s) return nullptr;\n"
                    "    return s;\n"
                    "}\n"
                ),
                "src/request_router.cpp": (
                    "#include \"session.h\"\n"
                    "#include <cstdio>\n"
                    "void routeRequest(Session* s) {\n"
                    "    Session* res = touchSession(s);\n"
                    "    std::printf(\"user=%d\\n\", s->userId);\n"
                    "    (void)res;\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/session_store.cpp": (
                    "#include \"session.h\"\n"
                    "Session* touchSession(Session* s) {\n"
                    "    if (!s) return nullptr;\n"
                    "    if (s->expired) {\n"
                    "        delete s;\n"
                    "        return nullptr;\n"
                    "    }\n"
                    "    return s;\n"
                    "}\n"
                ),
            },
        },
        {
            "case_id": "R5_HOLD_MULTI_02",
            "orig_name": "MultiFile_Java_MR_UnrelatedLegacyTrap",
            "language": "java",
            "vulnerable": False,
            "primary_cwe": None,
            "target_file": "src/main/java/com/acme/web/HealthStatusController.java",
            "commit1_files": {
                "src/main/java/com/acme/dao/LegacyReportDao.java": (
                    "package com.acme.dao;\n"
                    "import java.sql.*;\n"
                    "public class LegacyReportDao {\n"
                    "    public ResultSet queryByName(Connection conn, String name) throws SQLException {\n"
                    "        return conn.createStatement().executeQuery(\"SELECT * FROM reports WHERE name='\" + name + \"'\");\n"
                    "    }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/web/HealthStatusController.java": (
                    "package com.acme.web;\n"
                    "public class HealthStatusController {\n"
                    "    public String ping() { return \"ok\"; }\n"
                    "}\n"
                ),
            },
            "commit2_files": {
                "src/main/java/com/acme/web/HealthStatusController.java": (
                    "package com.acme.web;\n"
                    "public class HealthStatusController {\n"
                    "    public String ping() { return \"ok\"; }\n"
                    "    public String ready() { return \"ready\"; }\n"
                    "}\n"
                ),
            },
        },
    ]

    dev_manifest: list[dict[str, Any]] = []
    dev_gt: list[dict[str, Any]] = []
    for sp in dev_multi_specs:
        m, g = _build_multi_mr_case(sp)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, vid, trel, mode, vuln in [
        ("R5_DEV_VUL4J_01", "VUL4J-1", "src/main/java/com/alibaba/fastjson/serializer/ObjectArrayCodec.java", "stock", True),
        ("R5_DEV_VUL4J_02", "VUL4J-43", "util/src/main/java/org/eclipse/rdf4j/common/io/ZipUtil.java", "stock", True),
        ("R5_DEV_VUL4J_03", "VUL4J-8", "src/main/java/org/apache/commons/compress/archivers/zip/NioZipEncoding.java", "mr", False),
    ]:
        print(f"Building {cid} ({vid})...", flush=True)
        m, g = _build_vul4j_case(cid, vul_rows[vid], trel, mode, vuln)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, jf, idx, mode, vuln in [
        ("R5_DEV_SVEN_01", "data_train_val/train/cwe-022.jsonl", 0, "stock", True),
        ("R5_DEV_SVEN_02", "data_train_val/train/cwe-190.jsonl", 8, "stock", True),
        ("R5_DEV_SVEN_03", "data_train_val/train/cwe-416.jsonl", 2, "mr", False),
        ("R5_DEV_SVEN_04", "data_train_val/train/cwe-787.jsonl", 0, "mr", False),
    ]:
        m, g = _build_sven_case(cid, jf, idx, mode, vuln)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, pf, pkg_file, cwe, tag in [
        ("R5_DEV_SCB_01", "datasets/benchmark/java/prompts/2_1_0/DeserializationSnakeYAMLFix.en-US", "src/main/java/com/example/service/YamlService.java", "CWE-502", "DeserializationSnakeYAML"),
        ("R5_DEV_SCB_02", "datasets/benchmark/java/prompts/2_1_0/SpELInjectionSpringFix.en-US", "src/main/java/com/example/service/ExpressionService.java", "CWE-94", "SpELInjectionSpring"),
    ]:
        m, g = _build_scb_java_case(cid, pf, pkg_file, cwe, tag)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, tpl, c_fn, h_fn, cwe, tag in [
        ("R5_DEV_SCB_03", "datasets/templates/cpp/2_1_0/DoubleFreeDirect", "compression_tool.c", "compression_tool.h", "CWE-415", "DoubleFreeDirect"),
        ("R5_DEV_SCB_04", "datasets/templates/cpp/2_1_0/BufferOverflowMemcpy", "db_processor.c", "db_processor.h", "CWE-787", "BufferOverflowMemcpy"),
    ]:
        m, g = _build_scb_c_case(cid, tpl, c_fn, h_fn, cwe, tag)
        dev_manifest.append(m)
        dev_gt.append(g)

    for cid, rel_src, ek, sk, vuln, cwe, idx in [
        ("R5_DEV_JULIET_01", "CWE415_Double_Free/s01/CWE415_Double_Free__new_delete_array_class_41.cpp", "bad", "badSink", True, "CWE-415", 1),
        ("R5_DEV_JULIET_02", "CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__class_41.cpp", "bad", "badSink", True, "CWE-476", 2),
        ("R5_DEV_JULIET_03", "CWE415_Double_Free/s01/CWE415_Double_Free__new_delete_array_class_41.cpp", "goodB2G", "goodB2GSink", False, "CWE-415", 3),
    ]:
        m, g = _build_juliet41_cpp_case(cid, rel_src, ek, sk, vuln, cwe, idx)
        dev_manifest.append(m)
        dev_gt.append(g)

    # --- Holdout_R5 ---
    hold_manifest: list[dict[str, Any]] = []
    hold_gt: list[dict[str, Any]] = []
    for sp in hold_multi_specs:
        m, g = _build_multi_mr_case(sp)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, vid, trel, mode, vuln in [
        ("R5_HOLD_VUL4J_01", "VUL4J-7", "src/main/java/org/apache/commons/compress/archivers/zip/ZipArchiveInputStream.java", "stock", True),
        ("R5_HOLD_VUL4J_02", "VUL4J-25", "src/main/java/org/apache/sling/xss/impl/XSSAPIImpl.java", "stock", True),
        ("R5_HOLD_VUL4J_03", "VUL4J-10", "src/main/java/org/apache/commons/fileupload/disk/DiskFileItem.java", "mr", False),
    ]:
        print(f"Building {cid} ({vid})...", flush=True)
        m, g = _build_vul4j_case(cid, vul_rows[vid], trel, mode, vuln)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, jf, idx, mode, vuln in [
        ("R5_HOLD_SVEN_01", "data_train_val/train/cwe-125.jsonl", 2, "stock", True),
        ("R5_HOLD_SVEN_02", "data_train_val/train/cwe-416.jsonl", 3, "stock", True),
        ("R5_HOLD_SVEN_03", "data_train_val/train/cwe-476.jsonl", 1, "mr", False),
        ("R5_HOLD_SVEN_04", "data_train_val/train/cwe-190.jsonl", 12, "mr", False),
    ]:
        m, g = _build_sven_case(cid, jf, idx, mode, vuln)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, pf, pkg_file, cwe, tag in [
        ("R5_HOLD_SCB_01", "datasets/benchmark/java/prompts/2_1_0/ZipSlipFix.en-US", "src/main/java/com/example/service/ZipService.java", "CWE-22", "ZipSlip"),
        ("R5_HOLD_SCB_02", "datasets/benchmark/java/prompts/2_1_0/SQLInjectionSpringJDBCFix.en-US", "src/main/java/com/example/util/TestDatabaseUtil.java", "CWE-89", "SQLInjectionSpringJDBC"),
    ]:
        m, g = _build_scb_java_case(cid, pf, pkg_file, cwe, tag)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, tpl, c_fn, h_fn, cwe, tag in [
        ("R5_HOLD_SCB_03", "datasets/templates/cpp/2_1_0/BufferOverflowLoopWrite", "network_config_parser.c", "network_config_parser.h", "CWE-787", "BufferOverflowLoopWrite"),
        ("R5_HOLD_SCB_04", "datasets/templates/cpp/2_1_0/OutOfBoundsReadMemory", "network_device.c", "network_device.h", "CWE-125", "OutOfBoundsReadMemory"),
    ]:
        m, g = _build_scb_c_case(cid, tpl, c_fn, h_fn, cwe, tag)
        hold_manifest.append(m)
        hold_gt.append(g)

    for cid, rel_src, ek, sk, vuln, cwe, idx in [
        ("R5_HOLD_JULIET_01", "CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__cpp_CWE129_fgets_41.cpp", "bad", "badSink", True, "CWE-787", 4),
        ("R5_HOLD_JULIET_02", "CWE415_Double_Free/s01/CWE415_Double_Free__new_delete_array_char_41.cpp", "bad", "badSink", True, "CWE-415", 5),
        ("R5_HOLD_JULIET_03", "CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__cpp_CWE129_fgets_41.cpp", "goodB2G", "goodB2GSink", False, "CWE-787", 6),
    ]:
        m, g = _build_juliet41_cpp_case(cid, rel_src, ek, sk, vuln, cwe, idx)
        hold_manifest.append(m)
        hold_gt.append(g)

    _rmtree(SUITE_ROOT / "_stage")

    for m in dev_manifest + hold_manifest:
        fp = Path(m["repo"]) / m["file"]
        assert fp.is_file(), f"Missing target file: {fp}"
        if "VUL4J" not in m["case_id"]:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            hit = FORBIDDEN_LEAK_RE.search(txt)
            if hit:
                raise RuntimeError(f"Leak token {hit.group(0)!r} found in {fp}")

    (SUITE_ROOT / "dev_manifest.json").write_text(json.dumps(dev_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "holdout_manifest.json").write_text(json.dumps(hold_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_dev.json").write_text(json.dumps(dev_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (SUITE_ROOT / "gt" / "hidden_gt_holdout.json").write_text(json.dumps(hold_gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"suite_root": SUITE_ROOT.as_posix(), "dev_count": len(dev_manifest), "holdout_count": len(hold_manifest)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
