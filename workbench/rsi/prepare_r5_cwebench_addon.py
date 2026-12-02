#!/usr/bin/env python3
"""Prepare and register two compact real-world cwe-bench-java CVE cases into R5 (1 Dev + 1 Extra Blind)."""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BENCH_ROOT = PROJECT_ROOT / "workbench" / "benchmarks"
CWEBENCH_CSV = BENCH_ROOT / "cwe-bench-java" / "data" / "project_info.csv"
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


def _git_must(repo: Path, *args: str, timeout: int = 300) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {res.stderr or res.stdout}")
    return res.stdout


def _load_cwebench_rows() -> dict[str, dict[str, str]]:
    with CWEBENCH_CSV.open(encoding="utf-8") as fh:
        return {r["project_slug"]: r for r in csv.DictReader(fh)}


def _normalize_cwe(cwe_raw: str) -> str:
    cwe = cwe_raw.strip().upper()
    if cwe.startswith("CWE-"):
        return f"CWE-{int(cwe.split('-')[1])}"
    return cwe


def _build_case_from_cwebench(
    case_id: str,
    row: dict[str, str],
    target_rel: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    fix_sha = row["fix_commit_ids"].split(";")[0].strip()
    git_url = row["github_url"].rstrip("/")
    if not git_url.endswith(".git"):
        git_url += ".git"

    repo = SUITE_ROOT / "repos" / case_id
    stage_dir = SUITE_ROOT / "_stage" / case_id
    _rmtree(stage_dir)
    _rmtree(repo)
    stage_dir.mkdir(parents=True, exist_ok=True)

    _git_must(stage_dir, "init")
    _git_must(stage_dir, "remote", "add", "origin", git_url)
    _git_must(stage_dir, "fetch", "--depth", "2", "origin", fix_sha, timeout=300)
    _git_must(stage_dir, "checkout", "--force", "FETCH_HEAD~1")

    _rmtree(stage_dir / ".git")
    shutil.move(str(stage_dir), str(repo))

    target_file = repo / target_rel
    if not target_file.is_file():
        raise FileNotFoundError(f"Target file missing after checkout: {target_file}")

    text = target_file.read_text(encoding="utf-8", errors="replace")
    leak_match = FORBIDDEN_LEAK_RE.search(text)
    if leak_match:
        raise AssertionError(f"Forbidden leak token {leak_match.group(0)!r} found in {target_file}")

    _git_must(repo, "init")
    _git_must(repo, "add", ".")
    _git_must(repo, "-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-m", "repository snapshot")

    manifest = {
        "case_id": case_id,
        "language": "java",
        "mode": "stock",
        "repo": repo.as_posix(),
        "file": target_rel,
    }
    gt = {
        "case_id": case_id,
        "benchmark": "cwe-bench-java",
        "orig_name": row["project_slug"],
        "language": "java",
        "mode": "stock",
        "vulnerable": True,
        "primary_cwe": _normalize_cwe(row["cwe_id"]),
        "lines": [],
        "file": target_rel,
    }
    return manifest, gt


def _upsert_json_list(path: Path, item: dict[str, Any], key: str = "case_id") -> None:
    if path.is_file():
        rows = json.loads(path.read_text(encoding="utf-8"))
    else:
        rows = []
    rows = [r for r in rows if r.get(key) != item[key]]
    rows.append(item)
    path.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    rows = _load_cwebench_rows()

    specs = [
        (
            "R5_DEV_CWEBENCH_01",
            "jenkinsci__docker-commons-plugin_CVE-2022-20617_1.17",
            "src/main/java/org/jenkinsci/plugins/docker/commons/credentials/DockerRegistryEndpoint.java",
            SUITE_ROOT / "dev_manifest.json",
            SUITE_ROOT / "gt" / "hidden_gt_dev.json",
        ),
        (
            "R5_EXTRA_CWEBENCH_01",
            "alibaba__one-java-agent_CVE-2022-25842_0.0.1",
            "one-java-agent-plugin/src/main/java/com/alibaba/oneagent/utils/IOUtils.java",
            SUITE_ROOT / "extra_manifest.json",
            SUITE_ROOT / "gt" / "hidden_gt_extra.json",
        ),
    ]

    summary: list[dict[str, Any]] = []
    for case_id, slug, target_rel, manifest_path, gt_path in specs:
        try:
            manifest, gt = _build_case_from_cwebench(case_id, rows[slug], target_rel)
        except Exception:
            if case_id == "R5_EXTRA_CWEBENCH_01":
                fallback_slug = "xerial__sqlite-jdbc_CVE-2023-32697_3.41.2.1"
                manifest, gt = _build_case_from_cwebench(
                    case_id,
                    rows[fallback_slug],
                    "src/main/java/org/sqlite/SQLiteConnection.java",
                )
            else:
                raise
        _upsert_json_list(manifest_path, manifest)
        _upsert_json_list(gt_path, gt)
        summary.append(
            {
                "case_id": case_id,
                "orig_name": gt["orig_name"],
                "primary_cwe": gt["primary_cwe"],
                "file": gt["file"],
                "line_count": len((Path(manifest["repo"]) / gt["file"]).read_text(encoding="utf-8", errors="replace").splitlines()),
            }
        )

    _rmtree(SUITE_ROOT / "_stage")
    print(json.dumps({"added": summary}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
