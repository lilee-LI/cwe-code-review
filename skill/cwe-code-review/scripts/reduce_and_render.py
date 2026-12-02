#!/usr/bin/env python3
"""Stage 6: Canonical Candidate Reducer + Review Comment List (Markdown & JSON) Renderer."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "configs" / "cwe_catalog.json"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
ALLOWED_CONFIRMED_VERDICTS = {"CONFIRMED_STATIC", "CONFIRMED"}
INLINE_IGNORE_RE = re.compile(r"cwe-ignore\s*:\s*(ALL|CWE-\d+(?:\s*,\s*CWE-\d+)*)", re.IGNORECASE)
SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int, tolerance: int = 3) -> bool:
    return not (a_end + tolerance < b_start or b_end + tolerance < a_start)


def _compute_fingerprint(rel_file: str, start_line: int, cwe: str) -> str:
    payload = f"{rel_file}:{start_line}:{cwe}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _load_repo_ignores(repo_root: Path | None) -> list[dict[str, Any]]:
    if not repo_root or not repo_root.is_dir():
        return []
    ignore_path = repo_root / ".cwe-review-ignore.json"
    if not ignore_path.is_file():
        return []
    try:
        doc = json.loads(ignore_path.read_text(encoding="utf-8"))
        rules = doc.get("suppressions", [])
        return rules if isinstance(rules, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _match_suppression_rule(
    rule: dict[str, Any],
    rel_file: str,
    cwe: str,
    start_line: int,
    symbol: str,
) -> bool:
    r_file = str(rule.get("file", "")).strip()
    if r_file and r_file != "*":
        r_norm = Path(r_file).as_posix().lstrip("./")
        if r_norm != rel_file and not fnmatch.fnmatch(rel_file, r_norm):
            return False

    r_cwe = str(rule.get("cwe", "")).strip().upper()
    if r_cwe and r_cwe not in {"*", "ALL"} and r_cwe != cwe:
        return False

    r_line = rule.get("line")
    if r_line is not None and r_line != "*":
        if int(r_line) != start_line:
            return False

    r_sym = str(rule.get("symbol", "")).strip()
    if r_sym and r_sym != "*" and r_sym != symbol:
        return False

    return True


def _check_inline_ignore(
    repo_root: Path | None,
    rel_file: str,
    root_line: int,
    sink_line: int,
    cwe: str,
    file_cache: dict[str, list[str]],
) -> str | None:
    if not repo_root or not rel_file:
        return None
    if rel_file not in file_cache:
        fpath = repo_root / rel_file
        if not fpath.is_file():
            file_cache[rel_file] = []
        else:
            file_cache[rel_file] = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    flines = file_cache[rel_file]
    if not flines:
        return None

    check_lines = {root_line, root_line - 1}
    if sink_line > 0:
        check_lines.add(sink_line)
    for ln in sorted(check_lines):
        if 1 <= ln <= len(flines):
            m = INLINE_IGNORE_RE.search(flines[ln - 1])
            if m:
                tokens = {tok.strip().upper() for tok in m.group(1).split(",")}
                if "ALL" in tokens or cwe in tokens:
                    return f"inline cwe-ignore at L{ln} ({m.group(1)})"
    return None


def reduce_candidates(
    candidates_doc: dict[str, Any],
    grounding_report: dict[str, Any] | None = None,
    intake: dict[str, Any] | None = None,
    min_confidence: float = 0.65,
    repo_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    grounding_map = {
        r["candidate_id"]: r for r in (grounding_report or {}).get("results", [])
    }
    mode = (intake or {}).get("mode", candidates_doc.get("mode", "stock"))
    if repo_root is None and intake and intake.get("repo_root"):
        cand_repo = Path(str(intake["repo_root"]))
        if cand_repo.is_dir():
            repo_root = cand_repo
    repo_ignores = _load_repo_ignores(repo_root)
    inline_cache: dict[str, list[str]] = {}

    accepted: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []

    for cand in candidates_doc.get("candidates", []):
        cid = cand.get("candidate_id", "UNKNOWN")
        verdict = str(cand.get("falsifier_verdict", cand.get("verdict", "CONFIRMED_STATIC"))).upper()
        conf = float(cand.get("confidence", 0.75))
        mr_rel = str(cand.get("mr_relation", ""))

        loc = cand.get("root_cause_location") or {}
        sink = cand.get("sink_location") or {}
        f_rel = Path(str(loc.get("file", ""))).as_posix().lstrip("./")
        s_ln = int(loc.get("start_line") or 0)
        e_ln = int(loc.get("end_line") or s_ln)
        sym = str(loc.get("symbol", "")).strip()
        sink_ln = int(sink.get("start_line") or 0)
        cwe = str(cand.get("primary_cwe", "")).upper()

        drop_reason = None
        g = grounding_map.get(cid)

        if verdict not in ALLOWED_CONFIRMED_VERDICTS:
            drop_reason = f"verdict={verdict}"
        elif mode == "mr" and mr_rel == "PRE_EXISTING_UNRELATED":
            drop_reason = "mr_relation=PRE_EXISTING_UNRELATED"
        elif g is not None and not g.get("grounding_passed", False):
            drop_reason = "grounding_failed: " + "; ".join(g.get("errors", []))
        elif conf < min_confidence:
            drop_reason = f"confidence={conf:.2f} < {min_confidence:.2f}"
        else:
            for rule in repo_ignores:
                if _match_suppression_rule(rule, f_rel, cwe, s_ln, sym):
                    drop_reason = f"suppressed_by_repo_ignore: {rule.get('reason', 'matched .cwe-review-ignore.json')}"
                    break
            if drop_reason is None:
                inline_hit = _check_inline_ignore(repo_root, f_rel, s_ln, sink_ln, cwe, inline_cache)
                if inline_hit:
                    drop_reason = f"suppressed_by_repo_ignore: {inline_hit}"

        enriched = dict(cand)
        if g is not None:
            enriched["grounding"] = g

        if drop_reason:
            enriched["filter_reason"] = drop_reason
            filtered_out.append(enriched)
            continue

        enriched["fingerprint"] = _compute_fingerprint(f_rel, s_ln, cwe)
        # Canonical sibling consolidation by (file, primary_cwe) to avoid duplicate FPs across sibling methods.
        new_prio = (SEVERITY_ORDER.get(str(enriched.get("severity", "MEDIUM")).upper(), 2), -conf)

        merged = False
        for idx_acc, existing in enumerate(accepted):
            eloc = existing.get("root_cause_location") or {}
            if (
                Path(str(eloc.get("file", ""))).as_posix() == f_rel
                and str(existing.get("primary_cwe", "")).upper() == cwe
            ):
                ex_s = int(eloc.get("start_line") or 0)
                ex_e = int(eloc.get("end_line") or ex_s)
                ex_prio = (
                    SEVERITY_ORDER.get(str(existing.get("severity", "MEDIUM")).upper(), 2),
                    -float(existing.get("confidence", 0.0)),
                )
                merged_sources = sorted(set(existing.get("found_by", [])) | set(enriched.get("found_by", [])))
                siblings = list(existing.get("sibling_locations", []))
                if new_prio < ex_prio:
                    if not _spans_overlap(ex_s, ex_e, s_ln, e_ln):
                        siblings.append({"symbol": eloc.get("symbol", "-"), "start_line": ex_s, "end_line": ex_e})
                    enriched["confidence"] = max(float(existing.get("confidence", 0.0)), conf)
                    enriched["found_by"] = merged_sources
                    if siblings:
                        enriched["sibling_locations"] = siblings
                    accepted[idx_acc] = enriched
                else:
                    if not _spans_overlap(ex_s, ex_e, s_ln, e_ln):
                        siblings.append({"symbol": loc.get("symbol", "-"), "start_line": s_ln, "end_line": e_ln})
                    existing["confidence"] = max(float(existing.get("confidence", 0.0)), conf)
                    existing["found_by"] = merged_sources
                    if siblings:
                        existing["sibling_locations"] = siblings
                merged = True
                break
        if not merged:
            accepted.append(enriched)

    accepted.sort(
        key=lambda c: (
            SEVERITY_ORDER.get(str(c.get("severity", "MEDIUM")).upper(), 2),
            -float(c.get("confidence", 0.0)),
            str((c.get("root_cause_location") or {}).get("file", "")),
            int((c.get("root_cause_location") or {}).get("start_line") or 0),
        )
    )
    return accepted, filtered_out


def render_markdown(
    accepted: list[dict[str, Any]],
    filtered_out: list[dict[str, Any]],
    intake: dict[str, Any] | None,
    cwe_by_id: dict[str, dict[str, Any]],
    repo_root: Path | None = None,
) -> str:
    mode = (intake or {}).get("mode", "stock")
    langs = ", ".join((intake or {}).get("languages", [])) or "java / cpp"
    lines: list[str] = [
        "# 代码缺陷检视意见列表",
        "",
        "## 检视概览",
        "",
        f"- **检视模式**：`{mode.upper()}`（{'增量 MR Diff 影响锥检视' if mode == 'mr' else '存量代码全量检视'}）",
        f"- **目标语言**：`{langs}`",
        f"- **确认缺陷数量**：`{len(accepted)}` 条（已过滤误报/无关存量/未通过锚定项 `{len(filtered_out)}` 条）",
        "",
    ]

    if not accepted:
        lines.extend([
            "> 本次检视未发现通过全部静态/语义验证且达到置信度阈值的确认缺陷。",
            "",
        ])
        return "\n".join(lines)

    lines.extend([
        "## 检视意见总表",
        "",
        "| 序号 | 严重级别 | CWE 缺陷分类 | 缺陷定位（文件:代码行） | 简要说明 |",
        "| --- | --- | --- | --- | --- |",
    ])
    for idx, item in enumerate(accepted, start=1):
        sev = str(item.get("severity", "MEDIUM")).upper()
        cwe = str(item.get("primary_cwe", "")).upper()
        cwe_info = cwe_by_id.get(cwe, {})
        cwe_label = f"{cwe} ({cwe_info.get('name_zh', cwe_info.get('name_en', ''))})" if cwe_info else cwe
        loc = item.get("root_cause_location") or {}
        loc_str = f"`{loc.get('file', '?')}:{loc.get('start_line', '?')}`"
        title = str(item.get("title", "")).strip() or str((item.get("reason") or {}).get("mechanism", ""))[:60]
        lines.append(f"| #{idx} | `{sev}` | `{cwe_label}` | {loc_str} | {title} |")

    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 详细检视意见")
    lines.append("")

    for idx, item in enumerate(accepted, start=1):
        sev = str(item.get("severity", "MEDIUM")).upper()
        cwe = str(item.get("primary_cwe", "")).upper()
        cwe_info = cwe_by_id.get(cwe, {})
        cwe_name_zh = cwe_info.get("name_zh", "")
        cwe_name_en = cwe_info.get("name_en", "")
        parent_cwe = item.get("parent_cwe") or cwe_info.get("parent_cwe") or "无"
        chain = " -> ".join(item.get("related_cwe_chain", [cwe]))
        title = str(item.get("title", "")).strip() or f"{cwe} 缺陷"

        loc = item.get("root_cause_location") or {}
        sink = item.get("sink_location") or {}
        rel_file = str(loc.get("file", ""))
        s_line = loc.get("start_line", "?")
        e_line = loc.get("end_line", s_line)
        sym = loc.get("symbol", "-")

        snippet = str(loc.get("code_snippet", "")).strip()
        if not snippet and repo_root and rel_file and isinstance(s_line, int):
            fpath = repo_root / rel_file
            if fpath.is_file():
                flines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                ws = max(1, s_line - 2)
                we = min(len(flines), (e_line if isinstance(e_line, int) else s_line) + 2)
                snippet = "\n".join(f"{ln:04d} | {flines[ln - 1]}" for ln in range(ws, we + 1))

        reason = item.get("reason") or {}
        solution = item.get("solution") or {}
        trace_steps = item.get("trace_steps", [])

        lines.extend([
            f"### 意见 #{idx}：[{sev}] {title}",
            "",
            "#### 1. CWE 缺陷分类",
            f"- **主 CWE 分类**：`{cwe}` — {cwe_name_zh}（{cwe_name_en}）",
            f"- **父级类别**：`{parent_cwe}`",
            f"- **因果链条**：`{chain}`",
            "",
            "#### 2. 缺陷定位",
            f"- **文件**：`{rel_file}`",
            f"- **函数 / 方法**：`{sym}`",
            f"- **根因代码行**：`L{s_line}`" + (f"–`L{e_line}`" if e_line != s_line else ""),
        ])
        if sink and sink.get("start_line"):
            lines.append(f"- **触发 / 汇点代码行**：`{sink.get('file', rel_file)}:L{sink.get('start_line')}`")
        sibs = item.get("sibling_locations") or []
        if sibs:
            sib_desc = ", ".join(
                f"`{s.get('symbol', '-')}:L{s.get('start_line', '?')}`" for s in sibs
            )
            lines.append(f"- **同类兄弟位置**：{sib_desc}")
        if snippet:
            lines.extend(["", "```text", snippet, "```"])

        lines.extend([
            "",
            "#### 3. 缺陷原因",
            f"- **根因机制**：{reason.get('mechanism', '未提供')}",
        ])
        if trace_steps:
            lines.append("- **传播链路**：")
            for step in trace_steps:
                lines.append(f"  - `{step.get('role', 'STEP')}` `{step.get('file', rel_file)}:L{step.get('line', '?')}`：`{step.get('expr', '')}`")
        if reason.get("trigger_example"):
            lines.append(f"- **触发条件 / 示例**：{reason['trigger_example']}")
        if reason.get("impact"):
            lines.append(f"- **潜在影响**：{reason['impact']}")

        lines.extend([
            "",
            "#### 4. 解决方案",
            f"- **修复指导**：{solution.get('fix_guidance', '未提供')}",
        ])
        if solution.get("patch_diff"):
            g = item.get("grounding") or {}
            p_status = g.get("patch_status", "UNCHECKED")
            lines.extend([
                f"- **建议补丁**（静态合入校验：`{p_status}`）：",
                "",
                "```diff",
                solution["patch_diff"].rstrip(),
                "```",
            ])
        if solution.get("notes"):
            lines.append(f"- **注意事项**：{solution['notes']}")
        lines.append("")

    return "\n".join(lines)


def render_sarif(
    accepted: list[dict[str, Any]],
    cwe_by_id: dict[str, dict[str, Any]],
    intake: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Render confirmed findings as a valid SARIF 2.1.0 report."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in accepted:
        cwe = str(item.get("primary_cwe", "CWE-0")).upper()
        sev = str(item.get("severity", "MEDIUM")).upper()
        level = SARIF_LEVEL_MAP.get(sev, "warning")
        info = cwe_by_id.get(cwe, {})
        if cwe not in rules_map:
            rules_map[cwe] = {
                "id": cwe,
                "name": info.get("name_en", cwe),
                "shortDescription": {"text": info.get("name_zh", info.get("name_en", cwe))},
                "fullDescription": {"text": info.get("definition", info.get("name_en", cwe))},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "external/cwe", cwe.lower()]},
            }

        loc = item.get("root_cause_location") or {}
        rel_file = Path(str(loc.get("file", ""))).as_posix().lstrip("./")
        s_line = max(1, int(loc.get("start_line") or 1))
        e_line = max(s_line, int(loc.get("end_line") or s_line))
        reason = item.get("reason") or {}
        solution = item.get("solution") or {}
        title = str(item.get("title", "")).strip() or cwe
        msg = f"{title}: {reason.get('mechanism', '')} Fix: {solution.get('fix_guidance', '')}".strip()

        results.append({
            "ruleId": cwe,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": rel_file},
                        "region": {"startLine": s_line, "endLine": e_line},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": item.get("fingerprint") or _compute_fingerprint(rel_file, s_line, cwe),
            },
            "properties": {
                "confidence": item.get("confidence"),
                "severity": sev,
                "mr_relation": item.get("mr_relation"),
                "related_cwe_chain": item.get("related_cwe_chain", [cwe]),
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cwe-code-review",
                        "informationUri": "https://cwe.mitre.org/",
                        "version": "6.0.0",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
                "properties": {
                    "mode": (intake or {}).get("mode", "stock"),
                    "languages": (intake or {}).get("languages", []),
                },
            }
        ],
    }


def reduce_and_render(
    candidates_doc: dict[str, Any],
    grounding_report: dict[str, Any] | None = None,
    intake: dict[str, Any] | None = None,
    catalog_path: Path = DEFAULT_CATALOG_PATH,
    out_md: Path | None = None,
    out_json: Path | None = None,
    min_confidence: float = 0.65,
    repo_root: Path | None = None,
    out_sarif: Path | None = None,
    stage0_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}

    accepted, filtered_out = reduce_candidates(
        candidates_doc, grounding_report, intake, min_confidence, repo_root=repo_root
    )
    md_text = render_markdown(accepted, filtered_out, intake, cwe_by_id, repo_root=repo_root)

    cwe_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    for item in accepted:
        cwe = str(item.get("primary_cwe", "")).upper()
        sev = str(item.get("severity", "MEDIUM")).upper()
        cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    suppressed_count = sum(
        1 for f in filtered_out if str(f.get("filter_reason", "")).startswith("suppressed_by_repo_ignore:")
    )

    result_doc: dict[str, Any] = {
        "schema_version": 1,
        "artifact_kind": "code_review_result",
        "mode": (intake or {}).get("mode", candidates_doc.get("mode", "stock")),
        "languages": (intake or {}).get("languages", []),
        "summary": {
            "confirmed_count": len(accepted),
            "filtered_count": len(filtered_out),
            "suppressed_count": suppressed_count,
            "cwe_distribution": cwe_counts,
            "severity_distribution": sev_counts,
        },
        "findings": accepted,
        "filtered_out": [
            {
                "candidate_id": f.get("candidate_id"),
                "primary_cwe": f.get("primary_cwe"),
                "filter_reason": f.get("filter_reason"),
            }
            for f in filtered_out
        ],
    }
    if stage0_summary:
        result_doc["telemetry"] = {
            "routing_tier": stage0_summary.get("routing_tier"),
            "slice_count": stage0_summary.get("slice_count"),
            "omitted_low_risk_count": stage0_summary.get("omitted_low_risk_count"),
            "inlined_callee_count": stage0_summary.get("inlined_callee_count"),
            "hint_count": stage0_summary.get("hint_count"),
            "timings_ms": stage0_summary.get("timings_ms"),
        }

    if out_md is not None:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(result_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if out_sarif is not None:
        sarif_doc = render_sarif(accepted, cwe_by_id, intake=intake)
        out_sarif.parent.mkdir(parents=True, exist_ok=True)
        out_sarif.write_text(json.dumps(sarif_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return result_doc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--grounding", default=None, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--repo", default=None, type=Path)
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    parser.add_argument("--out-md", default=Path("REVIEW_COMMENTS.md"), type=Path)
    parser.add_argument("--out-json", default=Path("review_result.json"), type=Path)
    parser.add_argument("--out-sarif", default=None, type=Path)
    parser.add_argument("--stage0-summary", default=None, type=Path)
    parser.add_argument("--min-confidence", default=0.65, type=float)
    args = parser.parse_args()

    cands = json.loads(args.candidates.read_text(encoding="utf-8"))
    grounding = json.loads(args.grounding.read_text(encoding="utf-8")) if args.grounding and args.grounding.is_file() else None
    intake = json.loads(args.intake.read_text(encoding="utf-8")) if args.intake and args.intake.is_file() else None

    stage0_path = args.stage0_summary or (args.candidates.parent / "00_stage0_summary.json")
    stage0_summary = json.loads(stage0_path.read_text(encoding="utf-8")) if stage0_path and stage0_path.is_file() else None

    result = reduce_and_render(
        candidates_doc=cands,
        grounding_report=grounding,
        intake=intake,
        catalog_path=args.catalog,
        out_md=args.out_md,
        out_json=args.out_json,
        min_confidence=args.min_confidence,
        repo_root=args.repo,
        out_sarif=args.out_sarif,
        stage0_summary=stage0_summary,
    )
    out_meta: dict[str, Any] = {
        "confirmed_count": result["summary"]["confirmed_count"],
        "filtered_count": result["summary"]["filtered_count"],
        "suppressed_count": result["summary"]["suppressed_count"],
        "out_md": args.out_md.as_posix(),
        "out_json": args.out_json.as_posix(),
    }
    if args.out_sarif is not None:
        out_meta["out_sarif"] = args.out_sarif.as_posix()
    print(json.dumps(out_meta, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
