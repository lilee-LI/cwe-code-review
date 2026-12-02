#!/usr/bin/env python3
"""Stage 6: Canonical Candidate Reducer + Review Comment List (Markdown & JSON) Renderer."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "configs" / "cwe_catalog.json"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
ALLOWED_CONFIRMED_VERDICTS = {"CONFIRMED_STATIC", "CONFIRMED"}


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int, tolerance: int = 3) -> bool:
    return not (a_end + tolerance < b_start or b_end + tolerance < a_start)


def reduce_candidates(
    candidates_doc: dict[str, Any],
    grounding_report: dict[str, Any] | None = None,
    intake: dict[str, Any] | None = None,
    min_confidence: float = 0.65,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    grounding_map = {
        r["candidate_id"]: r for r in (grounding_report or {}).get("results", [])
    }
    mode = (intake or {}).get("mode", candidates_doc.get("mode", "stock"))

    accepted: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []

    for cand in candidates_doc.get("candidates", []):
        cid = cand.get("candidate_id", "UNKNOWN")
        verdict = str(cand.get("falsifier_verdict", cand.get("verdict", "CONFIRMED_STATIC"))).upper()
        conf = float(cand.get("confidence", 0.75))
        mr_rel = str(cand.get("mr_relation", ""))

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

        enriched = dict(cand)
        if g is not None:
            enriched["grounding"] = g

        if drop_reason:
            enriched["filter_reason"] = drop_reason
            filtered_out.append(enriched)
            continue

        # Canonical sibling consolidation by (file, primary_cwe) to avoid duplicate FPs across sibling methods.
        loc = enriched.get("root_cause_location") or {}
        f_rel = Path(str(loc.get("file", ""))).as_posix()
        s_ln = int(loc.get("start_line") or 0)
        e_ln = int(loc.get("end_line") or s_ln)
        cwe = str(enriched.get("primary_cwe", "")).upper()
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


def reduce_and_render(
    candidates_doc: dict[str, Any],
    grounding_report: dict[str, Any] | None = None,
    intake: dict[str, Any] | None = None,
    catalog_path: Path = DEFAULT_CATALOG_PATH,
    out_md: Path | None = None,
    out_json: Path | None = None,
    min_confidence: float = 0.65,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}

    accepted, filtered_out = reduce_candidates(candidates_doc, grounding_report, intake, min_confidence)
    md_text = render_markdown(accepted, filtered_out, intake, cwe_by_id, repo_root=repo_root)

    cwe_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    for item in accepted:
        cwe = str(item.get("primary_cwe", "")).upper()
        sev = str(item.get("severity", "MEDIUM")).upper()
        cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    result_doc = {
        "schema_version": 1,
        "artifact_kind": "code_review_result",
        "mode": (intake or {}).get("mode", candidates_doc.get("mode", "stock")),
        "languages": (intake or {}).get("languages", []),
        "summary": {
            "confirmed_count": len(accepted),
            "filtered_count": len(filtered_out),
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

    if out_md is not None:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md_text, encoding="utf-8")
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(result_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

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
    parser.add_argument("--min-confidence", default=0.65, type=float)
    args = parser.parse_args()

    cands = json.loads(args.candidates.read_text(encoding="utf-8"))
    grounding = json.loads(args.grounding.read_text(encoding="utf-8")) if args.grounding and args.grounding.is_file() else None
    intake = json.loads(args.intake.read_text(encoding="utf-8")) if args.intake and args.intake.is_file() else None

    result = reduce_and_render(
        candidates_doc=cands,
        grounding_report=grounding,
        intake=intake,
        catalog_path=args.catalog,
        out_md=args.out_md,
        out_json=args.out_json,
        min_confidence=args.min_confidence,
        repo_root=args.repo,
    )
    print(json.dumps({
        "confirmed_count": result["summary"]["confirmed_count"],
        "filtered_count": result["summary"]["filtered_count"],
        "out_md": args.out_md.as_posix(),
        "out_json": args.out_json.as_posix(),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
