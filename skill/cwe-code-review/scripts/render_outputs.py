#!/usr/bin/env python3
"""Markdown and SARIF 2.1.0 rendering helpers for Stage 5 review outputs."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ordinary_delivery import _pending

SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _compute_fingerprint(rel_file: str, start_line: int, cwe: str) -> str:
    payload = f"{rel_file}:{start_line}:{cwe}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def render_markdown(
    accepted: list[dict[str, Any]],
    filtered_out: list[dict[str, Any]],
    intake: dict[str, Any] | None,
    cwe_by_id: dict[str, dict[str, Any]],
    repo_root: Path | None = None,
    ordinary_completeness: dict | None = None,
    ordinary_pending_repairs: set[str] | None = None,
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

    if ordinary_pending_repairs:
        others = [r for r in filtered_out if r.get("candidate_id") not in ordinary_pending_repairs]
        unresolved = sum(_pending(row) for row in others)
        overview = [f"- **交付状态**　附可用修复的正式意见 {len(accepted)} 条。另有 {len(ordinary_pending_repairs)} 个已确认候选的修复待核或待改。"]
        if unresolved:
            overview.append(f"- 其他尚待核实的候选为 {unresolved} 项。")
        if len(others) > unresolved:
            overview.append(f"- 其余已过滤项为 {len(others)-unresolved} 项，处置理由见 JSON。")
        lines[6:7] = overview
    if ordinary_completeness and ordinary_completeness["status"] == "incomplete":
        state = ordinary_completeness
        notice = ["> **普通审查未完成。** 下文只汇总已收到并核对的结果。"]
        labels = {"business": "业务逻辑", "performance": "性能"}
        if state["missing_topics"]:
            names = "、".join(labels[t] for t in state["missing_topics"])
            notice.append(f"> 尚无可核实的发现回复。涉及主题为{names}。")
        if state["missing_adjudication_ids"]:
            ids = "、".join(x.replace("\\", "\\\\").replace("`", "\\`") for x in state["missing_adjudication_ids"])
            notice.append(f"> 尚无可核实的候选复核回复。涉及 {ids}。")
        if state["errors"]:
            notice.append("> 宿主的运行记录未通过核对，详见 review_result.json 的 ordinary_completeness.errors。")
        lines[2:2] = [*notice, ""]
        if not accepted and not any(_pending(row) for row in filtered_out):
            return "\n".join(lines) + "\n"
    if any(_pending(row) for row in filtered_out):
        lines.append("> 有候选尚未完成证据或补丁核验，请检查 review_result.json 的 filtered_out。")
        if not accepted:
            return "\n".join(lines) + "\n"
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
                solution["patch_diff"].removesuffix("\n"),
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


def append_ordinary_markdown_sections(
    md_text: str,
    *,
    code_observations: dict[str, Any],
    pending_impact: dict[str, Any],
    patch_pending: dict[str, Any],
    static_checks: dict[str, Any],
    measured: list[dict[str, Any]],
    history: dict[str, Any] | None,
    attached_impact: set[str],
) -> str:
    """Append ordinary-review observation, pending-patch, and history sections verbatim."""
    if code_observations:
        md_text += "\n## 低影响源码观察（代码推断，未独立实测）\n\n"
        for x in code_observations.values():
            loc = x["location"]
            md_text += f"- {x['candidate_id']} · {loc['file']} L{loc['start_line']}–{loc['end_line']}。{x['evidence']} 对照为 {x['control']}\n"
    if pending_impact:
        md_text += "\n## 源码已支持的现象（影响待证）\n\n"
        for x in pending_impact.values():
            loc = x["location"]
            md_text += f"- {x['candidate_id']} · {x['title'] or ''}（{loc['file']} L{loc['start_line']}–{loc['end_line']}）\n"
            md_text += f"  - 源码依据为 {x['evidence']}\n  - 正常对照为 {x['control']}\n  - 影响待证原因是 {x['disposition_reason']}\n"
    if patch_pending:
        md_text += "\n## 已确认的候选（修复待验证）\n\n"
        for x in patch_pending.values():
            md_text += f"- {x['candidate_id']} · {x['title'] or ''}。保留原判定 {x['verdict']}。{x['reason']}\n"
            if (x.get("diagnosis") or {}).get("mechanism"):
                md_text += f"  - 原诊断机制为 {x['diagnosis']['mechanism']}\n"
            if x.get("static_counterexample_status") == "reject_patch_static":
                c = static_checks[x["counterexample_candidate_id"]]
                parts = [f"触发条件为 {c['trigger']}", f"预期为 {c['expected']}", f"按补丁推断为 {c['after_patch']}", c["reason"]]
                md_text += "  - 独立静态反证，未执行上游代码。" + " ".join(
                    s.rstrip() if s.rstrip().endswith(("。", "！", "？", ".", "!", "?")) else s.rstrip() + "。" for s in parts
                ) + "\n"
                md_text += "  - 固定源码 " + "、".join(f"{a['file']} L{a['start_line']}–{a['end_line']}" for a in c["anchors"]) + "。\n"
            elif x.get("verified_patch_diff") and x.get("patch_sha256"):
                md_text += f"  - 修复文件 {x['target_file']}，SHA-256 {x['patch_sha256']}。可从 JSON 的 patch_pending[].verified_patch_diff 取出原补丁做独立对照。\n"
    if measured:
        md_text += "\n## 已核对的观测（未列入正式缺陷）\n\n"
        for v in measured:
            md_text += f"- {v['candidate_id']}（{v['verdict']}）\n"
            for row in v["measurements"]:
                md_text += f"  - {row['input']} — {row['value']} {row['unit']}\n"
            if v.get("source_effect_pending_impact"):
                x = v["source_effect_pending_impact"]
                loc = x["location"]
                md_text += f"  - 源码依据为 {loc['file']} L{loc['start_line']}–{loc['end_line']}。{x['evidence']}\n"
                md_text += f"  - 正常对照为 {x['control']}\n  - 影响待证原因是 {x['disposition_reason']}\n"
            elif v.get("disposition_reason"):
                md_text += f"  - 复核意见为 {v['disposition_reason']}\n"
    if history is not None:
        if not history["reconciled"]:
            md_text += "\n> 有原始候选缺少唯一、可追溯的处理记录，本次检视未完成。\n"
        waiting = [
            r
            for r in history["items"]
            if r["state"] == "needs_evidence" and r["candidate_id"] not in pending_impact and r["candidate_id"] not in attached_impact
        ]
        if waiting:
            md_text += "\n## 尚待核实的问题\n\n" + "\n".join(
                f"- {r['title'] or r['candidate_id']}。{r['filter_reason'] if str(r['filter_reason']).startswith(('observation_conflict', 'ordinary_claim_conflict')) else r['disposition_reason']}"
                for r in waiting
            ) + "\n"
    return md_text
