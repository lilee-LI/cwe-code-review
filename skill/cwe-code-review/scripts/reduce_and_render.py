#!/usr/bin/env python3
"""Stage 6: Canonical Candidate Reducer + Review Comment List (Markdown & JSON) Renderer."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import math
from collections import Counter
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
import subprocess
from typing import Any

from patch_check import candidate_digest
from review_tree import source_root
from check_review_observation import check as check_observation
from ordinary_claim_check import ORDINARY, GIT_ID, check_candidate as check_ordinary_claim, check_patch_behavior
from ordinary_patch_counterexample import collect as collect_static_counterexamples, pinned_source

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
    observation_errors: dict[str, str] | None = None,
    ordinary_patch_vetoes: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    candidates = candidates_doc.get("candidates")
    if not isinstance(candidates, list) or not all(isinstance(c, dict) for c in candidates):
        raise ValueError("expected an explicit candidates array")
    rows = (grounding_report or {}).get("results", [])
    grounding_map = {r.get("candidate_id"): r for r in rows}
    evidence_ids = Counter(r.get("candidate_id") for r in rows)
    candidate_ids = Counter(c.get("candidate_id") for c in candidates)
    if intake and intake.get("source_snapshot"):
        repo_root = source_root(repo_root or Path("."), intake)
    mode = (intake or {}).get("mode", candidates_doc.get("mode", "stock"))
    if repo_root is None and intake and intake.get("repo_root"):
        cand_repo = Path(str(intake["repo_root"]))
        if cand_repo.is_dir():
            repo_root = cand_repo
    repo_ignores = _load_repo_ignores(repo_root)
    inline_cache: dict[str, list[str]] = {}

    accepted: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []

    for cand in candidates:
        cid = cand.get("candidate_id", "UNKNOWN")
        verdict = str(cand.get("falsifier_verdict", cand.get("verdict", "MISSING"))).upper()
        try:
            conf = float(cand["confidence"])
        except (KeyError, TypeError, ValueError):
            conf = float("nan")
        mr_rel = str(cand.get("mr_relation", ""))

        loc = cand["root_cause_location"] if isinstance(cand.get("root_cause_location"), dict) else {}
        sink = cand["sink_location"] if isinstance(cand.get("sink_location"), dict) else {}
        f_rel = Path(str(loc.get("file", ""))).as_posix().lstrip("./")
        s_ln = loc.get("start_line") if type(loc.get("start_line")) is int else 0
        e_ln = loc.get("end_line") if type(loc.get("end_line")) is int else s_ln
        sym = str(loc.get("symbol", "")).strip()
        sink_ln = sink.get("start_line", 0) if sink.get("file") == loc.get("file") else 0
        cwe = str(cand.get("primary_cwe", "")).upper()

        drop_reason = None
        g = grounding_map.get(cid)

        if observation_errors and cid in observation_errors:
            drop_reason = observation_errors[cid]
        elif verdict not in ALLOWED_CONFIRMED_VERDICTS:
            drop_reason = f"verdict={verdict}"
        elif mode == "mr" and mr_rel == "PRE_EXISTING_UNRELATED":
            drop_reason = "mr_relation=PRE_EXISTING_UNRELATED"
        elif mode == "mr" and mr_rel not in {"INTRODUCED_BY_DIFF", "EXPOSED_BY_DIFF", "INCOMPLETE_FIX_IN_DIFF"}:
            drop_reason = "mr_relation_missing_or_invalid"
        elif not isinstance(cid, str) or not cid.strip() or candidate_ids[cid] != 1 or evidence_ids[cid] != 1:
            drop_reason = "grounding_missing_or_ambiguous"
        elif g.get("candidate_sha256") != candidate_digest(cand):
            drop_reason = "grounding_stale"
        elif g.get("ordinary_cross_file_fix") and g.get("grounding_passed") and not _bound_cross_file_fix(g,cand,intake):
            drop_reason = "patch_pending: cross-file behavior is missing or stale"
        elif g.get("grounding_passed") is not True or g.get("patch_status") != "APPLIED_CLEAN":
            drop_reason = "grounding_failed: " + "; ".join(g.get("errors", []))
        elif not str((cand.get("solution") or {}).get("patch_diff") or g.get("verified_patch_diff") or "").strip():
            drop_reason = "grounding_failed: missing patch in confirmed candidate"
        elif not math.isfinite(conf) or not 0 <= conf <= 1:
            drop_reason = "confidence_missing_or_invalid"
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

        # A counterexample can only withhold a patch that otherwise passes the normal gates.
        if drop_reason is None and ordinary_patch_vetoes and cid in ordinary_patch_vetoes:
            drop_reason = ordinary_patch_vetoes[cid]
        enriched = dict(cand)
        if g is not None:
            enriched["grounding"] = {k: v for k, v in g.items() if k != "verified_patch_diff"}
            if not drop_reason and "verified_patch_diff" in g:
                enriched["solution"] = {**cand["solution"], "patch_diff": g["verified_patch_diff"]}
                enriched["grounding"]["patch_normalized"] = True

        if drop_reason:
            enriched["filter_reason"] = drop_reason
            filtered_out.append(enriched)
            continue

        enriched["fingerprint"] = _compute_fingerprint(f_rel, s_ln, cwe)
        # Independent root spans need independent comments and patches.
        merged = False
        for pos, existing in enumerate(accepted):
            eloc = existing["root_cause_location"]
            if (eloc["file"] == f_rel and existing["primary_cwe"].upper() == cwe
                    and eloc.get("symbol") == loc.get("symbol")
                    and _spans_overlap(eloc["start_line"], eloc.get("end_line", eloc["start_line"]), s_ln, e_ln, 0)
                    and existing["solution"]["patch_diff"] == enriched["solution"]["patch_diff"]):
                key = lambda x: (SEVERITY_ORDER.get(str(x.get("severity", "MEDIUM")).upper(), 2), -float(x["confidence"]))
                winner = min((existing, enriched), key=key)
                accepted[pos] = {**winner, "found_by": sorted(set(existing.get("found_by", [])) | set(enriched.get("found_by", [])))}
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


def _pending(row: dict) -> bool:
    reason = row.get("filter_reason", "")
    return (reason.startswith(("observation_conflict", "ordinary_claim_conflict", "patch_pending", "grounding_", "confidence_missing", "mr_relation_missing")) or
            (reason.startswith("verdict=") and reason not in {"verdict=REFUTED", "verdict=PRE_EXISTING_UNRELATED"}))


def candidate_history(raw: dict, verified: dict, accepted: list, filtered: list) -> dict:
    """Account for discovery IDs without turning unverified observations into findings."""
    source = raw.get("candidates", raw.get("raw_candidates"))
    if not isinstance(source, list) or not all(isinstance(r, dict) for r in source):
        raise ValueError("raw review must contain an explicit candidate list")
    reviewed = list(verified["candidates"]) + list(verified.get("refuted", []))
    def group(rows):
        out = {}
        for r in rows:
            cid = r.get("candidate_id")
            if not isinstance(cid, str) or not cid.strip():
                raise ValueError("candidate history requires nonempty string IDs")
            out.setdefault(cid, []).append(r)
        return out
    src, done = group(source), group(reviewed)
    kept = {r["candidate_id"] for r in accepted}
    drops = {r["candidate_id"]: r["filter_reason"] for r in filtered}
    rows, issues = [], []
    for cid in dict.fromkeys([*src, *done]):
        first, final = src.get(cid, []), done.get(cid, [])
        r = final[0] if final else {}
        reason = r.get("reason") or {}
        rationale = r.get("disposition_reason") or (reason.get("impact") if isinstance(reason, dict) else reason)
        verdict = str(r.get("falsifier_verdict", r.get("verdict", ""))).upper()
        problem = None
        if len(first) != 1 or len(final) != 1:
            problem = f"discovery rows={len(first)}, adjudication rows={len(final)}"
        elif verdict in {"REFUTED", "NEEDS_EVIDENCE"} and not str(rationale or "").strip():
            problem = "missing disposition evidence"
        if problem:
            state = "unreconciled"
            issues.append({"candidate_id": cid, "reason": problem})
        elif cid in kept:
            state = "published"
        elif str(drops.get(cid, "")).startswith("patch_pending"):
            state = "patch_pending"
        elif str(drops.get(cid, "")).startswith(("observation_conflict","ordinary_claim_conflict")):
            state = "needs_evidence"
        elif verdict == "REFUTED":
            state = "refuted"
        elif verdict == "NEEDS_EVIDENCE":
            state = "needs_evidence"
        elif cid in drops or verdict == "PRE_EXISTING_UNRELATED":
            state = "filtered"
        else:
            state = "merged"
        rows.append({"candidate_id": cid, "title": (first[0] if first else r).get("title"),
                     "state": state, "verdict": verdict, "disposition_reason": rationale,
                     "filter_reason": drops.get(cid)})
    return {"raw_count": len(source), "reconciled": not issues, "issues": issues, "items": rows}


def _ordinary_completeness(record, intake, raw, verified):
    """Reconcile the host's topic plan, transport receipts and actual adjudication rows."""
    head = (intake or {}).get("head_commit")
    errors = []
    topics = {"business", "performance"}
    valid_verdicts = ALLOWED_CONFIRMED_VERDICTS | {"REFUTED", "NEEDS_EVIDENCE", "PRE_EXISTING_UNRELATED"}

    def unique_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON property")
            obj[key] = value
        return obj

    def valid_id(value):
        return isinstance(value, str) and value and value == value.strip() and value.isprintable()

    def strings(value, name):
        if not isinstance(value, list) or not all(valid_id(x) for x in value):
            errors.append(f"{name} must be an explicit array of nonempty strings")
            return []
        if len(value) != len(set(value)):
            errors.append(f"{name} has duplicate entries")
        return list(dict.fromkeys(value))

    if isinstance(record, (bytes, str)):
        try:
            record = json.loads(record, object_pairs_hook=unique_keys)
        except (ValueError, UnicodeError):
            record = None
            errors.append("host record is unreadable or is not valid, unique-key JSON")
    if not isinstance(record, dict):
        record = {}
        errors.append("missing host completeness record object")
    fields = {"schema_version", "head", "planned_topics", "discovery", "adjudication"}
    shape_ok = set(record) == fields and type(record.get("schema_version")) is int and record["schema_version"] == 1
    if not shape_ok:
        errors.append("unexpected host completeness schema or fields")
    identity_ok = isinstance(head, str) and bool(GIT_ID.fullmatch(head)) and record.get("head") == head
    if not identity_ok:
        errors.append("host completeness record does not match the reviewed intake head")

    planned = strings(record.get("planned_topics"), "planned_topics")
    if not planned or any(x not in topics for x in planned):
        errors.append("plan must name one or both ordinary discovery topics")
    discovery = record.get("discovery")
    if not isinstance(discovery, dict):
        discovery = {}
        errors.append("missing discovery receipts")
    if set(discovery) != set(planned):
        errors.append("discovery receipts do not match the planned topics")
    states, topic_ids, missing_topics = {}, set(), []
    for topic in planned:
        if topic not in topics:
            continue
        data = discovery.get(topic)
        row = {"status": "missing"}
        if not identity_ok or not shape_ok:
            row["status"] = "unverified"
        elif isinstance(data, dict) and data.get("status") == "returned" and set(data) == {"status", "candidate_ids"}:
            old = len(errors)
            ids = strings(data["candidate_ids"], f"{topic}.candidate_ids")
            row = {"status": "returned" if len(errors) == old else "invalid", "candidate_ids": ids}
            topic_ids.update(ids)
        elif isinstance(data, dict) and data.get("status") == "technical_failure" and set(data) == {"status", "reason"}:
            reason = data.get("reason")
            if isinstance(reason, str) and reason.strip():
                row = {"status": "technical_failure", "reason": reason}
            else:
                row["status"] = "invalid"
                errors.append(f"technical failure for {topic} requires a reason")
        elif topic in discovery:
            row["status"] = "invalid"
            errors.append(f"invalid {topic} discovery receipt")
        states[topic] = row
        if row["status"] != "returned":
            missing_topics.append(topic)

    judges = record.get("adjudication")
    if not isinstance(judges, dict) or set(judges) != {"expected_ids", "returned_ids"}:
        judges = {}
        errors.append("expected explicit adjudication plan and response IDs")
    expected = set(strings(judges.get("expected_ids"), "adjudication.expected_ids"))
    reported = set(strings(judges.get("returned_ids"), "adjudication.returned_ids"))
    discovered = set()
    if raw is not None:
        rs = raw.get("candidates", raw.get("raw_candidates")) if isinstance(raw, dict) else None
        rs = [r.get("candidate_id") if isinstance(r, dict) else None for r in rs] if isinstance(rs, list) else None
        discovered = set(strings(rs, "raw discovery IDs"))
        if discovered != expected or not topic_ids <= discovered:
            errors.append("host candidate IDs do not reconcile with the raw nominations")
    if not topic_ids <= expected:
        errors.append("adjudication plan omits discovery IDs from the topic receipts")
    responses = Counter()
    good = set()
    for row in verified.get("candidates", []) + verified.get("refuted", []):
        cid = row.get("candidate_id")
        if not valid_id(cid):
            errors.append("adjudicated row has no valid candidate ID")
            continue
        responses[cid] += 1
        verdict = row.get("falsifier_verdict", row.get("verdict"))
        valid_reason = True
        if isinstance(verdict, str) and verdict.upper() in {"REFUTED", "NEEDS_EVIDENCE"}:
            cause = row.get("reason")
            explanation = row.get("disposition_reason") or (cause.get("impact") if isinstance(cause, dict) else cause)
            valid_reason = isinstance(explanation, str) and bool(explanation.strip())
        if isinstance(verdict, str) and verdict.upper() in valid_verdicts and valid_reason:
            good.add(cid)
    actual = {cid for cid in good if responses[cid] == 1}
    if set(responses) != actual:
        errors.append("adjudicated candidates lack a unique, recognized decision")
    if reported != actual or not reported <= expected:
        errors.append("host response IDs disagree with the actual adjudicated candidates or the plan")
    trusted = (reported & actual) if identity_ok and shape_ok else set()
    missing_ids = sorted(((expected | topic_ids | discovered) if identity_ok else discovered | set(responses)) - trusted)
    return {"head": head, "record_head": record.get("head") if isinstance(record.get("head"), str) else None,
            "status": "incomplete" if errors or missing_topics or missing_ids else "complete",
            "planned_topics": planned, "discovery": states, "missing_topics": missing_topics,
            "expected_adjudication_ids": sorted(expected), "verified_returned_ids": sorted(trusted),
            "missing_adjudication_ids": missing_ids, "errors": errors}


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


def _ordinary_anchor(row, intake, repo):
    """Verify a bounded observation points into a captured source file or the named Git object."""
    loc = row.get("root_cause_location") or {}
    if not isinstance(loc,dict) or not GIT_ID.fullmatch(str((intake or {}).get("head_commit",""))):return None
    path, start = loc.get("file"),loc.get("start_line")
    end=loc.get("end_line",start)
    if (not isinstance(path,str) or not path or PureWindowsPath(path).drive or "\\" in path or
        PurePosixPath(path).is_absolute() or any(s in ("",".","..",".git") for s in path.split("/")) or
        type(start)!=int or type(end)!=int or not 1<=start<=end):return None
    try:
        if intake.get("source_snapshot"):
            root=source_root(repo or Path("."),intake);src=(root/path).resolve()
            if not src.is_relative_to(root) or not src.is_file():return None
            data=src.read_bytes()
        elif repo:
            obj=f"{intake['head_commit']}:{path}"
            data=subprocess.check_output(["git","-C",str(repo),"cat-file","blob",obj],timeout=15,stderr=subprocess.DEVNULL)
        else:return None
        lines=data.decode("utf-8").splitlines()
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return None
    if end>len(lines) or not any(l.strip() for l in lines[start-1:end]):return None
    return {"file":path,"start_line":start,"end_line":end,"head":intake["head_commit"]}


def _source_effect_pending_impact(row, raw, intake, repo):
    """Retain the evidenced effect without making an inference about its practical impact."""
    claim=row["claim_check"]; reason=row.get("disposition_reason"); head=(intake or {}).get("head_commit")
    if (not isinstance(reason,str) or not reason.strip() or row.get("mr_relation")=="PRE_EXISTING_UNRELATED"
            or not isinstance(head,str) or not GIT_ID.fullmatch(head)
            or " ".join(claim["evidence"].split())==" ".join(claim["control"].split())):
        return None
    loc=row.get("root_cause_location")
    if loc is None:
        loc=raw.get("root_cause_location")
    if not isinstance(loc,dict):
        return None
    file=loc.get("file");start=loc.get("start_line");end=loc.get("end_line",start)
    if type(start) is not int or type(end) is not int or not 1<=start<=end:
        return None
    try:
        contents,origin=pinned_source(file,head,repo,intake)
        lines=contents.decode("utf-8").splitlines()
    except (OSError,ValueError,subprocess.SubprocessError):
        return None
    selected=lines[start-1:end]
    snippet=loc.get("code_snippet")
    if (end>len(lines) or not any(s.strip() for s in selected) or (snippet is not None and
            (not isinstance(snippet,str) or not snippet.strip() or
             " ".join(snippet.split()) not in " ".join(" ".join(selected).split())))):
        return None
    return {"candidate_id":row["candidate_id"],"title":row.get("title") or raw.get("title"),"basis":"source_inference",
            "effect":"supported","impact":"unresolved","verdict":"NEEDS_EVIDENCE","location":{"file":file,
            "start_line":start,"end_line":end,"head":head,"source_sha256":hashlib.sha256(contents).hexdigest(),"read_from":origin},
            "evidence":claim["evidence"],"control":claim["control"],"disposition_reason":reason}


def _bound_cross_file_fix(ground, row, intake):
    fix=ground.get("ordinary_cross_file_fix") or {}; res=fix.get("behavior_check",{})
    diff=ground.get("verified_patch_diff");head=(intake or {}).get("head_commit")
    digest=hashlib.sha256(diff.encode()).hexdigest() if isinstance(diff,str) and diff else None
    return (row.get("finding_kind") in ORDINARY and (intake or {}).get("mode")=="mr" and digest is not None and
            fix.get("candidate_sha256")==candidate_digest(row) and row.get("candidate_id")==fix.get("candidate_id")==res.get("candidate_id") and
            bool(head) and head==fix.get("head")==res.get("head") and digest==fix.get("patch_sha256")==res.get("patch_sha256") and
            res.get("status")=="passes_recorded_cases" and isinstance(res.get("cases"),list) and
            {(x.get("role"),x.get("state")) for x in res["cases"] if isinstance(x,dict)}=={("trigger","fixed"),("control","preserved")})


_PATCH_ERRORS=("source_edits failed verification:","patch_diff failed verification:","missing unified patch_diff","cross_file_patch_behavior:",
               "expected an object for solution","solution.fix_guidance is missing or too short","patch breaks brace/paren balance:")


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
    raw_candidates: dict[str, Any] | None = None,
    observation_records: list[bytes] | None = None,
    ordinary_claims: bool = False,
    patch_behavior_records: list[dict | bytes] | None = None,
    ordinary_completeness: dict | bytes | None = None,
    patch_static_counterexamples: list[dict | bytes] | None = None,
) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    cwe_by_id = {c["cwe_id"].upper(): c for c in catalog.get("cwes", [])}

    counterexample_repo = Path(intake["repo_root"]) if (intake or {}).get("repo_root") else repo_root
    if intake and intake.get("source_snapshot"):
        repo_root = source_root(repo_root or Path("."), intake)
    if grounding_report is None or not isinstance(grounding_report.get("results"), list):
        raise ValueError("a grounding report with explicit results is required to render a review")
    checks = {}
    observations = {}
    errors = {}
    for record in observation_records or []:
        meta = json.loads(record)
        cid = meta["candidate_id"]
        rows = [r for r in candidates_doc.get("candidates", []) + candidates_doc.get("refuted", [])
                if r.get("candidate_id") == cid]
        if cid in checks or len(rows) != 1:
            raise ValueError("a host observation must correspond to one unique adjudicated candidate")
        # Empty interpretation produces explicit identity and coverage errors. Invalid host data fails closed.
        reading = rows[0].get("observation_interpretation")
        res = check_observation(record, reading if isinstance(reading, dict) else {})
        if not (intake or {}).get("head_commit") or meta["head"] != intake["head_commit"]:
            res["errors"].append("observation does not belong to the reviewed intake head")
        if rows[0].get("finding_kind") != meta["finding_kind"]:
            res["errors"].append("observation finding kind differs from the adjudication")
        if res["errors"]:
            res["status"] = "needs_reconciliation"
            errors[cid] = "observation_conflict: " + ", ".join(res["errors"])
        else:
            observations[cid] = {
                "candidate_id": cid, "record_sha256": res["record_sha256"], "head": meta["head"],
                "measurements": [{k: row[k] for k in ("id", "input", "unit", "value")} for row in meta["observations"]],
                "verdict": rows[0].get("falsifier_verdict", rows[0].get("verdict")),
                "disposition_reason": rows[0].get("disposition_reason"),
            }
        checks[cid] = res
    claim_checks, code_observations, behavior_checks, patch_pending = {}, {}, {}, {}
    pending_impact, attached_impact = {}, set()
    adjudicated = []
    if ordinary_claims or patch_behavior_records or patch_static_counterexamples:
        for group in (candidates_doc.get("candidates"), candidates_doc.get("refuted", [])):
            if not isinstance(group,list) or not all(isinstance(r,dict) for r in group):
                raise ValueError("expected an explicit list of ordinary adjudication rows")
            adjudicated.extend(group)
    verdict_rows = {r.get("candidate_id"):r for r in adjudicated}
    occurrences = Counter(r.get("candidate_id") for r in adjudicated)
    ground = {r.get("candidate_id"):r for r in grounding_report["results"]}
    ground_ids = Counter(r.get("candidate_id") for r in grounding_report["results"])
    if ordinary_claims:
        raw_rows=(raw_candidates or {}).get("candidates",(raw_candidates or {}).get("raw_candidates",[]))
        raw_by_id={r["candidate_id"]:r for r in raw_rows if isinstance(r,dict) and isinstance(r.get("candidate_id"),str)}
        raw_counts=Counter(r["candidate_id"] for r in raw_rows if isinstance(r,dict) and isinstance(r.get("candidate_id"),str))
        raw_kinds = {r.get("candidate_id"):r.get("finding_kind") for r in raw_rows
                     if isinstance(r,dict) and isinstance(r.get("finding_kind"),str)}
        for row in adjudicated:
            cid = row.get("candidate_id")
            ck = check_ordinary_claim(row)
            if raw_kinds.get(cid) in ORDINARY and row.get("finding_kind")!=raw_kinds[cid]:
                ck.update(status="needs_reconciliation",disposition="needs_evidence")
                ck["errors"].append("ordinary finding kind differs from its discovery record")
            if ck["status"]=="not_applicable":continue
            ck["verdict"]=row.get("falsifier_verdict",row.get("verdict"))
            claim_checks[cid] = ck
            if ck["status"]!="consistent" or occurrences[cid]!=1:
                errors.setdefault(cid,"ordinary_claim_conflict: "+", ".join(ck["errors"] or ["ambiguous candidate ID"]))
            elif (ck["disposition"]=="needs_evidence" and str(ck["verdict"]).upper()=="NEEDS_EVIDENCE"
                  and row["claim_check"].get("effect")=="supported" and row["claim_check"].get("impact")=="unresolved"
                  and cid not in errors and raw_counts[cid]==1 and ground_ids[cid]<=1
                  and (ground_ids[cid]==0 or ground[cid].get("candidate_sha256")==candidate_digest(row))):
                entry=_source_effect_pending_impact(row,raw_by_id[cid],intake,counterexample_repo)
                if entry is not None:
                    if cid in observations:
                        observations[cid]["source_effect_pending_impact"]=entry
                        attached_impact.add(cid)
                    else:
                        pending_impact[cid]=entry
            elif ck["disposition"]=="supported_observation" and cid not in errors and cid not in observations:
                if row.get("mr_relation")=="PRE_EXISTING_UNRELATED":continue
                anchor=_ordinary_anchor(row,intake,repo_root)
                if not anchor:
                    errors[cid]="ordinary_claim_conflict: bounded effect has no source anchor at the reviewed head"
                else:
                    c=row["claim_check"]
                    why=row.get("disposition_reason")
                    if not why and isinstance(row.get("reason"),dict):
                        why=row["reason"].get("impact")
                    if not isinstance(why,str) or not why.strip():
                        errors[cid]="ordinary_claim_conflict: bounded effect lacks a disposition reason"
                        continue
                    code_observations[cid]={"candidate_id":cid,"title":row.get("title"),"basis":"source_inference",
                        "location":anchor,"evidence":c["evidence"],"control":c["control"],
                        "disposition_reason":why,"verdict":row.get("falsifier_verdict",row.get("verdict"))}
    for supplied in patch_behavior_records or []:
        rec=json.loads(supplied) if isinstance(supplied,(bytes,str)) else supplied
        cid=rec.get("candidate_id") if isinstance(rec,dict) else None
        if (not isinstance(cid,str) or occurrences[cid]!=1 or cid in behavior_checks
                or verdict_rows[cid].get("finding_kind") not in ORDINARY):
            raise ValueError("a host patch record must identify one unique ordinary adjudication")
        row=verdict_rows[cid];g=ground.get(cid,{})
        staged_alt=(g.get("ordinary_cross_file_fix") and g.get("patch_status")=="BEHAVIOR_PENDING")
        if (ground_ids[cid]==1 and g.get("candidate_sha256")==candidate_digest(row) and
                ((g.get("grounding_passed") is True and g.get("patch_status")=="APPLIED_CLEAN") or staged_alt) and
                row.get("falsifier_verdict",row.get("verdict")) in ALLOWED_CONFIRMED_VERDICTS):
            diff=g.get("verified_patch_diff") or (row.get("solution") or {}).get("patch_diff")
        else:diff=None
        try:res=check_patch_behavior(rec,cid,(intake or {}).get("head_commit"),diff)
        except ValueError as exc:res={"candidate_id":cid,"status":"needs_reconciliation","errors":[str(exc)]}
        behavior_checks[cid]=res
        if res["status"]!="passes_recorded_cases":
            errors.setdefault(cid,"patch_pending: "+res["status"])
    for cid,g in ground.items():
        alt = g.get("ordinary_cross_file_fix") or {}
        if (alt.get("behavior_check") and alt.get("head")==(intake or {}).get("head_commit") and
                ground_ids[cid]==1 and cid in verdict_rows and g.get("candidate_sha256")==candidate_digest(verdict_rows[cid])):
            behavior_checks.setdefault(cid,alt["behavior_check"])
    # An unchanged-control regression belongs to the actual patch bytes. A second ordinary
    # nomination with the same fix cannot make that regression disappear at de-duplication.
    regressed={res["patch_sha256"]:cid for cid,res in behavior_checks.items() if res["status"]=="reject_patch"
               and any(c["state"]=="regression" for c in res["cases"])}
    if regressed:
        for row in adjudicated:
            cid=row.get("candidate_id");g=ground.get(cid,{})
            if row.get("finding_kind") not in ORDINARY or g.get("candidate_sha256")!=candidate_digest(row):continue
            diff=g.get("verified_patch_diff") or ((row.get("solution") or {}).get("patch_diff") if isinstance(row.get("solution"),dict) else None)
            source=regressed.get(hashlib.sha256(diff.encode()).hexdigest()) if isinstance(diff,str) else None
            if source and cid!=source:errors.setdefault(cid,f"patch_pending: identical verified patch regressed a control for {source}")
    static_checks, static_vetoes, static_source, static_diffs = collect_static_counterexamples(
        patch_static_counterexamples or [], verdict_rows, occurrences, ground, ground_ids, intake, counterexample_repo)
    for cid in errors:
        pending_impact.pop(cid,None)
        if cid in attached_impact:
            observations[cid].pop("source_effect_pending_impact",None)
            attached_impact.discard(cid)
    accepted, filtered_out = reduce_candidates(
        candidates_doc, grounding_report, intake, min_confidence, repo_root=repo_root, observation_errors=errors,
        ordinary_patch_vetoes=static_vetoes
    )
    for row in candidates_doc.get("refuted", []):
        if row.get("candidate_id") in errors:
            filtered_out.append({**row, "filter_reason": errors[row["candidate_id"]]})
        elif (ordinary_claims and row.get("finding_kind") in ORDINARY and
              str(row.get("falsifier_verdict",row.get("verdict"))).upper()=="NEEDS_EVIDENCE"):
            filtered_out.append({**row,"filter_reason":"verdict=NEEDS_EVIDENCE"})
    for row in filtered_out:
        cid=row.get("candidate_id");reason=row.get("filter_reason","")
        if row.get("finding_kind") not in ORDINARY:continue
        if row.get("falsifier_verdict",row.get("verdict")) not in ALLOWED_CONFIRMED_VERDICTS:continue
        g=ground.get(cid,{})
        if (ordinary_claims and reason.startswith("grounding_failed") and claim_checks.get(cid,{}).get("disposition")=="formal_candidate"
                and type(row.get("confidence")) in (int,float) and min_confidence<=row["confidence"]<=1
                and g.get("errors") and all(str(e).startswith(_PATCH_ERRORS) for e in g["errors"])):
            reason=row["filter_reason"]="patch_pending: "+"; ".join(g["errors"])
        if reason.startswith("patch_pending"):
            patch_pending[cid]={"candidate_id":cid,"title":row.get("title"),"verdict":row.get("falsifier_verdict",row.get("verdict")),
                "reason":reason,"location":row.get("root_cause_location"),"behavior_status":behavior_checks.get(cid,{}).get("status")}
            alt=g.get("ordinary_cross_file_fix") or {}
            if (alt.get("patch_sha256") and alt.get("head")==(intake or {}).get("head_commit") and isinstance(g.get("verified_patch_diff"),str)
                    and g.get("candidate_sha256")==candidate_digest(verdict_rows.get(cid,{}))):
                patch_pending[cid].update(target_file=alt["target_file"],head=alt["head"],patch_sha256=alt["patch_sha256"],
                                          verified_patch_diff=g["verified_patch_diff"])
            if cid in static_source:
                chk = static_checks[static_source[cid]]
                entry = patch_pending[cid]
                entry.update(static_counterexample_status=chk["status"],counterexample_candidate_id=static_source[cid],
                             counterexample_record_sha256=chk["record_sha256"],upstream_executed=False)
                original = row.get("reason")
                if isinstance(original,dict):
                    entry["diagnosis"]={k:original[k] for k in ("mechanism","trigger_example","impact")
                                        if isinstance(original.get(k),str) and original[k].strip()}
                if isinstance(static_diffs[cid],str):
                    entry.update(patch_sha256=hashlib.sha256(static_diffs[cid].encode()).hexdigest(),
                                 withheld_patch_diff=static_diffs[cid])
                    entry.pop("verified_patch_diff",None)
    completion = (_ordinary_completeness(ordinary_completeness, intake, raw_candidates, candidates_doc)
                  if ordinary_completeness is not None else None)
    pending_ids=set(patch_pending) if ordinary_claims or patch_behavior_records or patch_static_counterexamples else set()
    md_text = render_markdown(accepted, filtered_out, intake, cwe_by_id, repo_root=repo_root,
                              ordinary_completeness=completion, ordinary_pending_repairs=pending_ids)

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
        "review_status": "incomplete" if any(_pending(f) for f in filtered_out) else "complete",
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
    if completion is not None:
        result_doc["ordinary_completeness"] = completion
        if completion["status"] == "incomplete":
            result_doc["review_status"] = "incomplete"
    if pending_ids:
        result_doc["summary"].update(formal_findings_with_usable_repairs=len(accepted),
                                     confirmed_candidates_with_pending_repairs=len(pending_ids),pending_repair_candidate_ids=sorted(pending_ids))
    if ordinary_claims or patch_behavior_records or patch_static_counterexamples:
        result_doc.update(ordinary_claim_checks=claim_checks, ordinary_observations=[*code_observations.values(),*pending_impact.values()],
                          patch_behavior_checks=behavior_checks,patch_pending=list(patch_pending.values()))
        if patch_static_counterexamples:
            result_doc["patch_static_counterexample_checks"]=static_checks
        if code_observations:
            md_text+="\n## 低影响源码观察（代码推断，未独立实测）\n\n"
            for x in code_observations.values():
                loc=x["location"]
                md_text+=f"- {x['candidate_id']} · {loc['file']} L{loc['start_line']}–{loc['end_line']}。{x['evidence']} 对照为 {x['control']}\n"
        if pending_impact:
            md_text+="\n## 源码已支持的现象（影响待证）\n\n"
            for x in pending_impact.values():
                loc=x["location"]
                md_text+=f"- {x['candidate_id']} · {x['title'] or ''}（{loc['file']} L{loc['start_line']}–{loc['end_line']}）\n"
                md_text+=f"  - 源码依据为 {x['evidence']}\n  - 正常对照为 {x['control']}\n  - 影响待证原因是 {x['disposition_reason']}\n"
        if patch_pending:
            md_text+="\n## 已确认的候选（修复待验证）\n\n"
            for x in patch_pending.values():
                md_text+=f"- {x['candidate_id']} · {x['title'] or ''}。保留原判定 {x['verdict']}。{x['reason']}\n"
                if (x.get("diagnosis") or {}).get("mechanism"):
                    md_text+=f"  - 原诊断机制为 {x['diagnosis']['mechanism']}\n"
                if x.get("static_counterexample_status")=="reject_patch_static":
                    c=static_checks[x["counterexample_candidate_id"]]
                    parts=[f"触发条件为 {c['trigger']}", f"预期为 {c['expected']}", f"按补丁推断为 {c['after_patch']}", c["reason"]]
                    md_text+="  - 独立静态反证，未执行上游代码。"+" ".join(s.rstrip() if s.rstrip().endswith(("。","！","？",".","!","?")) else s.rstrip()+"。" for s in parts)+"\n"
                    md_text+="  - 固定源码 "+ "、".join(f"{a['file']} L{a['start_line']}–{a['end_line']}" for a in c["anchors"])+"。\n"
                elif x.get("verified_patch_diff") and x.get("patch_sha256"):
                    md_text+=f"  - 修复文件 {x['target_file']}，SHA-256 {x['patch_sha256']}。可从 JSON 的 patch_pending[].verified_patch_diff 取出原补丁做独立对照。\n"
    if checks:
        result_doc["observation_checks"] = checks
        published_ids = {item["candidate_id"] for item in accepted}
        measured = [v for k, v in observations.items() if k not in published_ids]
        result_doc["measured_observations"] = measured
        if measured:
            md_text += "\n## 已核对的观测（未列入正式缺陷）\n\n"
            for v in measured:
                md_text += f"- {v['candidate_id']}（{v['verdict']}）\n"
                for row in v["measurements"]:
                    md_text += f"  - {row['input']} — {row['value']} {row['unit']}\n"
                if v.get("source_effect_pending_impact"):
                    x=v["source_effect_pending_impact"];loc=x["location"]
                    md_text+=f"  - 源码依据为 {loc['file']} L{loc['start_line']}–{loc['end_line']}。{x['evidence']}\n"
                    md_text+=f"  - 正常对照为 {x['control']}\n  - 影响待证原因是 {x['disposition_reason']}\n"
                elif v.get("disposition_reason"):
                    md_text += f"  - 复核意见为 {v['disposition_reason']}\n"
    if raw_candidates is not None:
        history = candidate_history(raw_candidates, candidates_doc, accepted, filtered_out)
        for item in history["items"]:
            if item["state"]=="refuted" and item["candidate_id"] in code_observations:item["state"]="source_observation"
        result_doc["candidate_history"] = history
        if not history["reconciled"]:
            result_doc["review_status"] = "incomplete"
            md_text += "\n> 有原始候选缺少唯一、可追溯的处理记录，本次检视未完成。\n"
        waiting = [r for r in history["items"] if r["state"] == "needs_evidence" and
                   r["candidate_id"] not in pending_impact and r["candidate_id"] not in attached_impact]
        if waiting:
            md_text += "\n## 尚待核实的问题\n\n" + "\n".join(
                f"- {r['title'] or r['candidate_id']}。{r['filter_reason'] if str(r['filter_reason']).startswith(('observation_conflict','ordinary_claim_conflict')) else r['disposition_reason']}" for r in waiting) + "\n"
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
        out_md.write_text(md_text, encoding="utf-8", newline="\n")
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
    parser.add_argument("--raw-candidates", type=Path, help="cross-check discovery IDs and retain their dispositions")
    parser.add_argument("--ordinary-claims", action="store_true", help="check ordinary effect/impact decisions")
    parser.add_argument("--ordinary-completeness", type=Path, help="host topic plan and adjudication transport receipts for this head")
    parser.add_argument("--patch-behavior-record", action="append", type=Path, help="host patch behavior record (repeatable)")
    parser.add_argument("--patch-static-counterexample", action="append", type=Path, help="independent host static objection to an ordinary repair (repeatable)")
    parser.add_argument("--observation-record", action="append", type=Path,
                        help="independent host measurement for one ordinary finding (repeatable)")
    parser.add_argument("--grounding", required=True, type=Path)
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
    ordinary_state = None
    if args.ordinary_completeness is not None:
        try:
            ordinary_state = args.ordinary_completeness.read_bytes()
        except OSError:
            ordinary_state = b""  # Keep valid findings and report that the requested host record could not be verified.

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
        raw_candidates=json.loads(args.raw_candidates.read_text(encoding="utf-8")) if args.raw_candidates else None,
        observation_records=[p.read_bytes() for p in args.observation_record or []],
        ordinary_claims=args.ordinary_claims, patch_behavior_records=[p.read_bytes() for p in args.patch_behavior_record or []],
        ordinary_completeness=ordinary_state,
        patch_static_counterexamples=[p.read_bytes() for p in args.patch_static_counterexample or []],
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
    if ordinary_state is not None:
        out_meta["review_status"] = result["review_status"]
    print(json.dumps(out_meta, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
