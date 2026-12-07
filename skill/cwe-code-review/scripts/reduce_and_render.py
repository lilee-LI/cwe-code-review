#!/usr/bin/env python3
"""Stage 6: Canonical Candidate Reducer + Review Comment List (Markdown & JSON) Renderer."""
from __future__ import annotations

import argparse
from collections import Counter
import fnmatch
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any

from check_review_observation import check as check_observation
from ordinary_claim_check import ORDINARY, check_candidate as check_ordinary_claim, check_patch_behavior
from ordinary_delivery import (
    ALLOWED_CONFIRMED_VERDICTS,
    _PATCH_ERRORS,
    _bound_cross_file_fix,
    _ordinary_anchor,
    _ordinary_completeness,
    _pending,
    _source_effect_pending_impact,
    candidate_history,
    collect_json_files as _collect_json_files,
)
from ordinary_patch_counterexample import collect as collect_static_counterexamples
from patch_check import candidate_digest
from render_outputs import (
    SARIF_LEVEL_MAP,
    _compute_fingerprint,
    append_ordinary_markdown_sections,
    render_markdown,
    render_sarif,
)
from review_tree import source_root

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "configs" / "cwe_catalog.json"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
INLINE_IGNORE_RE = re.compile(r"cwe-ignore\s*:\s*(ALL|CWE-\d+(?:\s*,\s*CWE-\d+)*)", re.IGNORECASE)


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int, tolerance: int = 3) -> bool:
    return not (a_end + tolerance < b_start or b_end + tolerance < a_start)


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
        elif g.get("ordinary_cross_file_fix") and g.get("grounding_passed") and not _bound_cross_file_fix(g, cand, intake):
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
            if (
                eloc["file"] == f_rel
                and existing["primary_cwe"].upper() == cwe
                and eloc.get("symbol") == loc.get("symbol")
                and _spans_overlap(eloc["start_line"], eloc.get("end_line", eloc["start_line"]), s_ln, e_ln, 0)
                and existing["solution"]["patch_diff"] == enriched["solution"]["patch_diff"]
            ):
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
        rows = [r for r in candidates_doc.get("candidates", []) + candidates_doc.get("refuted", []) if r.get("candidate_id") == cid]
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
                "candidate_id": cid,
                "record_sha256": res["record_sha256"],
                "head": meta["head"],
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
            if not isinstance(group, list) or not all(isinstance(r, dict) for r in group):
                raise ValueError("expected an explicit list of ordinary adjudication rows")
            adjudicated.extend(group)
    verdict_rows = {r.get("candidate_id"): r for r in adjudicated}
    occurrences = Counter(r.get("candidate_id") for r in adjudicated)
    ground = {r.get("candidate_id"): r for r in grounding_report["results"]}
    ground_ids = Counter(r.get("candidate_id") for r in grounding_report["results"])
    if ordinary_claims:
        raw_rows = (raw_candidates or {}).get("candidates", (raw_candidates or {}).get("raw_candidates", []))
        raw_by_id = {r["candidate_id"]: r for r in raw_rows if isinstance(r, dict) and isinstance(r.get("candidate_id"), str)}
        raw_counts = Counter(r["candidate_id"] for r in raw_rows if isinstance(r, dict) and isinstance(r.get("candidate_id"), str))
        raw_kinds = {
            r.get("candidate_id"): r.get("finding_kind")
            for r in raw_rows
            if isinstance(r, dict) and isinstance(r.get("finding_kind"), str)
        }
        for row in adjudicated:
            cid = row.get("candidate_id")
            ck = check_ordinary_claim(row)
            if raw_kinds.get(cid) in ORDINARY and row.get("finding_kind") != raw_kinds[cid]:
                ck.update(status="needs_reconciliation", disposition="needs_evidence")
                ck["errors"].append("ordinary finding kind differs from its discovery record")
            if ck["status"] == "not_applicable":
                continue
            ck["verdict"] = row.get("falsifier_verdict", row.get("verdict"))
            claim_checks[cid] = ck
            if ck["status"] != "consistent" or occurrences[cid] != 1:
                errors.setdefault(cid, "ordinary_claim_conflict: " + ", ".join(ck["errors"] or ["ambiguous candidate ID"]))
            elif (
                ck["disposition"] == "needs_evidence"
                and str(ck["verdict"]).upper() == "NEEDS_EVIDENCE"
                and row["claim_check"].get("effect") == "supported"
                and row["claim_check"].get("impact") == "unresolved"
                and cid not in errors
                and raw_counts[cid] == 1
                and ground_ids[cid] <= 1
                and (ground_ids[cid] == 0 or ground[cid].get("candidate_sha256") == candidate_digest(row))
            ):
                entry = _source_effect_pending_impact(row, raw_by_id[cid], intake, counterexample_repo)
                if entry is not None:
                    if cid in observations:
                        observations[cid]["source_effect_pending_impact"] = entry
                        attached_impact.add(cid)
                    else:
                        pending_impact[cid] = entry
            elif ck["disposition"] == "supported_observation" and cid not in errors and cid not in observations:
                if row.get("mr_relation") == "PRE_EXISTING_UNRELATED":
                    continue
                anchor = _ordinary_anchor(row, intake, repo_root)
                if not anchor:
                    errors[cid] = "ordinary_claim_conflict: bounded effect has no source anchor at the reviewed head"
                else:
                    c = row["claim_check"]
                    why = row.get("disposition_reason")
                    if not why and isinstance(row.get("reason"), dict):
                        why = row["reason"].get("impact")
                    if not isinstance(why, str) or not why.strip():
                        errors[cid] = "ordinary_claim_conflict: bounded effect lacks a disposition reason"
                        continue
                    code_observations[cid] = {
                        "candidate_id": cid,
                        "title": row.get("title"),
                        "basis": "source_inference",
                        "location": anchor,
                        "evidence": c["evidence"],
                        "control": c["control"],
                        "disposition_reason": why,
                        "verdict": row.get("falsifier_verdict", row.get("verdict")),
                    }
    for supplied in patch_behavior_records or []:
        rec = json.loads(supplied) if isinstance(supplied, (bytes, str)) else supplied
        cid = rec.get("candidate_id") if isinstance(rec, dict) else None
        if not isinstance(cid, str) or occurrences[cid] != 1 or cid in behavior_checks or verdict_rows[cid].get("finding_kind") not in ORDINARY:
            raise ValueError("a host patch record must identify one unique ordinary adjudication")
        row = verdict_rows[cid]
        g = ground.get(cid, {})
        staged_alt = g.get("ordinary_cross_file_fix") and g.get("patch_status") == "BEHAVIOR_PENDING"
        if (
            ground_ids[cid] == 1
            and g.get("candidate_sha256") == candidate_digest(row)
            and ((g.get("grounding_passed") is True and g.get("patch_status") == "APPLIED_CLEAN") or staged_alt)
            and row.get("falsifier_verdict", row.get("verdict")) in ALLOWED_CONFIRMED_VERDICTS
        ):
            diff = g.get("verified_patch_diff") or (row.get("solution") or {}).get("patch_diff")
        else:
            diff = None
        try:
            res = check_patch_behavior(rec, cid, (intake or {}).get("head_commit"), diff)
        except ValueError as exc:
            res = {"candidate_id": cid, "status": "needs_reconciliation", "errors": [str(exc)]}
        behavior_checks[cid] = res
        if res["status"] != "passes_recorded_cases":
            errors.setdefault(cid, "patch_pending: " + res["status"])
    for cid, g in ground.items():
        alt = g.get("ordinary_cross_file_fix") or {}
        if (
            alt.get("behavior_check")
            and alt.get("head") == (intake or {}).get("head_commit")
            and ground_ids[cid] == 1
            and cid in verdict_rows
            and g.get("candidate_sha256") == candidate_digest(verdict_rows[cid])
        ):
            behavior_checks.setdefault(cid, alt["behavior_check"])
    # An unchanged-control regression belongs to the actual patch bytes. A second ordinary
    # nomination with the same fix cannot make that regression disappear at de-duplication.
    regressed = {
        res["patch_sha256"]: cid
        for cid, res in behavior_checks.items()
        if res["status"] == "reject_patch" and any(c["state"] == "regression" for c in res["cases"])
    }
    if regressed:
        for row in adjudicated:
            cid = row.get("candidate_id")
            g = ground.get(cid, {})
            if row.get("finding_kind") not in ORDINARY or g.get("candidate_sha256") != candidate_digest(row):
                continue
            diff = g.get("verified_patch_diff") or ((row.get("solution") or {}).get("patch_diff") if isinstance(row.get("solution"), dict) else None)
            source = regressed.get(hashlib.sha256(diff.encode()).hexdigest()) if isinstance(diff, str) else None
            if source and cid != source:
                errors.setdefault(cid, f"patch_pending: identical verified patch regressed a control for {source}")
    static_checks, static_vetoes, static_source, static_diffs = collect_static_counterexamples(
        patch_static_counterexamples or [], verdict_rows, occurrences, ground, ground_ids, intake, counterexample_repo
    )
    for cid in errors:
        pending_impact.pop(cid, None)
        if cid in attached_impact:
            observations[cid].pop("source_effect_pending_impact", None)
            attached_impact.discard(cid)
    accepted, filtered_out = reduce_candidates(
        candidates_doc,
        grounding_report,
        intake,
        min_confidence,
        repo_root=repo_root,
        observation_errors=errors,
        ordinary_patch_vetoes=static_vetoes,
    )
    for row in candidates_doc.get("refuted", []):
        if row.get("candidate_id") in errors:
            filtered_out.append({**row, "filter_reason": errors[row["candidate_id"]]})
        elif (
            ordinary_claims
            and row.get("finding_kind") in ORDINARY
            and str(row.get("falsifier_verdict", row.get("verdict"))).upper() == "NEEDS_EVIDENCE"
        ):
            filtered_out.append({**row, "filter_reason": "verdict=NEEDS_EVIDENCE"})
    for row in filtered_out:
        cid = row.get("candidate_id")
        reason = row.get("filter_reason", "")
        if row.get("finding_kind") not in ORDINARY:
            continue
        if row.get("falsifier_verdict", row.get("verdict")) not in ALLOWED_CONFIRMED_VERDICTS:
            continue
        g = ground.get(cid, {})
        if (
            ordinary_claims
            and reason.startswith("grounding_failed")
            and claim_checks.get(cid, {}).get("disposition") == "formal_candidate"
            and type(row.get("confidence")) in (int, float)
            and min_confidence <= row["confidence"] <= 1
            and g.get("errors")
            and all(str(e).startswith(_PATCH_ERRORS) for e in g["errors"])
        ):
            reason = row["filter_reason"] = "patch_pending: " + "; ".join(g["errors"])
        if reason.startswith("patch_pending"):
            patch_pending[cid] = {
                "candidate_id": cid,
                "title": row.get("title"),
                "verdict": row.get("falsifier_verdict", row.get("verdict")),
                "reason": reason,
                "location": row.get("root_cause_location"),
                "behavior_status": behavior_checks.get(cid, {}).get("status"),
            }
            alt = g.get("ordinary_cross_file_fix") or {}
            if (
                alt.get("patch_sha256")
                and alt.get("head") == (intake or {}).get("head_commit")
                and isinstance(g.get("verified_patch_diff"), str)
                and g.get("candidate_sha256") == candidate_digest(verdict_rows.get(cid, {}))
            ):
                patch_pending[cid].update(
                    target_file=alt["target_file"],
                    head=alt["head"],
                    patch_sha256=alt["patch_sha256"],
                    verified_patch_diff=g["verified_patch_diff"],
                )
            if cid in static_source:
                chk = static_checks[static_source[cid]]
                entry = patch_pending[cid]
                entry.update(
                    static_counterexample_status=chk["status"],
                    counterexample_candidate_id=static_source[cid],
                    counterexample_record_sha256=chk["record_sha256"],
                    upstream_executed=False,
                )
                original = row.get("reason")
                if isinstance(original, dict):
                    entry["diagnosis"] = {
                        k: original[k] for k in ("mechanism", "trigger_example", "impact") if isinstance(original.get(k), str) and original[k].strip()
                    }
                if isinstance(static_diffs[cid], str):
                    entry.update(patch_sha256=hashlib.sha256(static_diffs[cid].encode()).hexdigest(), withheld_patch_diff=static_diffs[cid])
                    entry.pop("verified_patch_diff", None)
    completion = _ordinary_completeness(ordinary_completeness, intake, raw_candidates, candidates_doc) if ordinary_completeness is not None else None
    pending_ids = set(patch_pending) if ordinary_claims or patch_behavior_records or patch_static_counterexamples else set()
    md_text = render_markdown(
        accepted,
        filtered_out,
        intake,
        cwe_by_id,
        repo_root=repo_root,
        ordinary_completeness=completion,
        ordinary_pending_repairs=pending_ids,
    )

    cwe_counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    for item in accepted:
        cwe = str(item.get("primary_cwe", "")).upper()
        sev = str(item.get("severity", "MEDIUM")).upper()
        cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    suppressed_count = sum(1 for f in filtered_out if str(f.get("filter_reason", "")).startswith("suppressed_by_repo_ignore:"))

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
        result_doc["summary"].update(
            formal_findings_with_usable_repairs=len(accepted),
            confirmed_candidates_with_pending_repairs=len(pending_ids),
            pending_repair_candidate_ids=sorted(pending_ids),
        )
    ordinary_active = bool(ordinary_claims or patch_behavior_records or patch_static_counterexamples)
    if ordinary_active:
        result_doc.update(
            ordinary_claim_checks=claim_checks,
            ordinary_observations=[*code_observations.values(), *pending_impact.values()],
            patch_behavior_checks=behavior_checks,
            patch_pending=list(patch_pending.values()),
        )
        if patch_static_counterexamples:
            result_doc["patch_static_counterexample_checks"] = static_checks
    measured: list[dict[str, Any]] = []
    if checks:
        result_doc["observation_checks"] = checks
        published_ids = {item["candidate_id"] for item in accepted}
        measured = [v for k, v in observations.items() if k not in published_ids]
        result_doc["measured_observations"] = measured
    history: dict[str, Any] | None = None
    if raw_candidates is not None:
        history = candidate_history(raw_candidates, candidates_doc, accepted, filtered_out)
        for item in history["items"]:
            if item["state"] == "refuted" and item["candidate_id"] in code_observations:
                item["state"] = "source_observation"
        result_doc["candidate_history"] = history
        if not history["reconciled"]:
            result_doc["review_status"] = "incomplete"
    md_text = append_ordinary_markdown_sections(
        md_text,
        code_observations=code_observations if ordinary_active else {},
        pending_impact=pending_impact if ordinary_active else {},
        patch_pending=patch_pending if ordinary_active else {},
        static_checks=static_checks,
        measured=measured,
        history=history,
        attached_impact=attached_impact,
    )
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
    parser.add_argument("--work-dir", default=None, type=Path, help="Stage 0-4 work directory for standard artifact auto-discovery")
    parser.add_argument("--candidates", default=None, type=Path)
    parser.add_argument("--raw-candidates", type=Path, help="cross-check discovery IDs and retain their dispositions")
    parser.add_argument("--ordinary-claims", action="store_true", help="check ordinary effect/impact decisions")
    parser.add_argument("--ordinary-completeness", type=Path, help="host topic plan and adjudication transport receipts for this head")
    parser.add_argument("--patch-behavior-record", action="append", type=Path, help="host patch behavior record (repeatable)")
    parser.add_argument("--patch-static-counterexample", action="append", type=Path, help="independent host static objection to an ordinary repair (repeatable)")
    parser.add_argument("--observation-record", action="append", type=Path, help="independent host measurement for one ordinary finding (repeatable)")
    parser.add_argument("--grounding", default=None, type=Path)
    parser.add_argument("--intake", default=None, type=Path)
    parser.add_argument("--repo", default=None, type=Path)
    parser.add_argument("--catalog", default=DEFAULT_CATALOG_PATH, type=Path)
    parser.add_argument("--out-md", default=None, type=Path)
    parser.add_argument("--out-json", default=None, type=Path)
    parser.add_argument("--out-sarif", default=None, type=Path)
    parser.add_argument("--stage0-summary", default=None, type=Path)
    parser.add_argument("--min-confidence", default=0.65, type=float)
    args = parser.parse_args()

    if args.work_dir is not None:
        work_dir = args.work_dir
        candidates_path = args.candidates or (work_dir / "04_verified_candidates.json")
        grounding_path = args.grounding or (work_dir / "05_grounding_report.json")
        intake_path = args.intake or (work_dir / "00_intake.json" if (work_dir / "00_intake.json").is_file() else None)
        stage0_path = args.stage0_summary or (
            work_dir / "00_stage0_summary.json"
            if (work_dir / "00_stage0_summary.json").is_file()
            else candidates_path.parent / "00_stage0_summary.json"
        )
        raw_candidates_path = args.raw_candidates or (work_dir / "03_raw_candidates.json" if (work_dir / "03_raw_candidates.json").is_file() else None)
        ordinary_completeness_path = args.ordinary_completeness or (
            work_dir / "ordinary_delivery.json" if (work_dir / "ordinary_delivery.json").is_file() else None
        )
        patch_behavior_paths = _collect_json_files(args.patch_behavior_record, work_dir / "patch_behavior")
        static_ce_paths = _collect_json_files(args.patch_static_counterexample, work_dir / "patch_counterexamples")
        observation_paths = _collect_json_files(args.observation_record, work_dir / "observations")
        out_md = args.out_md if args.out_md is not None else (work_dir / "REVIEW_COMMENTS.md")
        out_json = args.out_json if args.out_json is not None else (work_dir / "review_result.json")
        ordinary_claims = bool(args.ordinary_claims or ordinary_completeness_path is not None)
    else:
        if args.candidates is None or args.grounding is None:
            parser.error("--candidates and --grounding are required unless --work-dir is provided")
        candidates_path = args.candidates
        grounding_path = args.grounding
        intake_path = args.intake
        stage0_path = args.stage0_summary or (candidates_path.parent / "00_stage0_summary.json")
        raw_candidates_path = args.raw_candidates
        ordinary_completeness_path = args.ordinary_completeness
        patch_behavior_paths = list(args.patch_behavior_record or [])
        static_ce_paths = list(args.patch_static_counterexample or [])
        observation_paths = list(args.observation_record or [])
        out_md = args.out_md if args.out_md is not None else Path("REVIEW_COMMENTS.md")
        out_json = args.out_json if args.out_json is not None else Path("review_result.json")
        ordinary_claims = args.ordinary_claims

    cands = json.loads(candidates_path.read_text(encoding="utf-8"))
    grounding = json.loads(grounding_path.read_text(encoding="utf-8")) if grounding_path and grounding_path.is_file() else None
    intake = json.loads(intake_path.read_text(encoding="utf-8")) if intake_path and intake_path.is_file() else None
    stage0_summary = json.loads(stage0_path.read_text(encoding="utf-8")) if stage0_path and stage0_path.is_file() else None
    ordinary_state = None
    if ordinary_completeness_path is not None:
        try:
            ordinary_state = ordinary_completeness_path.read_bytes()
        except OSError:
            ordinary_state = b""  # Keep valid findings and report that the requested host record could not be verified.

    result = reduce_and_render(
        candidates_doc=cands,
        grounding_report=grounding,
        intake=intake,
        catalog_path=args.catalog,
        out_md=out_md,
        out_json=out_json,
        min_confidence=args.min_confidence,
        repo_root=args.repo,
        out_sarif=args.out_sarif,
        stage0_summary=stage0_summary,
        raw_candidates=json.loads(raw_candidates_path.read_text(encoding="utf-8")) if raw_candidates_path else None,
        observation_records=[p.read_bytes() for p in observation_paths],
        ordinary_claims=ordinary_claims,
        patch_behavior_records=[p.read_bytes() for p in patch_behavior_paths],
        ordinary_completeness=ordinary_state,
        patch_static_counterexamples=[p.read_bytes() for p in static_ce_paths],
    )
    out_meta: dict[str, Any] = {
        "confirmed_count": result["summary"]["confirmed_count"],
        "filtered_count": result["summary"]["filtered_count"],
        "suppressed_count": result["summary"]["suppressed_count"],
        "out_md": out_md.as_posix(),
        "out_json": out_json.as_posix(),
    }
    if args.out_sarif is not None:
        out_meta["out_sarif"] = args.out_sarif.as_posix()
    if ordinary_state is not None:
        out_meta["review_status"] = result["review_status"]
    print(json.dumps(out_meta, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
