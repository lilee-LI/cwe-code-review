#!/usr/bin/env python3
"""Ordinary-review delivery reconciliation, anchor verification, and history helpers."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import subprocess

from ordinary_claim_check import GIT_ID, ORDINARY
from ordinary_patch_counterexample import pinned_source
from patch_check import candidate_digest
from review_tree import source_root

ALLOWED_CONFIRMED_VERDICTS = {"CONFIRMED_STATIC", "CONFIRMED"}
_PATCH_ERRORS = (
    "source_edits failed verification:",
    "patch_diff failed verification:",
    "missing unified patch_diff",
    "cross_file_patch_behavior:",
    "expected an object for solution",
    "solution.fix_guidance is missing or too short",
    "patch breaks brace/paren balance:",
)


def _pending(row: dict) -> bool:
    reason = row.get("filter_reason", "")
    return (
        reason.startswith(
            ("observation_conflict", "ordinary_claim_conflict", "patch_pending", "grounding_", "confidence_missing", "mr_relation_missing")
        )
        or (reason.startswith("verdict=") and reason not in {"verdict=REFUTED", "verdict=PRE_EXISTING_UNRELATED"})
    )


def collect_json_files(explicit: list[Path] | None, auto_dir: Path | None) -> list[Path]:
    """Return explicit paths first, then sorted *.json files under auto_dir, deduplicated by resolved path."""
    out: list[Path] = []
    seen: set[Path] = set()
    for path in explicit or []:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            out.append(path)
    if auto_dir is not None and auto_dir.is_dir():
        for path in sorted(auto_dir.glob("*.json")):
            if path.is_file():
                key = path.resolve()
                if key not in seen:
                    seen.add(key)
                    out.append(path)
    return out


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
        elif str(drops.get(cid, "")).startswith(("observation_conflict", "ordinary_claim_conflict")):
            state = "needs_evidence"
        elif verdict == "REFUTED":
            state = "refuted"
        elif verdict == "NEEDS_EVIDENCE":
            state = "needs_evidence"
        elif cid in drops or verdict == "PRE_EXISTING_UNRELATED":
            state = "filtered"
        else:
            state = "merged"
        rows.append(
            {
                "candidate_id": cid,
                "title": (first[0] if first else r).get("title"),
                "state": state,
                "verdict": verdict,
                "disposition_reason": rationale,
                "filter_reason": drops.get(cid),
            }
        )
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
    return {
        "head": head,
        "record_head": record.get("head") if isinstance(record.get("head"), str) else None,
        "status": "incomplete" if errors or missing_topics or missing_ids else "complete",
        "planned_topics": planned,
        "discovery": states,
        "missing_topics": missing_topics,
        "expected_adjudication_ids": sorted(expected),
        "verified_returned_ids": sorted(trusted),
        "missing_adjudication_ids": missing_ids,
        "errors": errors,
    }


def _ordinary_anchor(row, intake, repo):
    """Verify a bounded observation points into a captured source file or the named Git object."""
    loc = row.get("root_cause_location") or {}
    if not isinstance(loc, dict) or not GIT_ID.fullmatch(str((intake or {}).get("head_commit", ""))):
        return None
    path, start = loc.get("file"), loc.get("start_line")
    end = loc.get("end_line", start)
    if (
        not isinstance(path, str)
        or not path
        or PureWindowsPath(path).drive
        or "\\" in path
        or PurePosixPath(path).is_absolute()
        or any(s in ("", ".", "..", ".git") for s in path.split("/"))
        or type(start) != int
        or type(end) != int
        or not 1 <= start <= end
    ):
        return None
    try:
        if intake.get("source_snapshot"):
            root = source_root(repo or Path("."), intake)
            src = (root / path).resolve()
            if not src.is_relative_to(root) or not src.is_file():
                return None
            data = src.read_bytes()
        elif repo:
            obj = f"{intake['head_commit']}:{path}"
            data = subprocess.check_output(["git", "-C", str(repo), "cat-file", "blob", obj], timeout=15, stderr=subprocess.DEVNULL)
        else:
            return None
        lines = data.decode("utf-8").splitlines()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return None
    if end > len(lines) or not any(l.strip() for l in lines[start - 1 : end]):
        return None
    return {"file": path, "start_line": start, "end_line": end, "head": intake["head_commit"]}


def _source_effect_pending_impact(row, raw, intake, repo):
    """Retain the evidenced effect without making an inference about its practical impact."""
    claim = row["claim_check"]
    reason = row.get("disposition_reason")
    head = (intake or {}).get("head_commit")
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or row.get("mr_relation") == "PRE_EXISTING_UNRELATED"
        or not isinstance(head, str)
        or not GIT_ID.fullmatch(head)
        or " ".join(claim["evidence"].split()) == " ".join(claim["control"].split())
    ):
        return None
    loc = row.get("root_cause_location")
    if loc is None:
        loc = raw.get("root_cause_location")
    if not isinstance(loc, dict):
        return None
    file = loc.get("file")
    start = loc.get("start_line")
    end = loc.get("end_line", start)
    if type(start) is not int or type(end) is not int or not 1 <= start <= end:
        return None
    try:
        contents, origin = pinned_source(file, head, repo, intake)
        lines = contents.decode("utf-8").splitlines()
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    selected = lines[start - 1 : end]
    snippet = loc.get("code_snippet")
    if (
        end > len(lines)
        or not any(s.strip() for s in selected)
        or (
            snippet is not None
            and (
                not isinstance(snippet, str)
                or not snippet.strip()
                or " ".join(snippet.split()) not in " ".join(" ".join(selected).split())
            )
        )
    ):
        return None
    return {
        "candidate_id": row["candidate_id"],
        "title": row.get("title") or raw.get("title"),
        "basis": "source_inference",
        "effect": "supported",
        "impact": "unresolved",
        "verdict": "NEEDS_EVIDENCE",
        "location": {
            "file": file,
            "start_line": start,
            "end_line": end,
            "head": head,
            "source_sha256": hashlib.sha256(contents).hexdigest(),
            "read_from": origin,
        },
        "evidence": claim["evidence"],
        "control": claim["control"],
        "disposition_reason": reason,
    }


def _bound_cross_file_fix(ground, row, intake):
    fix = ground.get("ordinary_cross_file_fix") or {}
    res = fix.get("behavior_check", {})
    diff = ground.get("verified_patch_diff")
    head = (intake or {}).get("head_commit")
    digest = hashlib.sha256(diff.encode()).hexdigest() if isinstance(diff, str) and diff else None
    return (
        row.get("finding_kind") in ORDINARY
        and (intake or {}).get("mode") == "mr"
        and digest is not None
        and fix.get("candidate_sha256") == candidate_digest(row)
        and row.get("candidate_id") == fix.get("candidate_id") == res.get("candidate_id")
        and bool(head)
        and head == fix.get("head") == res.get("head")
        and digest == fix.get("patch_sha256") == res.get("patch_sha256")
        and res.get("status") == "passes_recorded_cases"
        and isinstance(res.get("cases"), list)
        and {(x.get("role"), x.get("state")) for x in res["cases"] if isinstance(x, dict)}
        == {("trigger", "fixed"), ("control", "preserved")}
    )
