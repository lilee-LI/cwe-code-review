"""Check the internal consistency of ordinary review decisions and independent patch observations."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


ORDINARY = {"business_correctness", "performance"}
CONFIRM = {"CONFIRMED", "CONFIRMED_STATIC"}
EFFECTS = {"supported", "contradicted", "unresolved"}
IMPACTS = {"actionable", "bounded", "unresolved"}
GIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def check_candidate(candidate: dict) -> dict:
    """Interpret the optional claim_check. A pass cannot establish truth or publish a finding."""
    if not isinstance(candidate, dict):
        raise ValueError("expected a candidate object")
    cid = candidate.get("candidate_id")
    result = {"candidate_id": cid, "status": "not_applicable", "disposition": None, "errors": []}
    kind = candidate.get("finding_kind")
    if not isinstance(kind, str) or kind not in ORDINARY:
        return result
    errors = result["errors"]
    claim = candidate.get("claim_check")
    if not isinstance(claim, dict):
        claim = {}
        errors.append("missing claim_check")
    if not _text(cid):
        errors.append("missing candidate ID")
    effect = claim.get("effect")
    impact = claim.get("impact")
    if not isinstance(effect, str) or effect not in EFFECTS:
        errors.append("unknown effect")
    if not isinstance(impact, str) or impact not in IMPACTS:
        errors.append("unknown impact")
    for name in ("evidence", "control"):
        if not _text(claim.get(name)):
            errors.append(f"missing claim_check.{name}")
    verdict = candidate.get("falsifier_verdict", candidate.get("verdict"))
    if not isinstance(verdict, str):
        verdict = ""
    verdict = verdict.upper()
    disposition = None
    if verdict in CONFIRM:
        if effect != "supported" or impact != "actionable":
            errors.append("confirmation requires a supported effect and actionable impact")
        if not _text(claim.get("patch_control")):
            errors.append("missing unchanged behavior and trigger outcome for the proposed patch")
        disposition = "formal_candidate"
    elif verdict == "REFUTED":
        if effect == "supported" and impact == "bounded":
            disposition = "supported_observation"
        elif effect == "contradicted":
            disposition = "counterevidence"
        else:
            errors.append("refutation must distinguish a contradicted effect from a supported bounded effect")
    elif verdict == "NEEDS_EVIDENCE":
        disposition = "needs_evidence"
    elif verdict == "PRE_EXISTING_UNRELATED":
        disposition = "pre_existing"
    else:
        errors.append("unknown adjudication verdict")
    result.update(status="needs_reconciliation" if errors else "consistent",
                  disposition="needs_evidence" if errors else disposition)
    return result


def check_patch_behavior(record: dict, candidate_id: str, head: str, patch_diff: bytes | str) -> dict:
    """Compare typed, deterministic host observations at head and after the exact published patch.

    Expectations come from the caller's independent behavioral oracle. This function does
    not compile code, run the patch, infer a contract, or check a model's predicted counts.
    """
    if not isinstance(record, dict) or not _text(candidate_id) or not isinstance(head, str) or not GIT_ID.fullmatch(head):
        raise ValueError("supply a measurement record, a candidate ID and the full reviewed Git commit")
    if isinstance(patch_diff, str):
        patch_diff = patch_diff.encode("utf-8")
    if not isinstance(patch_diff, bytes) or not patch_diff.strip():
        raise ValueError("supply the exact nonempty Git-verified patch bytes")
    digest = hashlib.sha256(patch_diff).hexdigest()
    errors = []
    result = {"candidate_id": candidate_id, "head": head, "patch_sha256": digest, "cases": [], "status": None, "errors": errors}
    if record.get("candidate_id") != candidate_id or record.get("head") != head or record.get("patch_sha256") != digest:
        errors.append("record identity differs from the candidate, reviewed commit or verified patch bytes")
        result["status"] = "needs_reconciliation"
        return result
    if not _text(record.get("oracle")):
        errors.append("missing independent source of expected behavior")
    rows = record.get("cases")
    if not isinstance(rows, list) or not rows:
        errors.append("missing behavioral observations")
        rows = []
    seen = set()
    roles = set()
    reject = False
    incomplete = False
    scalars = (str, int, bool, type(None))
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            errors.append(f"invalid case {index}")
            continue
        name = row.get("id")
        role = row.get("role")
        if not _text(name) or name in seen or role not in ("trigger", "control") or not _text(row.get("input")) or not _text(row.get("unit")):
            errors.append(f"invalid or duplicate behavioral case {index}")
            continue
        seen.add(name)
        if not all(key in row and type(row[key]) in scalars for key in ("before", "after", "expected")):
            errors.append(f"{name} requires observed before/after and independent expected scalar values")
            continue
        before, after, expected = (row[k] for k in ("before", "after", "expected"))
        roles.add(role)
        # bool is a subclass of int in Python. A count of zero is not the Boolean false.
        matched_before = type(before) is type(expected) and before == expected
        matched_after = type(after) is type(expected) and after == expected
        if matched_before and not matched_after:
            state = "regression"
            reject = True
        elif role == "trigger":
            if matched_before:
                state = "did_not_reproduce"
                incomplete = True
            elif matched_after:
                state = "fixed"
            else:
                state = "still_observed"
                reject = True
        elif not matched_before:
            state = "invalid_control"
            incomplete = True
        else:
            state = "preserved"
        result["cases"].append({"id": name, "role": role, "state": state})
    if roles != {"trigger", "control"}:
        errors.append("the behavioral record needs a trigger and an unchanged control")
    result["status"] = ("needs_reconciliation" if errors else "reject_patch" if reject
                        else "inconclusive" if incomplete else "passes_recorded_cases")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    p = sub.add_parser("decision", help="check one candidate that contains claim_check")
    p.add_argument("candidate", type=Path)
    p = sub.add_parser("patch", help="check a separately supplied host record for a verified patch")
    p.add_argument("record", type=Path)
    p.add_argument("--candidate-id", required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--patch", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == "decision":
            result = check_candidate(json.loads(args.candidate.read_bytes()))
        else:
            result = check_patch_behavior(json.loads(args.record.read_bytes()), args.candidate_id, args.head, args.patch.read_bytes())
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return int(result["status"] not in {"consistent", "not_applicable", "passes_recorded_cases"})


if __name__ == "__main__":
    raise SystemExit(main())
