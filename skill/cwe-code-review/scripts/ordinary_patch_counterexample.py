"""Bind an independent static objection to the exact ordinary repair and pinned source it cites."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess

from ordinary_claim_check import GIT_ID, ORDINARY
from patch_check import candidate_digest


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse_record(source):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate property in a static counterexample")
            result[key] = value
        return result
    if isinstance(source, dict):
        wire = json.dumps(source, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    elif isinstance(source, str):
        wire = source.encode()
    elif isinstance(source, bytes):
        wire = source
    else:
        raise ValueError("expected a host static counterexample JSON object")
    obj = json.loads(wire, object_pairs_hook=unique)
    if not isinstance(obj, dict) or not isinstance(obj.get("candidate_id"), str) or not obj["candidate_id"].strip():
        raise ValueError("static counterexample has no candidate identity")
    return obj, sha(wire)


def pinned_source(file, head, repo, intake):
    if (not isinstance(file, str) or not file or not file.isprintable() or PureWindowsPath(file).drive or
            ":" in file or "\\" in file or any(x.lower() in {"", ".", "..", ".git"} for x in file.split("/"))):
        raise ValueError("invalid repository-relative source path")
    if repo is not None:
        # --literal-pathspecs prevents a filename being interpreted as a pattern. The Git
        # object is used even when both the mutable checkout and the Stage 0 snapshot exist.
        git = ["git", "--literal-pathspecs", "-C", str(repo)]
        is_repo = subprocess.run(git + ["rev-parse", "--git-dir"], capture_output=True, timeout=10)
        if is_repo.returncode == 0:
            entry = subprocess.check_output(git + ["ls-tree", "-z", "--full-tree", head, "--", file],
                                           stderr=subprocess.DEVNULL, timeout=15)
            entries = [e for e in entry.split(b"\0") if e]
            if len(entries) != 1:
                raise ValueError("anchor is absent from the reviewed Git tree")
            attrs, raw_file = entries[0].split(b"\t", 1)
            mode, kind, oid = attrs.split()
            if kind != b"blob" or mode not in (b"100644", b"100755") or os.fsdecode(raw_file) != file:
                raise ValueError("anchor must identify one regular file in the reviewed Git tree")
            raw = subprocess.check_output(git + ["cat-file", "blob", oid.decode("ascii")],
                                          stderr=subprocess.DEVNULL, timeout=15)
            return raw, "git_blob"
    if not intake.get("source_snapshot"):
        raise ValueError("no reviewed Git tree or captured source snapshot")
    root = Path(intake["source_snapshot"]).resolve()
    target = (root / file).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError("anchor is outside or absent from the captured source")
    return target.read_bytes(), "source_snapshot"


def check(record, receipt_hash, cid, head, diff, repo, intake):
    errors = []
    data = {"candidate_id": cid, "record_sha256": receipt_hash, "head": head,
            "patch_sha256": sha(diff.encode()) if isinstance(diff, str) and diff.strip() else None,
            "basis": "independent_static_counterexample", "upstream_executed": False,
            "status": "needs_reconciliation", "anchors": [], "errors": errors}
    keys = {"schema_version","candidate_id","head","patch_sha256","trigger","expected","after_patch","reason","anchors"}
    if set(record) != keys or type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        errors.append("invalid static counterexample schema")
    if (not isinstance(head, str) or not GIT_ID.fullmatch(head) or record.get("candidate_id") != cid or
            record.get("head") != head or not data["patch_sha256"] or record.get("patch_sha256") != data["patch_sha256"]):
        errors.append("candidate, reviewed head or verified patch identity differs")
        return data
    for field in ("trigger", "expected", "after_patch", "reason"):
        val = record.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing static counterexample {field}")
        else:
            data[field] = val
    if "expected" in data and "after_patch" in data and " ".join(data["expected"].split()) == " ".join(data["after_patch"].split()):
        errors.append("predicted result does not differ from the stated expectation")
    anchors = record.get("anchors")
    if not isinstance(anchors, list) or len(anchors) < 2:
        errors.append("two distinct, non-overlapping source ranges are required")
        return data
    spans, files = {}, {}
    for pos, anchor in enumerate(anchors):
        try:
            if not isinstance(anchor, dict) or set(anchor) != {"file","start_line","end_line","lines"}:
                raise ValueError("incomplete source range")
            file, a, b, lines = (anchor[k] for k in ("file","start_line","end_line","lines"))
            if (not isinstance(file, str) or type(a) is not int or type(b) is not int or not 1 <= a <= b or
                    not isinstance(lines, list) or len(lines) != b-a+1 or not all(isinstance(s, str) for s in lines)
                    or not any(s.strip() for s in lines)):
                raise ValueError("invalid range or exact source lines")
            if file not in files:
                raw, origin = pinned_source(file, head, repo, intake or {})
                if b"\x00" in raw:
                    raise ValueError("anchor is not a text source")
                files[file] = raw.decode("utf-8").splitlines(), origin, sha(raw)
            actual, origin, blob_sha = files[file]
            if b > len(actual) or lines != actual[a-1:b]:
                raise ValueError("source lines differ from the reviewed revision")
            canonical = file.casefold() if origin == "source_snapshot" and os.name == "nt" else file
            prev = spans.setdefault(canonical, [])
            if any(a <= end and begin <= b for begin,end in prev):
                raise ValueError("overlapping or duplicate source range")
            prev.append((a,b))
            data["anchors"].append({"file":file,"start_line":a,"end_line":b,"lines":lines,
                                    "source_sha256":blob_sha,"read_from":origin})
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            errors.append(f"anchor {pos + 1}: {exc}")
    if not errors:
        data["status"] = "reject_patch_static"
    return data


def collect(records, verdicts, occurrences, ground, ground_ids, intake, repo):
    """Prepare a veto, applied only after the regular publication and suppression gates."""
    checks, vetoes, sources, diffs = {}, {}, {}, {}
    def published_diff(row):
        cid = row.get("candidate_id"); g = ground.get(cid, {})
        if (ground_ids[cid] != 1 or g.get("candidate_sha256") != candidate_digest(row)
                or g.get("grounding_passed") is not True or g.get("patch_status") != "APPLIED_CLEAN"):
            return None
        sol = row.get("solution") or {}
        return g.get("verified_patch_diff") or (sol.get("patch_diff") if isinstance(sol,dict) else None)
    for supplied in records:
        rec, receipt = parse_record(supplied)
        cid = rec["candidate_id"]
        if occurrences[cid] != 1:
            raise ValueError("host static counterexample does not identify one unique adjudication; no report written")
        row = verdicts[cid]
        if row.get("finding_kind") not in ORDINARY or row.get("falsifier_verdict",row.get("verdict")) not in {"CONFIRMED","CONFIRMED_STATIC"}:
            res = {"candidate_id":cid, "record_sha256":receipt, "status":"not_applicable", "upstream_executed":False}
        else:
            diff = published_diff(row)
            res = check(rec,receipt,cid,(intake or {}).get("head_commit"),diff,repo,intake)
            diffs[cid] = diff
            sources[cid] = cid
        previous = checks.get(cid)
        if previous is None:
            checks[cid] = res
        elif previous["status"] != "reject_patch_static" and res["status"] == "reject_patch_static":
            checks[cid] = {**res, "additional_records":[previous]}
        else:
            previous.setdefault("additional_records",[]).append(res)
    for cid in list(sources):
        reason = ("独立静态反证指出该补丁仍会产生不符合预期的结果，未执行上游代码。" if checks[cid]["status"]=="reject_patch_static"
                  else "宿主静态反证未能绑定本次源码和补丁，等待核对。")
        vetoes[cid] = "patch_pending: " + reason
        row = verdicts[cid]; loc = row.get("root_cause_location") or {}
        # Match the reducer's duplicate definition. A different diagnosis can legitimately
        # need the same edit even if this candidate's own expected outcome still fails.
        for alias, other in verdicts.items():
            if alias in sources or other.get("finding_kind") not in ORDINARY or not isinstance(diffs[cid],str):
                continue
            alt = other.get("root_cause_location") or {}
            if (not isinstance(loc,dict) or not isinstance(alt,dict) or not loc.get("file") or loc["file"] != alt.get("file")
                    or loc.get("symbol") != alt.get("symbol")
                    or str(row.get("primary_cwe","")).upper()!=str(other.get("primary_cwe","")).upper()):
                continue
            a,b=loc.get("start_line"),alt.get("start_line"); ae,be=loc.get("end_line",a),alt.get("end_line",b)
            if all(type(n) is int for n in (a,ae,b,be)) and max(a,b)<=min(ae,be) and published_diff(other)==diffs[cid]:
                sources[alias]=cid; vetoes[alias]=vetoes[cid]; diffs[alias]=diffs[cid]
    return checks, vetoes, sources, diffs
