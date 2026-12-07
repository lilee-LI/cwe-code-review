"""Recover a single, fully written ordinary adjudication returned without its array wrapper."""
import argparse
import hashlib
import json
import math
from pathlib import Path

def _unique(items):
    d={}
    for k,v in items:
        if k in d:raise ValueError("duplicate JSON property")
        d[k]=v
    return d

def restore(raw, *, expected_ids, reply_sha256, end_turn):
    """The caller binds the raw bytes, final provider event and previously sent batch.

    No new fields inside a decision, inferred IDs, partial batches or tool requests.
    The output must go through the usual source, claim, patch and render checks.
    """
    if end_turn is not True or not isinstance(raw,bytes) or hashlib.sha256(raw).hexdigest()!=reply_sha256:
        raise ValueError("original completed response bytes required")
    if len(expected_ids)!=1 or not isinstance(expected_ids[0],str) or not expected_ids[0].strip():
        raise ValueError("only a previously sent one-item batch is eligible")
    row=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda x: (_ for _ in ()).throw(ValueError("invalid constant")))
    fields={"candidate_id","title","finding_kind","falsifier_verdict","disposition_reason","severity","confidence","primary_cwe",
            "root_cause_location","sink_location","reason","claim_check","solution"}
    if not isinstance(row,dict) or set(row)!=fields or row["candidate_id"]!=expected_ids[0]:
        raise ValueError("expected exactly one original matching ordinary decision")
    if row["finding_kind"] not in ("business_correctness","performance") or row["falsifier_verdict"] not in ("CONFIRMED_STATIC","NEEDS_EVIDENCE","REFUTED"):
        raise ValueError("ineligible decision kind or verdict")
    if type(row["confidence"]) not in (float,int) or not math.isfinite(row["confidence"]) or not 0<=row["confidence"]<=1:
        raise ValueError("invalid confidence")
    if not all(isinstance(row[k],str) and row[k].strip() for k in ("title","disposition_reason","severity","primary_cwe")):
        raise ValueError("incomplete ordinary decision")
    for k in ("root_cause_location","sink_location"):
        obj=row[k]
        if (not isinstance(obj,dict) or not isinstance(obj.get("file"),str) or not obj["file"].strip()
                or not isinstance(obj.get("symbol"),str) or not obj["symbol"].strip()
                or type(obj.get("start_line")) is not int or type(obj.get("end_line")) is not int or not 1<=obj["start_line"]<=obj["end_line"]):
            raise ValueError("incomplete ordinary location")
    def texts(v,keys):
        return isinstance(v,dict) and all(isinstance(v.get(k),str) and v[k].strip() for k in keys)
    if not texts(row["reason"],("mechanism","trigger_example","impact")) or not texts(row["claim_check"],("effect","impact","evidence","control","patch_control")):
        raise ValueError("incomplete reasoning or claim check")
    if row["solution"] is not None and not isinstance(row["solution"],dict):raise ValueError("invalid solution")
    return {"candidates":[row]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reply",required=True,type=Path)
    p.add_argument("--reply-sha256",required=True)
    p.add_argument("--expected-id",action="append",required=True)
    p.add_argument("--end-turn",action="store_true",help="caller verified the expected model completed this provider turn")
    args=p.parse_args()
    print(json.dumps(restore(args.reply.read_bytes(),expected_ids=args.expected_id,reply_sha256=args.reply_sha256,end_turn=args.end_turn),ensure_ascii=False))

if __name__=="__main__":main()
