"""Check an ordinary reviewer's reading of a host-supplied integer measurement."""
import argparse
import hashlib
import json
import operator
import re
from pathlib import Path

OPS={"eq":operator.eq,"ne":operator.ne,"gt":operator.gt,"ge":operator.ge,"lt":operator.lt,"le":operator.le}

def check(record_bytes, decision):
    record=json.loads(record_bytes);rows=record.get("observations");effects=record.get("effects")
    digest=hashlib.sha256(record_bytes).hexdigest()
    if (not isinstance(rows,list) or not rows or not isinstance(effects,list) or not effects
        or record.get("finding_kind") not in ("business_correctness","performance")
        or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?",str(record.get("head","")))
        or not isinstance(record.get("candidate_id"),str) or not record["candidate_id"].strip()):
        raise ValueError("invalid observation record or unsupported finding kind")
    def index(items):
        if not isinstance(items,list) or any(not isinstance(r,dict) or not isinstance(r.get("id"),str)
                                             or not r["id"].strip() for r in items):raise ValueError("invalid rows")
        result={r["id"]:r for r in items}
        if len(result)!=len(items):raise ValueError("duplicate IDs")
        return result
    values=index(rows); predicates=index(effects)
    for r in rows:
        if (type(r.get("value"))!=int or not all(isinstance(r.get(k),str) and r[k].strip() for k in ("input","unit"))
            or r["value"]<0):raise ValueError("expected a nonnegative integer count, input and unit")
    answers={}
    for eid,e in predicates.items():
        if e.get("measurement") not in values or e.get("operator") not in OPS or type(e.get("threshold"))!=int:
            raise ValueError("invalid effect predicate")
        answers[eid]=OPS[e["operator"]](values[e["measurement"]]["value"],e["threshold"])
    errors=[]
    if not isinstance(decision,dict):raise ValueError("expected an interpretation object")
    if (decision.get("head")!=record["head"] or decision.get("candidate_id")!=record["candidate_id"]
        or decision.get("record_sha256")!=digest):errors.append("measurement identity mismatch")
    for name,expected,kind in (("readings",{k:v["value"] for k,v in values.items()},int),("observed_effects",answers,bool)):
        actual=decision.get(name)
        if not isinstance(actual,dict) or set(actual)!=set(expected):errors.append(f"missing or unexpected IDs in {name}");continue
        for k,value in expected.items():
            if type(actual[k])!=kind or actual[k]!=value:errors.append(f"{name}.{k} disagrees with the supplied observation")
    return {"status":"needs_reconciliation" if errors else "consistent","errors":errors,
            "record_sha256":digest,"candidate_id":record["candidate_id"]}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("record",type=Path);p.add_argument("interpretation",type=Path)
    args=p.parse_args();res=check(args.record.read_bytes(),json.loads(args.interpretation.read_bytes()))
    print(json.dumps(res,ensure_ascii=False));return int(res["status"]!="consistent")
if __name__=="__main__":raise SystemExit(main())
