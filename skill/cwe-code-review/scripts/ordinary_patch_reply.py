"""Read a solution-only reply for one grounded ordinary finding. Never publish or execute the proposal."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
from patch_check import candidate_digest

PATCH_ERRORS=("source_edits failed verification:","patch_diff failed verification:","missing unified patch_diff",
              "expected an object for solution","solution.fix_guidance is missing or too short","patch breaks brace/paren balance:")
def _unique(pairs):
    value={}
    for k,v in pairs:
        if k in value:raise ValueError("duplicate JSON property")
        value[k]=v
    return value

def merge_solution(candidate,ground,reply):
    if (candidate.get("finding_kind") not in {"business_correctness","performance"}
            or candidate.get("falsifier_verdict")!="CONFIRMED_STATIC" or not isinstance(candidate.get("candidate_id"),str)
            or not candidate["candidate_id"].strip() or type(candidate.get("confidence")) not in (int,float)
            or not .65<=candidate["confidence"]<=1 or candidate.get("mr_relation") not in
            {"INTRODUCED_BY_DIFF","EXPOSED_BY_DIFF","INCOMPLETE_FIX_IN_DIFF"}):
        raise ValueError("expected an already confirmed ordinary MR finding")
    if (ground.get("candidate_id")!=candidate["candidate_id"] or ground.get("candidate_sha256")!=candidate_digest(candidate)
        or not ground.get("errors") or not all(isinstance(e,str) and e.startswith(PATCH_ERRORS) for e in ground["errors"])):
        raise ValueError("grounding must bind this exact candidate and report only patch errors")
    obj=json.loads(reply,object_pairs_hook=_unique)
    if isinstance(obj,dict) and set(obj)=={"candidates"}:
        if not isinstance(obj["candidates"],list) or len(obj["candidates"])!=1:raise ValueError("expected one solution")
        obj=obj["candidates"][0]
    if not isinstance(obj,dict) or set(obj)!={"candidate_id","solution"} or obj["candidate_id"]!=candidate["candidate_id"]:
        raise ValueError("unexpected ID or fields in solution-only reply")
    sol=obj["solution"]
    if sol is None:return None
    if not isinstance(sol,dict) or not set(sol)<= {"fix_guidance","source_edits","patch_diff"} or "fix_guidance" not in sol:
        raise ValueError("unexpected solution format")
    return {**deepcopy(candidate),"solution":deepcopy(sol)}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("candidate","grounding-row","reply","out"):p.add_argument("--"+key,required=True,type=Path)
    a=p.parse_args();row=merge_solution(json.loads(a.candidate.read_bytes()),json.loads(a.grounding_row.read_bytes()),a.reply.read_bytes())
    if row is None:raise SystemExit("reviewer supplied no patch")
    a.out.write_text(json.dumps(row,ensure_ascii=False,indent=2)+"\n",encoding="utf-8");print("Proposal only; rerun grounding and rendering.")
