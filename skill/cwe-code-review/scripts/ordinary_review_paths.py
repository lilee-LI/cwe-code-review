"""Produce small, numbered source packets for independent business and performance discovery."""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from build_context_slice import _strip_comments_and_strings, extract_function_spans
from review_tree import source_root


EXT = {".java", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
TYPE = re.compile(r"\bnew\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(?:<[^;{}]*?>)?\s*[(\[]")
STATE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:=(?!=)|\+=|-=|\+\+|--)")
BRANCH = re.compile(r"\b(if|else|case|switch|throw|catch|synchronized|finally|return|continue|break)\b")
LOOP = re.compile(r"\b(for|while|forEach|transform|accumulate)\b")
COST = re.compile(r"\b(copyOf|copyOfRange|copy|clone|toList|toArray|collect|sorted|sort|stable_sort|"
                  r"push_back|emplace_back|reserve|resize|findAll\w*|loadAll\w*|getAll\w*|"
                  r"fetch\w*|query\w*|executeQuery|readAll\w*|saveAll\w*|request\w*|join|scan\w*)\s*\(")
MATERIALIZE = re.compile(r"\b(?:copyOf|copyOfRange|copy|clone|toList|toArray|collect|sorted|sort|stable_sort)\s*\(")
CONTENTION = re.compile(
    r"\b(?:synchronized|computeIfAbsent|compute|merge|lock_guard|unique_lock|scoped_lock|"
    r"pthread_mutex_lock|ReentrantLock|ReadWriteLock|emplace_hint|lower_bound)\b"
)
CONTROL = re.compile(r"\b(if|else|case|switch|catch|assert\w*|require\w*|limit|min|max)\b")
COMMON = set("if else for while switch catch try synchronized return throw sizeof static_cast reinterpret_cast "
             "get set is size length equals add remove put of min max sort copy copyOf toList stream collect "
             "begin end println print valueOf toString empty clone count startsWith map filter push_back init".split())
ID = re.compile(r"\b[A-Za-z_]\w*\b")
DEF_CAP = 4
DEFAULT_PATHS, DEFAULT_BYTES = 8, 12000


def is_test(file):
    p = Path(file)
    return (any(part.lower() in {"test","tests","example","examples"} for part in p.parts[:-1])
            or p.stem.endswith(("Test","Tests","_test","_tests")))


@dataclass
class Unit:
    lines: list
    code: list
    spans: list


def source_units(repo, intake, slices, max_files, max_index_bytes):
    tree = source_root(repo,intake)
    targets = {x["path"] for x in intake["target_files"] if not x.get("deleted")}
    adjacent = {r["file"] for s in slices for r in s.get("callers",[])+s.get("inlined_callees",[]) if r.get("file")}
    candidates = targets | adjacent | set(intake.get("all_source_files",[]))
    paths = sorted((p for p in candidates if Path(p).suffix.lower() in EXT),
                   key=lambda p:(0 if p in targets and not is_test(p) else 1 if p in adjacent else 2 if p in targets else 3,p))
    units = {}; missing = Counter(); examples=[]; used = 0
    def omit(p,why):
        missing[why]+=1
        if len(examples)<48:examples.append({"file":p,"reason":why})
    for p in paths:
        f = (tree/p).resolve()
        if Path(p).is_absolute() or not f.is_relative_to(tree):
            raise ValueError("source path outside the reviewed tree")
        if len(units)>=max_files: omit(p,"file_limit"); continue
        if not f.is_file():omit(p,"unavailable");continue
        size=f.stat().st_size
        if used+size>max_index_bytes:omit(p,"index_byte_limit");continue
        raw=f.read_bytes();used+=len(raw)
        if b"\0" in raw:omit(p,"binary");continue
        txt=raw.decode("utf-8",errors="replace"); lines=txt.splitlines()
        code=_strip_comments_and_strings(txt).splitlines()
        spans=extract_function_spans(txt,"java" if p.endswith(".java") else "cpp")
        entries=[]
        for sp in spans:
            pat=re.compile(r"\b"+re.escape(sp["name"])+r"\s*\(")
            a,b=sp["start_line"],sp["end_line"]
            signature=next((i for i in range(a,b+1) if pat.search(code[i-1])),a)
            entries.append((signature,b,sp["name"]))
        units[p]=Unit(lines,code,entries)
    return units,dict(missing),examples


def evidence_score(text, focus):
    if focus=="performance":
        return (6*bool(MATERIALIZE.search(text))+4*bool(COST.search(text))+4*bool(CONTENTION.search(text))
                +3*bool(LOOP.search(text))+2*bool(TYPE.search(text))+bool(CALL.search(text)))
    return (3*bool(re.search(r"\b(if|else|case|switch|catch|finally|synchronized)\b",text))
            +3*bool(STATE.search(text))+2*bool(re.search(r"\b(return|throw)\b",text))+bool(CALL.search(text)))


def build(repo: Path, intake: dict, slices: dict, work: Path, *, max_paths: int=DEFAULT_PATHS,
          max_bytes: int=DEFAULT_BYTES, max_files: int=160, max_index_bytes: int=8*1024*1024) -> dict:
    """Write ordinary_paths/index.json and source packets. Budget is per packet. A packet is never a finding."""
    if intake.get("mode")!="mr" or not all(type(n) is int and n>0 for n in (max_paths,max_bytes,max_files,max_index_bytes)):
        raise ValueError("expected MR intake and positive budgets")
    out=Path(work)/"ordinary_paths";out.mkdir(parents=True,exist_ok=True)
    source_slices=slices.get("slices",[])
    units,scan_omissions,omitted_files=source_units(Path(repo),intake,source_slices,max_files,max_index_bytes)
    targets={x["path"]:x for x in intake["target_files"] if not is_test(x["path"]) and Path(x["path"]).suffix.lower() in EXT}
    roots=[];states=set();reasons=Counter();changed={}
    for p,t in sorted(targets.items()):
        if p not in units:reasons["deleted_only" if t.get("deleted") else "not_indexed"]+=1;continue
        u=units[p]; additions=set(t.get("changed_lines",[]))
        for r in t.get("added_ranges",[]):additions.update(range(r["start"],r["end"]+1))
        changed[p]=additions
        nearby_deletions=set()
        for h in t.get("deleted_hunks",[]):
            anchor=max(1,min(len(u.lines),h["new_anchor_line"]))
            choices=[i for i in range(max(1,anchor-3),min(len(u.code),anchor+3)+1) if re.search(r"\w",u.code[i-1])]
            if choices:nearby_deletions.add(min(choices,key=lambda i:(abs(i-anchor),i)))
        nn=sorted(additions | nearby_deletions)
        scope=defaultdict(list);containers={}
        for start,end,method in sorted(u.spans,key=lambda s:-(s[1]-s[0])):
            for line in nn[bisect_left(nn,start):bisect_right(nn,end)]:
                containers[line]=(start,end,method)
        for n in nn:
            if not 1<=n<=len(u.code) or not re.search(r"\w",u.code[n-1]) or re.match(r"\s*(?:import|package|#include)\b",u.code[n-1]):continue
            container=containers.get(n)
            if not container:container=(max(1,1+(n-1)//16*16),min(len(u.lines),16+(n-1)//16*16),"<file scope>")
            scope[container].append(n)
        if not scope:reasons["no_head_code_anchor"]+=1
        for (a,b,sym),ns in scope.items():
            # A long changed function can contain multiple independent operations.
            for focus in ("business","performance"):
                ranked=sorted(ns,key=lambda n:(-evidence_score(u.code[n-1],focus),n))
                picked=[]
                for n in ranked:
                    sc=evidence_score(u.code[n-1],focus)
                    if not sc or any(abs(n-i)<24 for i in picked):continue
                    picked.append(n)
                    nearby=" ".join(u.code[max(a,n-5)-1:min(b,n+5)])
                    state={v for v in STATE.findall(nearby) if len(v)>3 and v not in COMMON}
                    predicate=re.search(r"\b(?:if|while|switch)\s*\(([^()]{1,160})\)",u.code[n-1])
                    if predicate:
                        state.update(x for x in ID.findall(predicate[1]) if len(x)>3 and x not in COMMON
                                     and x not in {"true","false","null","nullptr","this"})
                    states.update(state)
                    roots.append((focus,p,n,a,b,sym,sc,state))
                    if len(picked)>=1+(len(ns)>=35):break

    # Name indexes are only navigation. Do not silently choose an overloaded implementation.
    defs=defaultdict(list); sites=defaultdict(list); makers=defaultdict(list); fields=defaultdict(list)
    helpful_names={r[5] for r in roots if r[5] not in COMMON and not r[5].startswith("<")}
    owners={Path(r[1]).stem for r in roots}
    for p,u in units.items():
        signatures={(a,s) for a,b,s in u.spans}
        for a,b,s in u.spans:defs[s].append((p,a,b))
        for i,line in enumerate(u.code,1):
            if not line.strip():continue
            calls=set(CALL.findall(line))
            for name in helpful_names & calls:
                if (i,name) not in signatures:sites[name].append((p,i))
            for name in {value.split(".")[-1] for value in TYPE.findall(line)} & owners:makers[name].append((p,i))
            # C++ direct/list initialization or explicit type construction.
            if not p.endswith(".java"):
                for name in owners & set(ID.findall(line)):
                    if re.search(r"\b"+re.escape(name)+r"\s*(?:[A-Za-z_]\w*\s*)?[({]",line) and (i,name) not in signatures:
                        makers[name].append((p,i))
            for name in states & set(ID.findall(line)):fields[name].append((p,i))
    extra=defaultdict(list)
    for s in source_slices:
        extra[s["file"]].append(s)

    def relations(root):
        focus,p,n,a,b,sym,score,st=root
        u=units[p]; related=[]; unresolved=[]
        def add(rank,role,q,ln,detail):
            if q in units and 1<=ln<=len(units[q].lines) and (q!=p or not a<=ln<=b):
                related.append((rank,role,q,ln,detail))
        mentions=sites.get(sym,[])
        if len(mentions)>48:unresolved.append({"symbol":sym,"omitted_name_matches":len(mentions)-48})
        for q,ln in mentions[:48]:
            add(3 if is_test(q) else 0,"test caller" if is_test(q) else "possible caller",q,ln,sym)
        producers=makers.get(Path(p).stem,[])
        if len(producers)>48:unresolved.append({"type":Path(p).stem,"omitted_constructor_matches":len(producers)-48})
        for q,ln in producers[:48]:add(4 if is_test(q) else 1,"possible value producer",q,ln,Path(p).stem)
        window=range(max(a,n-4),min(b,n+4)+1)
        calls=set(CALL.findall(" ".join(u.code[i-1] for i in window)))-COMMON-{sym}
        # Limit bodies per same-name symbol. Count unresolved candidates even when no body is selected.
        for name in sorted(calls):
            matches=[x for x in defs[name] if x[0]!=p or not a<=x[1]<=b]
            if len(matches)>DEF_CAP:unresolved.append({"symbol":name,"candidate_definitions":len(matches)});continue
            for q,ln,end in matches:add(2 if len(matches)==1 else 5,"possible definition",q,ln,name)
        for s in extra[p]:
            if not s["start_line"]<=n<=s["end_line"]:continue
            for edge in s.get("java_call_edges",[]):
                t=edge.get("target")
                if (t and edge.get("status")=="matched" and edge.get("caller_file")==p and
                    a<=edge["call_line"]<=b and abs(n-edge["call_line"])<=8):
                    add(0,"matched declaration",t["file"],t["start_line"],edge["symbol"])
            for c in s.get("callers",[]):
                if s.get("symbol","").split("(")[0].split(".")[-1]==sym:
                    add(4 if is_test(c["file"]) else 2,"test caller" if is_test(c["file"]) else "possible caller",c["file"],c["line"],sym)
        for name in sorted(st):
            matches=fields[name]
            if len(matches)>80:continue
            for q,ln in matches:
                # The same local name in unrelated classes is particularly weak evidence.
                scoped=q==p or re.search(r"(?:\.|->|::)\s*"+re.escape(name)+r"\b",units[q].code[ln-1])
                if scoped:add(3 if focus=="business" else 6,"possible same state",q,ln,name)
        return sorted(set(related)),unresolved

    byfocus=defaultdict(list)
    for r in roots:
        links,ambiguous=relations(r)
        focus,p,n,a,b,sym,sc,_=r
        external={q for _,role,q,ln,label in links if q!=p and not is_test(q)}
        rank=sc+min(4,len(external))*2
        if focus=="performance":
            # Multiple reads and a producer are useful when they refer to a real operation.
            readers=defaultdict(set)
            for _,role,q,ln,_ in links:
                if role=="possible caller" and q!=p and not is_test(q):readers[q].add(ln)
            if any(len(lines)>1 for lines in readers.values()):rank+=3
            if readers and any(role=="possible value producer" and q!=p and not is_test(q) for _,role,q,_,_ in links):
                rank+=4
        byfocus[focus].append((rank,r,links,ambiguous))
    for focus,rows in byfocus.items():
        rows.sort(key=lambda item:(-item[0],item[1][1],item[1][2]))
        # First cover different changed methods, then additional locations inside large methods.
        seen=set();first=[];rest=[]
        for row in rows:
            key=(row[1][1],row[1][3],row[1][5])
            (rest if key in seen else first).append(row);seen.add(key)
        byfocus[focus]=first+rest
    # Reserve representation for both questions without requiring either to have a finding.
    ordered=[]
    for i in range(max((len(v) for v in byfocus.values()),default=0)):
        for focus in ("business","performance"):
            if i<len(byfocus[focus]):ordered.append(byfocus[focus][i])

    results=[];skipped=[]
    for _,r,links,ambiguous in ordered:
        focus,p,n,a,b,sym,_,_=r
        anchor={"focus":focus,"file":p,"line":n,"symbol":sym,"basis":"changed head" if n in changed[p] else "near deleted base lines"}
        if len(results)>=max_paths:skipped.append(anchor);continue
        u=units[p];sections=[]; gaps=[];used=defaultdict(set);data=bytearray()
        def section(role,q,ln,lo,hi,src,revision="head",detail=None):
            if (revision,q) in used and ln in used[revision,q]:return
            if not lo<=ln<=hi:return
            # Source lines stay intact. If necessary shrink around the anchor, and disclose lost context.
            requested=(lo,hi)
            while True:
                head=f"{revision.upper()} {role} {q} [{lo}-{hi}]\n"
                wire=(head+"\n".join(f"{i} | {src[i]}" for i in range(lo,hi+1))+"\n\n").encode()
                if len(data)+len(wire)<=max_bytes:break
                if lo==hi:gaps.append({"role":role,"file":q,"line":ln,"reason":"byte_limit"});return
                if ln-lo>hi-ln:lo+=1
                elif hi>ln:hi-=1
                else:lo+=1
            sections.append({"role":role,"file":q,"start":lo,"end":hi,"revision":revision,"anchor":ln,
                             "detail":detail,"offset":len(data),"bytes":len(wire)})
            data.extend(wire);used[revision,q].update(range(lo,hi+1))
            if requested!=(lo,hi):gaps.append({"role":role,"file":q,"line":ln,"reason":"excerpt_shortened","requested":list(requested)})
        # Provide a one-based view without copying a large file for every excerpt.
        class Lines:
            def __init__(self,seq,first=1):self.seq,self.first=seq,first
            def __getitem__(self,index):return self.seq[index-self.first]
        section("changed path",p,n,max(a,n-5),min(b,n+7),Lines(u.lines),detail=sym)
        if not data:skipped.append({**anchor,"reason":"anchor exceeds byte budget"});continue
        # Use alternate roles before including additional weak matches of the same link.
        for h in targets[p].get("deleted_hunks",[]):
            if h.get("lines") and a-1<=h["new_anchor_line"]<=b+1 and abs(n-h["new_anchor_line"])<=12:
                old=h["old_start"];z=min(len(h["lines"]),16)
                section("removed near change",p,old,old,old+z-1,Lines(h["lines"],old),"base")
                if z<len(h["lines"]):gaps.append({"role":"removed near change","file":p,"line":old,"reason":"base_excerpt","omitted_lines":len(h["lines"])-z})
                break
        if sym!="<file scope>" and a not in used["head",p]:
            section("enclosing declaration",p,a,a,min(a+2,b),Lines(u.lines),detail=sym)
        grouped=defaultdict(list)
        for link in links:grouped[link[1]].append(link)
        counter=Counter();ordered_links=[]
        for i in range(max((len(v) for v in grouped.values()),default=0)):
            ordered_links.extend(sorted(vals[i] for vals in grouped.values() if i<len(vals)))
        for rank,role,q,ln,label in ordered_links:
            if ln in used["head",q]:continue
            key=role,q
            if counter[key]>=2 or sum(counter.values())>=13:
                gaps.append({"role":role,"file":q,"line":ln,"reason":"navigation_limit"});continue
            su=units[q];left=3;right=10 if role in ("possible value producer","possible definition","matched declaration") else 4
            section(role,q,ln,max(1,ln-left),min(len(su.lines),ln+right),Lines(su.lines),detail=label)
            counter[key]+=1
        # Keep an adjacent guard/early exit as a possible counterexample even if it is unchanged.
        controls=[i for i in range(a,b+1) if i not in used["head",p] and CONTROL.search(u.code[i-1])]
        if controls:
            ln=min(controls,key=lambda i:abs(i-n))
            section("nearby branch or bound",p,ln,max(a,ln-2),min(b,ln+3),Lines(u.lines))
        name=f"ordinary_paths/{len(results)+1:02d}-{focus}.txt";(Path(work)/name).write_bytes(data)
        results.append({"focus":focus,"file":name,"anchor":anchor,"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data),
                        "sections":sections,"unresolved":ambiguous,"omitted_sections":gaps})
    result={"schema_version":1,"artifact_kind":"ordinary_review_paths","head":intake.get("head_commit"),"paths":results,
            "max_bytes_per_path":max_bytes,"max_paths":max_paths,"max_index_bytes":max_index_bytes,"max_files":max_files,
            "source_kind":"intake_snapshot" if intake.get("source_snapshot") else "provided_source_tree",
            "indexed_files":len(units),"scan_omissions":scan_omissions,"omitted_file_examples":omitted_files,
            "target_omissions":dict(reasons),"omitted_path_count":len(skipped),"omitted_path_examples":skipped[:60],
            "navigation":"Textual name and state matches are hypotheses. Even a matched declaration does not prove runtime dispatch or a defect."}
    (out/"index.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    return result


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--repo",type=Path,required=True);cli.add_argument("--work-dir",type=Path,required=True)
    cli.add_argument("--max-paths",type=int,default=DEFAULT_PATHS);cli.add_argument("--max-bytes",type=int,default=DEFAULT_BYTES)
    args=cli.parse_args()
    def load(name):return json.loads((args.work_dir/name).read_bytes())
    d=build(args.repo,load("00_intake.json"),load("02_context_slices.json"),args.work_dir,max_paths=args.max_paths,max_bytes=args.max_bytes)
    print(json.dumps({"head":d["head"],"paths":len(d["paths"]),"omitted_paths":d["omitted_path_count"],"index":"ordinary_paths/index.json"}))
