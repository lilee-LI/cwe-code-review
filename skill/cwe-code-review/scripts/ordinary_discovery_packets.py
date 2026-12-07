"""Build two byte-bounded ordinary-review inputs, reserving space for the patch before navigation."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import subprocess

from ordinary_review_paths import EXT, is_test
from review_tree import source_root


FOCI=("business","performance")
def sha(data):return hashlib.sha256(data).hexdigest()
def write_json(path,data):path.write_bytes((json.dumps(data,ensure_ascii=False,indent=2)+"\n").encode())


def relative(name):
    if (not isinstance(name,str) or not name or "\\" in name or PureWindowsPath(name).drive
            or any(s in ("",".","..",".git") for s in name.split("/")) or any(ch in name for ch in "\r\n\0")):
        raise ValueError("invalid relative source/packet name")
    return name


def bounded_file(root,name):
    dest=(root/relative(name)).resolve()
    if not dest.is_relative_to(root.resolve()) or not dest.is_file():raise ValueError(f"source unavailable: {name}")
    return dest


def header(group):
    rev,role,file=group
    return f"{rev.upper()} {role} {file}\n".encode()


def line_wire(n,text):return f"{n} | {text}\n".encode()


class Packet:
    def __init__(self,cap):
        self.cap=cap;self.used=0;self.groups={};self.locations=set()
    def cost(self,g,n,text):
        return len(line_wire(n,text))+(0 if g in self.groups else len(header(g))+1)
    def add(self,g,n,text):
        key=(g[0],g[2],n)
        if key in self.locations:return True
        cost=self.cost(g,n,text)
        if self.used+cost>self.cap:return False
        self.used+=cost
        self.groups.setdefault(g,{})[n]=text;self.locations.add(key);return True
    def encode(self):
        data=bytearray();sections=[]
        for g,rows in self.groups.items():
            a=len(data);data+=header(g)
            for n,s in sorted(rows.items()):data+=line_wire(n,s)
            data+=b"\n";sections.append({"revision":g[0],"role":g[1],"file":g[2],"lines":sorted(rows),
                                       "offset":a,"bytes":len(data)-a})
        if len(data)!=self.used or self.used>self.cap:raise RuntimeError("packet byte accounting failed")
        return bytes(data),sections


def full_split(rows,cap):
    """Exact two-bin fallback. For each left size and current-file mask retain the least right cost."""
    if not rows:return []
    states={(0,0):(0,0)};previous=None
    for j,(g,n,text) in enumerate(rows):
        size=len(line_wire(n,text));over=len(header(g))+1
        if g!=previous:
            compact={}
            for (left,_),v in states.items():
                if (left,0) not in compact or v[0]<compact[left,0][0]:compact[left,0]=v
            states=compact;previous=g
        after={}
        for (left,mask),(right,bits) in states.items():
            lc=left+size+(0 if mask&1 else over)
            if lc<=cap:
                key=lc,mask|1
                if key not in after or right<after[key][0]:after[key]=(right,bits|(1<<j))
            rc=right+size+(0 if mask&2 else over)
            if rc<=cap:
                key=left,mask|2
                if key not in after or rc<after[key][0]:after[key]=(rc,bits)
        states=after
        if not states:return None
    _,(_,bits)=min(states.items(),key=lambda i:(abs(i[0][0]-i[1][0]),i[0],i[1][1]))
    return [0 if bits>>j&1 else 1 for j in range(len(rows))]


def allocate(primary,cap,affinity):
    rows=[(g,n,t) for g,items in sorted(primary.items()) for n,t in sorted(items.items())]
    sizes={g:len(header(g))+1+sum(len(line_wire(n,t)) for n,t in items.items()) for g,items in primary.items()}
    packets=[Packet(cap),Packet(cap)]
    if sum(sizes.values())<=cap:
        for p in packets:
            for g,n,t in rows:
                if not p.add(g,n,t):raise RuntimeError("patch allocation exceeded its budget")
        return packets,[]
    deferred=[]
    for g in sorted(primary,key=lambda gr:(-sizes[gr],gr)):
        items=primary[g]
        fits=[i for i,p in enumerate(packets) if sizes[g]<=cap-p.used]
        if not fits:deferred.extend((g,n,t) for n,t in items.items());continue
        def priority(i):
            score=sum(affinity[i].get((g[0],g[2],n),0) for n in items)
            return -score,packets[i].used,i
        dest=packets[min(fits,key=priority)]
        for n,t in items.items():
            if not dest.add(g,n,t):raise RuntimeError("patch allocation exceeded its budget")
    missed=[]
    for g,n,t in sorted(deferred,key=lambda x:(-len(line_wire(x[1],x[2])),x[0],x[1])):
        order=sorted(range(2),key=lambda i:(-affinity[i].get((g[0],g[2],n),0),packets[i].used,i))
        if not any(packets[i].add(g,n,t) for i in order):missed.append((g,n,t))
    if missed and sum(sizes.values())<=2*cap:
        assignments=full_split(rows,cap)
        if assignments is not None:
            packets=[Packet(cap),Packet(cap)]
            for i,(g,n,t) in zip(assignments,rows):
                if not packets[i].add(g,n,t):raise RuntimeError("patch allocation exceeded its budget")
            missed=[]
    return packets,sorted(missed,key=lambda x:(x[0],x[1]))


def build_packets(repo:Path,intake:dict,work:Path,*,max_bytes:int=18000)->dict:
    if type(max_bytes)!=int or max_bytes<1 or intake.get("mode")!="mr":raise ValueError("expected MR intake and a positive byte budget")
    work=Path(work);repo=Path(repo);dest=work/"ordinary_discovery";dest.mkdir(parents=True,exist_ok=True)
    head=intake.get("head_commit")
    if not isinstance(head,str) or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",head):
        raise ValueError("source packets require a reviewed Git head")
    tree=source_root(repo,intake)
    @lru_cache(maxsize=64)
    def source(file):
        relative(file)
        if intake.get("source_snapshot"):raw=bounded_file(tree,file).read_bytes()
        else:raw=subprocess.check_output(["git","-C",str(repo),"cat-file","blob",f"{head}:{file}"],timeout=30)
        return raw.decode("utf-8",errors="replace").splitlines()
    index_file=bounded_file(work,"ordinary_paths/index.json");idx=json.loads(index_file.read_bytes())
    if idx.get("head")!=head:raise ValueError("path index belongs to a different head")
    primary=defaultdict(dict);head_primary=defaultdict(set);optional={f:[] for f in FOCI};affinity=[Counter(),Counter()]
    def register(g,n,text):
        if type(n)!=int or n<1 or not isinstance(text,str) or "\n" in text or "\r" in text:raise ValueError("invalid numbered patch line")
        if n in primary[g] and primary[g][n]!=text:raise ValueError("conflicting patch lines at one coordinate")
        primary[g][n]=text
    for item in intake.get("target_files",[]):
        p=relative(item["path"])
        if Path(p).suffix.lower() not in EXT or is_test(p):continue
        if not item.get("deleted"):
            ns=set(item.get("changed_lines",[]))
            for h in item.get("added_ranges",[]):
                if type(h["start"])!=int or type(h["end"])!=int or not 1<=h["start"]<=h["end"]:raise ValueError("invalid head range")
                ns.update(range(h["start"],h["end"]+1))
            if ns:
                lines=source(p)
                for n in sorted(ns):
                    if type(n)!=int or not 1<=n<=len(lines):raise ValueError(f"changed head line outside {p}")
                    register(("head","changed",p),n,lines[n-1])
                head_primary[p].update(ns)
        base_name=relative(item.get("old_path") or item.get("previous_filename") or p)
        for h in item.get("deleted_hunks",[]):
            for n,t in enumerate(h["lines"],h["old_start"]):register(("base","removed",base_name),n,t)
    # Validate the bytes from which navigation traces were built. Use actual pinned lines for all optional head context.
    for path in idx.get("paths",[]):
        f=path["focus"]
        if f not in FOCI:raise ValueError("unknown focus in path index")
        wire=bounded_file(work,path["file"]).read_bytes()
        if sha(wire)!=path["sha256"] or len(wire)!=path["bytes"]:raise ValueError("path packet digest mismatch")
        sections=path["sections"]
        ordered=sorted(sections,key=lambda s:(s["role"] in ("changed path","removed near change"),s["offset"]))
        queue=[]
        for sec in ordered:
            file=relative(sec["file"]);rev=sec["revision"];a=sec["start"];b=sec["end"];n=sec["anchor"]
            if not 1<=a<=n<=b:raise ValueError("invalid navigation range")
            if rev!="head":continue
            lines=source(file)
            if b>len(lines):raise ValueError("navigation extends past the pinned source")
            g=("head",sec["role"],file)
            for j in range(a,b+1):
                if sec["role"]=="changed path":affinity[FOCI.index(f)]["head",file,j]+=1
            queue.append([(g,j,lines[j-1]) for j in sorted(range(a,b+1),key=lambda j:(abs(j-n),j))])
        optional[f].append(queue)
    packets,missed=allocate(primary,max_bytes,affinity)

    # Freeze mandatory coverage before spending either packet's remaining bytes.
    required={(g[0],g[2],n) for g,items in primary.items() for n in items}
    covered=required & (packets[0].locations | packets[1].locations)
    if required-covered!={(g[0],g[2],n) for g,n,_ in missed}:raise RuntimeError("mandatory coverage accounting failed")
    out={}
    for i,f in enumerate(FOCI):
        packet=packets[i];primary_coords=packet.locations.copy()
        queues=optional[f]
        neighbors=[]
        for p,ns in sorted(head_primary.items()):
            ls=source(p);nn={j for n in ns for j in range(max(1,n-2),min(len(ls),n+2)+1)}-ns
            neighbors.append([(("head","near change",p),j,ls[j-1]) for j in sorted(nn)])
        queues=queues+[neighbors]
        # Round-robin by distance and role so the first long method cannot consume the rest.
        skipped=set()
        for off in range(max((len(q) for branch in queues for q in branch),default=0)):
            for k in range(max((len(branch) for branch in queues),default=0)):
                for branch in queues:
                    if k>=len(branch) or off>=len(branch[k]):continue
                    g,n,t=branch[k][off];key=g[0],g[2],n
                    if key in required and key not in primary_coords:continue
                    if not packet.add(g,n,t):skipped.add(key)
        raw,secs=packet.encode();name=f"ordinary_discovery/{f}.txt";(work/name).write_bytes(raw)
        out[f]={"file":name,"sha256":sha(raw),"bytes":len(raw),"budget_bytes":max_bytes,"sections":secs,
                "covered_head_lines":sum(x[0]=="head" for x in primary_coords),"covered_base_lines":sum(x[0]=="base" for x in primary_coords),
                "optional_omitted_count":len(skipped-packet.locations)}

    # Give refetchable coordinates and recoverable bytes for every primary row that could not fit.
    overflow=[];parts=Packet(max_bytes)
    def flush():
        nonlocal parts
        if not parts.locations:return
        data,sections=parts.encode();name=f"ordinary_discovery/overflow-{len(overflow)+1:04}.txt"
        (work/name).write_bytes(data);overflow.append({"file":name,"bytes":len(data),"sha256":sha(data),"sections":sections})
        parts=Packet(max_bytes)
    for g,n,t in missed:
        if parts.add(g,n,t):continue
        flush()
        if parts.add(g,n,t):continue
        # Very long physical source lines are not silently truncated. Join the recorded byte ranges to reconstruct this row.
        data=line_wire(n,t);number=len(overflow)+1;fragments=[]
        for a in range(0,len(data),max_bytes):
            chunk=data[a:a+max_bytes];name=f"ordinary_discovery/overflow-{number:04}-part-{len(fragments)+1:04}.bin"
            (work/name).write_bytes(chunk);fragments.append({"file":name,"offset":a,"bytes":len(chunk),"sha256":sha(chunk)})
        overflow.append({"revision":g[0],"source":g[2],"line":n,"bytes":len(data),"sha256":sha(data),"fragments":fragments})
    flush()
    coverage={"complete":required==covered,"required_head_lines":sum(x[0]=="head" for x in required),
              "covered_head_lines":sum(x[0]=="head" for x in covered),"required_base_lines":sum(x[0]=="base" for x in required),
              "covered_base_lines":sum(x[0]=="base" for x in covered),
              "omitted":[{"revision":rev,"file":p,"line":n} for rev,p,n in sorted(required-covered)],"overflow":overflow}
    result={"schema_version":1,"artifact_kind":"ordinary_discovery_packets","head":head,"packets":out,"coverage":coverage,
            "navigation_index_sha256":sha(index_file.read_bytes()),"navigation_omitted_paths":idx.get("omitted_path_count",0),
            "scope":"Production Java/C/C++ head additions and captured base removals. Navigation links alone do not prove dispatch or causation."}
    write_json(dest/"index.json",result)
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True);p.add_argument("--work-dir",type=Path,required=True)
    p.add_argument("--max-bytes",type=int,default=18000);a=p.parse_args()
    result=build_packets(a.repo,json.loads((a.work_dir/"00_intake.json").read_bytes()),a.work_dir,max_bytes=a.max_bytes)
    print(json.dumps({"complete":result["coverage"]["complete"],"index":"ordinary_discovery/index.json",
                      "packets":{k:v["file"] for k,v in result["packets"].items()}}))
