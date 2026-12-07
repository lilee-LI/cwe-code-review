"""Collect bounded ordinary-business return-value use sites from two fixed Git trees."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess

from build_context_slice import _strip_comments_and_strings, extract_function_spans


EXT = {".java", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
SKIP = {"test", "tests", "testing", "example", "examples", "demo", "demos", "third_party", "vendor", "generated", "docs"}
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SHA = lambda b: hashlib.sha256(b).hexdigest()


def production(p):
    name = Path(p)
    return (name.suffix.lower() in EXT and not (SKIP & {s.lower() for s in name.parts[:-1]})
            and not name.stem.lower().endswith(("_test","_tests","unittest")) and not name.stem.endswith(("Test","Tests")))


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def pinned(repo, token):
    if not re.fullmatch(r"[a-fA-F0-9]{7,64}", token):
        raise ValueError("supply a fixed Git object ID")
    return git(repo, "rev-parse", "--verify", token+"^{commit}").decode().strip()


def tree(repo, commit):
    files = {}
    for row in git(repo, "ls-tree", "-r", "-l", "-z", commit).split(b"\0"):
        if not row:continue
        meta, path = row.split(b"\t",1); mode, kind, obj, size = meta.split()
        p = path.decode("utf-8","surrogateescape")
        if kind==b"blob" and mode in (b"100644",b"100755") and production(p):
            files[p] = (obj.decode(),int(size))
    return files


def blobs(repo, ids):
    ids=list(dict.fromkeys(ids))
    if not ids:return {}
    wire=git(repo,"cat-file","--batch",data=("\n".join(ids)+"\n").encode()); pos=0; result={}
    for oid in ids:
        e=wire.index(b"\n",pos); actual,kind,size=wire[pos:e].split()
        if actual.decode()!=oid or kind!=b"blob":raise ValueError("unresolved Git blob")
        pos=e+1;n=int(size);result[oid]=wire[pos:pos+n];pos+=n+1
    return result


def spans(text, path):
    clean=_strip_comments_and_strings(text); lines=clean.splitlines(); found=[]
    for e in extract_function_spans(text,"java" if path.endswith(".java") else "cpp"):
        a,z,name=e["start_line"],e["end_line"],e["name"]
        op=re.compile(r"\b"+re.escape(name)+r"\s*\(")
        signature=next((i for i in range(a,min(z,len(lines))+1) if op.search(lines[i-1])),None)
        if signature is None:continue
        # A void method may legally return another void expression in C++. Reject that signature.
        prefix=lines[signature-1].split(name,1)[0].strip()
        if not prefix and signature>1:prefix=lines[signature-2].strip()
        if re.search(r"\bvoid\s*$",prefix):continue
        found.append((signature,z,name))
    return found,lines


def classify(lines,i,name):
    """A spelling alone is never a consumer. Return kind, nearby effect, and evidence end."""
    l=lines[i];m=re.search(r"\b"+re.escape(name)+r"\s*\(",l)
    if not m:return "name_only",False,i
    start=i
    while start>0 and i-start<4 and not re.search(r"[;{}]",lines[start-1]):start-=1
    pre=(" ".join(lines[start:i])+" "+l[:m.start()]).rsplit(";",1)[-1].rsplit("{",1)[-1]
    # Only *unclosed* surrounding conditions count: 'if (a) f();' discards f's result.
    branch=any(x[x.index("("):].count("(")>x[x.index("("):].count(")") for x in
               (pre[q.start():] for q in re.finditer(r"\b(?:if|while|switch|for)\s*\(",pre)))
    effect_lines=lines[i:min(len(lines),i+14)]
    effect=next((i+j for j,s in enumerate(effect_lines) if re.search(r"(?:\*\s*[A-Za-z_]\w*|\b\w+\s*(?:->|\.)\s*\w+)\s*=(?!=)|\b(?:return|throw|break|continue)\b",s)),None)
    if branch:return "condition",effect is not None,effect if effect is not None else min(len(lines)-1,i+5)
    var=re.search(r"\b([A-Za-z_]\w*)\s*=(?!=)[^;{}]*$",pre)
    if var:
        k=var.group(1)
        use=next((i+j for j,s in enumerate(effect_lines) if (j or re.search(r";\s*\S",s)) and re.search(r"\b(if|while|switch|return|throw)\b[^;{}]*\b"+re.escape(k)+r"\b",s)),None)
        return ("assignment_then_control" if use is not None else "assignment"),use is not None,use if use is not None else i
    if re.search(r"\breturn\s+[^;{}]*$",pre):return "forwarded_return",False,i
    if re.match(r"^\s*(?:[A-Za-z_]\w*(?:\s*<[^;{}]*>)?[\s*&]+)+$",l[:m.start()]) and not re.search(r"\b(?:else|return|throw)\b",pre):
        return "declaration_or_definition",False,i
    return "other_call_or_declaration",False,i


def build(repo,base,head,*,cap=18000,file_cap=240,index_cap=12*1024*1024,max_callers=12):
    if min(cap,file_cap,index_cap,max_callers)<1:raise ValueError("positive budgets required")
    base,head=pinned(repo,base),pinned(repo,head);bt,ht=tree(repo,base),tree(repo,head)
    changed=sorted(p for p in ht if bt.get(p)!=ht[p]); omitted=Counter(); samples=defaultdict(list)
    def omit(reason,p):
        omitted[reason]+=1
        if len(samples[reason])<12:samples[reason].append(p)
    # Bound both the changed source parsed and the tree scanned. Count dropped files explicitly.
    seen=0;selected=[]
    for p in changed:
        cost=ht[p][1]+bt.get(p,("",0))[1]
        if len(selected)>=file_cap or seen+cost>index_cap:omit("changed_index_limit",p);continue
        seen+=cost;selected.append(p)
    for p in sorted(bt.keys()-ht.keys()):omit("removed_no_head",p)
    data=blobs(repo,[g[p][0] for p in selected for g in (ht,bt) if p in g])
    hs={};bs={};roots=[];hunks={}
    for p in selected:
        if b"\0" in data[ht[p][0]]:omit("binary_change",p);continue
        txt=data[ht[p][0]].decode("utf-8","replace");old=data[bt[p][0]].decode("utf-8","replace") if p in bt else ""
        hs[p]=txt.splitlines();bs[p]=old.splitlines(); defs,code=spans(txt,p)
        di=git(repo,"diff","--no-ext-diff","--no-textconv","--unified=0",base,head,"--",p).decode("utf-8","replace")
        hunks[p]=[(int(a),int(b or 1),int(c),int(d or 1)) for l in di.splitlines() if (m:=HUNK.match(l)) for a,b,c,d in [m.groups()]]
        matched=set()
        for a,z,name in defs:
            hit=[(u,un,t,tn) for u,un,t,tn in hunks[p] if t<=z and max(1,t+max(1,tn)-1)>=a]
            if not hit:continue
            returns=[k+1 for k in range(a-1,min(z,len(code))) if re.search(r"\breturn\b",code[k]) and
                     re.search(r"\breturn\b\s*[^;\s]",code[k]+(" "+code[k+1] if k+1<z else ""))]
            if not returns:continue
            if p.endswith(".c") and re.search(r"\bstatic\b",code[a-1].split(name,1)[0]):
                omit("file_local_c_return",f"{p}:{a}");continue
            matched.update(hit);roots.append(dict(path=p,symbol=name,start=a,end=z,returns=returns,hunks=hit,head_blob=ht[p][0],base_blob=bt.get(p,(None,))[0]))
        for h in hunks[p]:
            if h not in matched:omit("no_value_return_owner",f"{p}:{h[2]}")
    names={x["symbol"] for x in roots};pattern=re.compile(r"\b(?:"+"|".join(map(re.escape,sorted(names)))+r")\b") if names else None
    callers=[];classes=Counter(); matched_files=[]
    # Fixed ordering favors implementation files close to the root before platform-specific subtrees.
    order=sorted((p for p in ht if p not in selected),key=lambda p:(len(Path(p).parts),Path(p).suffix.lower() in {".h",".hh",".hpp",".hxx"},p))
    taken=[]
    for p in order:
        if len(selected)+len(taken)>=file_cap or seen+ht[p][1]>index_cap:omit("consumer_index_limit",p);continue
        seen+=ht[p][1];taken.append(p)
    for p,blob in [(p,data[ht[p][0]]) for p in selected if p in hs]+[(p,b) for off in range(0,len(taken),64) for batch in [taken[off:off+64]] for ds in [blobs(repo,[ht[k][0] for k in batch])] for p in batch for b in [ds[ht[p][0]]]]:
        if not pattern or b"\0" in blob:continue
        if not any(n.encode() in blob for n in names):continue
        text=blob.decode("utf-8","replace");clean=_strip_comments_and_strings(text).splitlines();matched_files.append(p)
        for i,line in enumerate(clean):
            for m in pattern.finditer(line):
                name=m.group();owners=[x for x in roots if x["symbol"]==name and x["path"]!=p]
                if not owners:continue
                kind,effect,end=classify(clean,i,name);classes[kind]+=1
                if kind not in ("condition","assignment_then_control","assignment","forwarded_return"):continue
                hs.setdefault(p,text.splitlines())
                callers.append(dict(path=p,line=i+1,end=end+1,symbol=name,kind=kind,visible_followup=effect,blob=ht[p][0],
                                    binding="ambiguous_changed_definitions" if len(owners)>1 else "lexical_candidate_only"))
    kind_rank={"condition":0,"assignment_then_control":1,"assignment":2,"forwarded_return":3}
    callers.sort(key=lambda x:(not x["visible_followup"],kind_rank[x["kind"]],len(Path(x["path"]).parts),x["path"],x["line"]))
    # One high-ranked consumer per changed return value before second examples of a symbol/file.
    counts=Counter(); paths=Counter();ordered=[]
    while callers and len(ordered)<max_callers:
        n=min(range(len(callers)),key=lambda i:(counts[callers[i]["symbol"]],not callers[i]["visible_followup"],paths[callers[i]["path"]],i))
        row=callers.pop(n);counts[row["symbol"]]+=1;paths[row["path"]]+=1;ordered.append(row)
    for c in callers:omit("consumer_count_limit",f"{c['path']}:{c['line']}")
    buf=bytearray();delivered=[];owners=[];sent=defaultdict(set)
    def section(role,path,data,nums):
        nums=sorted(set(n for n in nums if 1<=n<=len(data))-sent[role,path])
        if not nums:return b"",nums
        text=f"{role} {path}\n"+"".join(f"{i} | {data[i-1]}\n" for i in nums)+"\n"
        return text.encode(),nums
    def push(parts,limit=cap):
        if len(buf)+sum(len(v[2]) for v in parts)>limit:return False
        for role,p,b,nums in parts:buf.extend(b);sent[role,p].update(nums)
        return True
    def part(tag,p,data,ns):
        w,ss=section(tag,p,data,ns);return tag,p,w,ss
    supported={c["symbol"] for c in ordered}
    for x in sorted(roots,key=lambda x:(x["symbol"] not in supported,x["path"],x["start"])):
        p=x["path"];hn={x["start"],*x["returns"][:2],*x["returns"][-1:]};bn=set()
        for a,b,c,d in x["hunks"]:hn.update(range(max(x["start"],c-5),min(x["end"],c+max(d,1)+7)+1));bn.update(range(max(1,a-4),a+max(b,1)+6))
        # A long list of changed producers must never consume all the room for actual use sites.
        if push([part("HEAD",p,hs[p],hn),part("BASE",p,bs[p],bn)],int(.62*cap) if ordered else cap):owners.append(x)
        else:omit("owner_packet_budget",f"{p}:{x['start']}")
    for c in ordered:
        p=c["path"];a=c["line"];z=min(max(a+5,c["end"]+2),a+14)
        if not any(x["symbol"]==c["symbol"] for x in owners):omit("owner_not_sent",f"{p}:{a}");continue
        if push([part("HEAD",p,hs[p],range(max(1,a-3),z+1))]):delivered.append(c)
        else:omit("consumer_packet_budget",f"{p}:{a}")
    wire=bytes(buf)
    return wire,dict(base=base,head=head,base_tree=git(repo,"rev-parse",base+"^{tree}").decode().strip(),head_tree=git(repo,"rev-parse",head+"^{tree}").decode().strip(),source_sha256=SHA(wire),source_bytes=len(wire),budget=cap,files_indexed=len(selected)+len(taken),index_bytes=seen,eligible_head_files=len(ht),file_limit=file_cap,index_byte_limit=index_cap,changed_paths=changed,owners=owners,delivered_consumers=delivered,spelling_class_counts=dict(classes),omission_counts=dict(omitted),omission_examples=dict(samples),binding_limit="Lexical use and visible control only. Overloads, static linkage, preprocessing and actual runtime dispatch require separate confirmation.")


def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("--repo",required=True,type=Path);a.add_argument("--base",required=True);a.add_argument("--head",required=True);a.add_argument("--out",required=True,type=Path);a.add_argument("--max-bytes",type=int,default=18000);a.add_argument("--max-files",type=int,default=240)
    x=a.parse_args();w,ix=build(x.repo,x.base,x.head,cap=x.max_bytes,file_cap=x.max_files);x.out.mkdir(parents=True,exist_ok=True)
    (x.out/"source.txt").write_bytes(w);(x.out/"index.json").write_bytes((json.dumps(ix,ensure_ascii=False,indent=2)+"\n").encode())
    print(len(w),"bytes;",len(ix["delivered_consumers"]),"consumer sites")


if __name__=="__main__":main()
