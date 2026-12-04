#!/usr/bin/env python3
"""Entry-scoped W2 regions with shared tails, not fabricated function boundaries.
Each entry's original branch/fallthrough graph is preserved. Calls remain calls.
Ordinary-return candidates only; special dispatch and unresolved control flow refused.
"""
import argparse
import csv
import hashlib
import json
from collections import Counter,defaultdict
from pathlib import Path
import pcode_flow as p
from w1_function_plan import partition
from w2_function_plan import SHA

def region(code,g,entry):
    _,_,_,ops,edges,issues=g
    bad={pc for pc,k in issues};todo=[entry];body=set();returns=set()
    while todo:
        pc=todo.pop()
        if pc in body:continue
        if pc not in ops or pc in bad:raise ValueError("unresolved")
        body.add(pc)
        if len(body)>4096:raise ValueError("body-limit")
        es=edges.get(pc,[])
        if not es:
            if code[pc]!=0x22:raise ValueError("nonordinary-exit")
            returns.add(pc);continue
        if any(k in ("call","barrier") for _,k in es):
            ca=[t for t,k in es if k=="call"];co=[t for t,k in es if k=="barrier"]
            n=3 if code[pc]==0x12 else 2 if code[pc]&31==17 else 0
            if len(es)!=2 or len(ca)!=1 or len(co)!=1 or not n or co[0]!=pc+n or ca[0] not in ops:
                raise ValueError("special-or-unresolved-call")
            todo.append(co[0])
        else:
            if any(k not in ("fall","branch") for _,k in es):raise ValueError("unknown-edge")
            todo.extend(t for t,k in es)
    if not returns:raise ValueError("no-ret")
    # Require every node to have a graph path to a normal RET. This is
    # existential graph reachability only, not a proof of termination.
    predecessors=defaultdict(set)
    for pc in body:
        for t,k in edges.get(pc,[]):
            if k!="call":
                if t not in body:raise ValueError("region-edge")
                predecessors[t].add(pc)
    reachable=set(returns);todo=list(returns)
    while todo:
        for x in predecessors[todo.pop()]:
            if x not in reachable:reachable.add(x);todo.append(x)
    if reachable!=body:raise ValueError("no-ret-path")
    return body,returns

def build(code,g):
    ordinary,rejected=partition(code,g,())
    regions={};reasons={}
    for entry,reason in sorted(rejected.items()):
        if reason not in ("cross-entry","overlap"):continue
        try:regions[entry]=region(code,g,entry)
        except ValueError as e:reasons[entry]=str(e)
    owners=defaultdict(set)
    for entry,body in ordinary.items():
        for pc in body:owners[pc].add(entry)
    for entry,(body,_) in regions.items():
        for pc in body:owners[pc].add(entry)
    return ordinary,regions,reasons,owners

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes()
    if len(code)!=0xdf65 or hashlib.sha256(code).hexdigest()!=SHA:raise ValueError("baseline")
    g=p.load(o.pcode,code);ordinary,regions,reasons,owners=build(code,g)
    lengths={}
    with o.pcode.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    o.out.mkdir(mode=0o700,exist_ok=False)
    lines=[f"H\t0\t{SHA}\t{hashlib.sha256(o.pcode.read_bytes()).hexdigest()}"]
    with (o.out/"regions.tsv").open("w") as f,(o.out/"edges.tsv").open("w") as e,(o.out/"owners.tsv").open("w") as m:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");x=csv.writer(e,delimiter="\t",lineterminator="\n");v=csv.writer(m,delimiter="\t",lineterminator="\n")
        w.writerow(["entry","instructions","shared_instructions","ordinary_RET_sites","ABI"])
        x.writerow(["entry","source","target","kind","target_in_region"])
        v.writerow(["pc","entry_count","entries"])
        for t,(body,rets) in sorted(regions.items()):
            w.writerow([f"{t:04X}",len(body),sum(len(owners[pc])>1 for pc in body),len(rets),"unverified-entry-specific"])
            lines.append(f"F\t{t}\tregion_{t:04x}\t"+",".join(f"{pc}:{lengths[pc]}" for pc in sorted(body)))
            for pc in sorted(body):
                for dest,k in g[4].get(pc,[]):x.writerow([f"{t:04X}",f"{pc:04X}",f"{dest:04X}",k,str(dest in body).lower()])
        for pc,es in sorted(owners.items()):
            if len(es)>1:v.writerow([f"{pc:04X}",len(es),",".join(f"{t:04X}" for t in sorted(es))])
    (o.out/"plan.tsv").write_text("\n".join(lines)+"\n")
    summary={"ordinary":len(ordinary),"regions":len(regions),"region_instruction_memberships":sum(len(b) for b,r in regions.values()),"unique_covered":len(owners),"shared_instructions":sum(len(es)>1 for es in owners.values()),"remaining_rejected":dict(Counter(reasons.values())),"scope":"candidate per-entry graph; may overlap; no proof of ABI, reachability, termination or physical mapping"}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("SHARED_REGION_PLAN_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
