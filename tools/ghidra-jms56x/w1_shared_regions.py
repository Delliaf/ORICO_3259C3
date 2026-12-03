#!/usr/bin/env python3
"""Entry-scoped W1 shared tails; preserve ordinary partition and graph ownership."""
import argparse
import csv
import hashlib
import json
from collections import Counter,defaultdict
from pathlib import Path
import pcode_flow as p
from w1_function_plan import partition
from w1_flow_plan import CODE
from shared_regions import region

def need(ok,msg):
    if not ok: raise ValueError(msg)

def build(code,g,extra):
    ordinary,rejected=partition(code,g,extra)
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
    return ordinary,rejected,regions,reasons,owners

def run(code_path,graph_path,ordinary_plan,out,bank):
    code=code_path.read_bytes();digest=hashlib.sha256(code).hexdigest()
    need((len(code),digest)==CODE[bank],"W1 identity")
    graph_digest=hashlib.sha256(graph_path.read_bytes()).hexdigest()
    g=p.load(graph_path,code)
    lines=ordinary_plan.read_text().splitlines()
    need(lines[0].split("\t")==["H",str(bank),digest,graph_digest],"ordinary plan identity")
    extra=set();prev={}
    for line in lines[1:]:
        f=line.split("\t");entry=int(f[1])
        if f[0]=="L":
            if "fragment" not in f[2]:extra.add(entry)
        elif f[0]=="F":
            need(entry not in prev,"duplicate ordinary")
            prev[entry]={int(z.split(":")[0]) for z in f[3].split(",")}
        else:raise ValueError("ordinary row")
    ordinary,rejected,regions,reasons,owners=build(code,g,extra)
    need(ordinary==prev,"ordinary partition changed")
    lengths={}
    with graph_path.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    out.mkdir(mode=0o700,exist_ok=False)
    plan=[lines[0]]
    with (out/"regions.tsv").open("w") as f,(out/"edges.tsv").open("w") as e,(out/"owners.tsv").open("w") as m:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");x=csv.writer(e,delimiter="\t",lineterminator="\n");v=csv.writer(m,delimiter="\t",lineterminator="\n")
        w.writerow(["entry","instructions","shared_instructions","ordinary_RET_sites","ABI"])
        x.writerow(["entry","source","target","kind","target_in_region"])
        v.writerow(["pc","entry_count","entries"])
        for t,(body,rets) in sorted(regions.items()):
            w.writerow([f"{t:04X}",len(body),sum(len(owners[pc])>1 for pc in body),len(rets),"unverified-entry-specific"])
            plan.append(f"F\t{t}\tw1b{bank}_region_{t:04x}\t"+",".join(f"{pc}:{lengths[pc]}" for pc in sorted(body)))
            for pc in sorted(body):
                for dest,k in g[4].get(pc,[]):x.writerow([f"{t:04X}",f"{pc:04X}",f"{dest:04X}",k,str(dest in body).lower()])
        for pc,es in sorted(owners.items()):
            if len(es)>1:v.writerow([f"{pc:04X}",len(es),",".join(f"{t:04X}" for t in sorted(es))])
    (out/"plan.tsv").write_text("\n".join(plan)+"\n")
    summary={"bank":bank,"ordinary":len(ordinary),"ordinary_instructions":sum(map(len,ordinary.values())),
             "original_rejected":dict(Counter(rejected.values())),"regions":len(regions),
             "region_instruction_memberships":sum(len(b) for b,r in regions.values()),
             "unique_covered":len(owners),"shared_instructions":sum(len(es)>1 for es in owners.values()),
             "remaining_rejected":dict(Counter(reasons.get(t,r) for t,r in rejected.items() if t not in regions)),
             "scope":"candidate per-entry graph; may overlap; no reachability, ABI, termination or physical mapping proof"}
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("W1_SHARED_REGION_PLAN_PASS",json.dumps(summary,sort_keys=True))

if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__)
    for n in ("code","pcode","ordinary_plan","out"):a.add_argument(n,type=Path)
    a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    run(o.code,o.pcode,o.ordinary_plan,o.out,o.bank)
