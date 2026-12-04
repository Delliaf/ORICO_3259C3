#!/usr/bin/env python3
"""Check owner-local W1 batch artifacts against the hash-bound raw graph.
This is structural validation, not a proof of pseudocode or ABI correctness.
"""
import argparse
from collections import Counter
import csv
import hashlib
from pathlib import Path
import pcode_flow as p
from w2_function_plan import SHA
from w1_flow_plan import CODE

def require(b,msg):
    if not b:raise ValueError(msg)

def rows(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("plan",type=Path);a.add_argument("export",type=Path)
    a.add_argument("--bank",type=int,choices=(0,1),required=True);a.add_argument("--window",type=int,choices=(1,2),default=2);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    require((len(code),digest)==CODE[o.bank] if o.window==1 else (len(code)==0xdf65 and digest==SHA and o.bank==0),"CODE identity")
    g=p.load(o.pcode,code);spaces,regs,roots,ops,edges,issues=g
    lines=o.plan.read_text().splitlines()
    require(lines[0].split("\t")==["H",str(o.bank),digest,hashlib.sha256(o.pcode.read_bytes()).hexdigest()],"plan identity")
    bodies={};labels={}
    lengths={}
    for line in o.pcode.read_text().splitlines():
        x=line.split("\t")
        if x[0]=="I":lengths[int(x[1])]=int(x[2])
    cfg=Counter()
    for line in lines[1:]:
        f=line.split("\t");pc=int(f[1])
        if f[0]=="L":
            require(pc not in labels and pc in ops,"label")
            labels[pc]=f[2];continue
        require(f[0]=="F" and pc not in bodies,"function")
        body={};occupied=set()
        for pair in f[3].split(","):
            start,n=map(int,pair.split(":"))
            require(start in ops and start not in body and lengths[start]==n and 1<=n<=3 and start+n<=len(code),"instruction")
            covered=set(range(start,start+n))
            require(not (occupied&covered),"overlap");occupied.update(covered);body[start]=n
        require(pc in body,"entry")
        bodies[pc]=(f[2],body)
        for start in body:
            for dest,kind in edges.get(start,[]):cfg[(f"{pc:04X}",f"{start:04X}",f"{dest:04X}",kind,str(dest in body).lower())]+=1
    manifest=rows(o.export/"functions.tsv");seen=set();expected_files=set();calls=Counter();memory=Counter()
    for r in manifest:
        t=int(r["entry"],16)
        require(t in bodies and t not in seen,"manifest entry")
        seen.add(t);name,body=bodies[t]
        require(r["name"]==name and int(r["instructions"])==len(body) and r["default_abi_unverified"]=="true","manifest metadata")
        require(r["status"] in ("completed","failed"),"decompiler status")
        if r["status"]=="completed":
            f=o.export/"c"/f"{t:04X}_{name}.c";text=f.read_text()
            require(text.startswith("/* W07 ANALYSIS ONLY.") and "Default ABI unverified" in text.splitlines()[0],"C warning")
            require(int(r["c_chars"])>0 and len(text.split("\n",1)[1])==int(r["c_chars"]),"C size")
            expected_files.add(f.name)
        else:require(r["c_chars"]=="0","failed C count")
        for pc in body:
            for dest,kind in edges.get(pc,[]):
                if kind=="call":calls[(f"{t:04X}",f"{pc:04X}",f"{dest:04X}",str(dest in bodies).lower())]+=1
            for op,d,ins in ops[pc]:
                if op in ("LOAD","STORE"):
                    require(ins[0][0]=="const" and ins[0][1] in spaces,"memory space")
                    width=d[2] if op=="LOAD" else ins[2][2]
                    memory[(f"{t:04X}",f"{pc:04X}",op,spaces[ins[0][1]],str(width))]+=1
    require(seen==set(bodies),"missing function")
    require(expected_files=={f.name for f in (o.export/"c").iterdir()},"C inventory")
    actual=Counter(tuple(r[k] for k in ("entry","caller","target","partitioned_target")) for r in rows(o.export/"calls.tsv"))
    require(actual==calls,"call table mismatch")
    actual=Counter(tuple(r[k] for k in ("entry","pc","operation","space","width")) for r in rows(o.export/"memory.tsv"))
    require(actual==memory,"memory table mismatch")
    actual=Counter(tuple(r[k] for k in ("entry","source","target","kind","target_in_region")) for r in rows(o.export/"edges.tsv"))
    require(actual==cfg,"original CFG edge multiset mismatch")
    print(f"SHARED_REGION_VERIFY_PASS bank={o.bank} functions={len(bodies)} C={len(expected_files)} labels={len(labels)} calls={sum(calls.values())} memory={sum(memory.values())} cfg={sum(cfg.values())}")
if __name__=="__main__":main()
