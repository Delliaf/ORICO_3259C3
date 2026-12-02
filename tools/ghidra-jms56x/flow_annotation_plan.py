#!/usr/bin/env python3
"""Build a narrow analysis annotation plan from local, hash-bound graph/results.
No physical MMIO names or speculative references. Output remains owner-local.
"""
import argparse
import csv
import hashlib
from pathlib import Path
import pcode_flow as p

HELPERS={0x59f7:("R3","R2","R1"),0x5a10:("R3","R2","R1","DPTR0","A"),
         0xab00:("R3","R4","R5","R6","R7"),0xab1c:("R3","R4","R5","R6","R7")}
def rows(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def require(b,s):
    if not b:raise ValueError(s)
def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("result",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    require(digest=="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54","baseline mismatch")
    g=p.load(o.pcode,code);ops,edges=g[3:5]
    lines=[f"H\t{digest}\t{hashlib.sha256(o.pcode.read_bytes()).hexdigest()}"]
    seen=set();mem=0;calls=0
    for r in rows(o.result/"memory-sites.tsv"):
        if r["space"]!="EXTMEM" or r["status"]!="same":continue
        pc=int(r["pc"],16);addr=int(r["addresses"],16)
        require(pc in ops and 0<=addr<=65535 and r["width"]=="1","memory row")
        require(r["contexts_with_access"]==r["contexts_at_pc"] and int(r["contexts_at_pc"])>0,"context coverage")
        require(r["operation"] in ("LOAD","STORE"),"operation")
        # Only annotate actual DPTR MOVX instruction, not a generic raw P-code access.
        require(code[pc]==(0xe0 if r["operation"]=="LOAD" else 0xf0),"MOVX opcode mismatch")
        require(pc not in seen,"duplicate memory annotation");seen.add(pc)
        lines.append(f"M\t{pc}\t{r['operation']}\t{addr}");mem+=1
    groups={}
    for r in rows(o.result/"call-contexts.tsv"):
        pc,t=int(r["caller"],16),int(r["target"],16)
        if t not in HELPERS or r["dps_entry"]!="0":continue
        require((t,"call") in edges[pc],"call edge mismatch")
        groups.setdefault((pc,t),[]).append(r)
    for (pc,t),rs in sorted(groups.items()):
        names=HELPERS[t]
        contexts={(r["dps_entry"],r["bank_entry"]) for r in rs}
        require(len(contexts)==len(rs),"duplicate call context")
        args={tuple(r[n] for n in names) for r in rs}
        if len(args)!=1 or any("/" in x for x in next(iter(args))):continue
        v=next(iter(args))
        for n,x in zip(names,v):
            require(len(x)==(4 if n=="DPTR0" else 2) and all(ch in "0123456789ABCDEF" for ch in x),"argument encoding")
        require(pc not in seen,"duplicate call annotation");seen.add(pc)
        lines.append(f"C\t{pc}\t{t}\t"+",".join(f"{n}={x}" for n,x in zip(names,v)))
        calls+=1
    with o.out.open("x") as f:f.write("\n".join(lines)+"\n")
    print(f"FLOW_ANNOTATION_PLAN_PASS memory={mem} calls={calls} sha256={hashlib.sha256(o.out.read_bytes()).hexdigest()}")
if __name__=="__main__":main()
