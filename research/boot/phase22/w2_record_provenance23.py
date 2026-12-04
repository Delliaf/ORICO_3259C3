#!/usr/bin/env python3
"""Candidate W2 record source audit. No binary/listing output or device I/O."""
import argparse,csv,hashlib,json
from pathlib import Path
from audit import load,trace,dec
from register_compare import w2_nodes,local_xdata
from w2_queue23_test import W2,BASE,ZIP
def main():
    a=argparse.ArgumentParser();a.add_argument("baseline",type=Path);a.add_argument("output",type=Path);a=a.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    here=Path(__file__).resolve().parent
    audit=here.parents[2]/"tools/audit.py"
    n=w2_nodes(code,audit);assert len(n)==28562
    # Rebuild Phase15 graph with same proven jump tables and callback roots.
    seeds=set(n)
    for site in (0x8013,0x954d):
        assert code[site]==0x73
        for i in range(12):
            t=site+1+3*i;assert code[t]==2;seeds.add(t)
    while True:
        n,_,conf,_=trace(code,sorted(seeds),len(code));assert not conf
        add=set()
        for p in n:
            q=code[p:p+6]
            if len(q)==6 and q[0]==q[3]==0x75 and q[1] in (0x54,0x58,0x5c,0x60,0x68,0x6c) and q[4]==q[1]+1 and p+3 in n:
                t=q[2]*256+q[5]
                if t not in n and 0<t<len(code):add.add(t)
        if not add:break
        seeds.update(add)
    assert len(n)==28953
    for row in csv.DictReader((here.parent/"phase16/out/w2_orphans.csv").open()):
        p,e=int(row["start"],16),int(row["end_exclusive"],16)
        while p<e:
            assert p not in n;n[p]=dec(code,p);p+=n[p][0]
        assert p==e
    assert len(n)==29363
    occupied=set()
    for p,(size,_,_) in sorted(n.items()):
        assert not occupied.intersection(range(p,p+size));occupied.update(range(p,p+size))
    areas={"slot":(0x3000,0x3400),"received":(0x5340,0x5360),"staged_header":(0x7900,0x7920)}
    hx=lambda x:f"{x:04X}"
    def area(x):
        return next((k for k,(lo,hi) in areas.items() if lo<=x<hi),None)
    literals=[]
    for p in range(len(code)-2):
        if code[p]!=0x90:continue
        x=int.from_bytes(code[p+1:p+3],"big")
        if area(x):literals.append({"pc":hx(p),"address":hx(x),"area":area(x),"aligned":p in n})
    accesses=[]
    for p,x,kind,_,anchor in local_xdata(code,n):
        if area(x):accesses.append({"pc":hx(p),"address":hx(x),"area":area(x),"kind":kind,"anchor":hx(anchor)})
    # Locally established register pairs immediately before copy/fill calls;
    # every other caller remains unknown, even if an earlier definition exists.
    prev={p+size:p for p,(size,_,_) in n.items()}
    incoming={t for _,_,t in n.values() if t is not None}
    helpers={0xab00:(4,5,3),0xab1c:(4,5,3),0xaaec:(6,7,5)}
    counts={};overlap=[]
    for t,(hi,lo,ct) in helpers.items():
        total=known=0
        for p,(size,ins,dst) in sorted(n.items()):
            if dst!=t or not ins.startswith(("LCALL ","LJMP ","ACALL ","AJMP ")):continue
            total+=1;vals={};q=p
            # Only immediate MOV Rn,# in the contiguous prefix, no calls,
            # branches, alternate direct entry, or unclassified instruction.
            for _ in range(8):
                if q in incoming or q not in prev:break
                q=prev[q];z=code[q]
                if 0x78<=z<=0x7f:vals.setdefault(z-0x78,code[q+1])
                else:break
            if all(i in vals for i in (hi,lo,ct)):
                known+=1;start=vals[hi]*256+vals[lo];length=vals[ct] or 256
                # AB00 / AB1C DJNZ count zero means 256; AAEC zero behavior
                # is not needed: exclude it from finite overlap conclusions.
                if t==0xaaec and not vals[ct]:continue
                for name,(begin,end) in areas.items():
                    if any(begin<=((start+i)&65535)<end for i in range(length)):
                        overlap.append({"helper":hx(t),"call":hx(p),"start":hx(start),"count":length,"area":name})
        counts[hx(t)]={"calls":total,"immediate_destination_count":known,"unresolved":total-known}
    # Actual reset clear prefix, not whole boot. Prove exact extent including
    # slot area and that it is initialization, not received-record population.
    v=W2(code,x={i:0xa5 for i in range(0x2fff,0x4ff1)},d={0x81:0x6f})
    assert v.run(0xcf44,stop=0xcf52,limit=30000)==("stop",0xcf52)
    assert v.writes==[(i,0) for i in range(0x3000,0x4ff0)]
    assert v.x[0x2fff]==v.x[0x4ff0]==0xa5
    out={"baseline_sha256":BASE,"candidate_instructions":len(n),"literal_anchors":literals,"local_accesses":accesses,
         "copy_fill_calls":counts,"finite_copy_fill_overlaps":overlap,"boot_clear_writes":len(v.writes),
         "runtime_slot_producer_proven":False,"scope":"candidate aligned literal anchors, straight-line constant DPTR, immediate copy/fill prefixes; unresolved dynamic pointers, ROM, aliases and hardware remain; actual boot clear prefix only"}
    a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
