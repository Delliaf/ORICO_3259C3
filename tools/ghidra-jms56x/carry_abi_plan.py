#!/usr/bin/env python3
"""Build exact local body plan for the two verified carry helpers and caller."""
import argparse
import hashlib
from pathlib import Path
import pcode_flow as p
from w1_function_plan import partition
from w2_function_plan import SHA
from shared_regions import build
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);a.add_argument("--shared-caller",action="store_true");o=a.parse_args()
    code=o.code.read_bytes();assert len(code)==0xdf65 and hashlib.sha256(code).hexdigest()==SHA
    g=p.load(o.pcode,code);bodies,_=partition(code,g,())
    lengths={}
    with o.pcode.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    plan=["H\t"+SHA]
    specs=[(0x4225,"jm_carry_caller"),(0xca3c,"jm_zero4_a"),(0xcaa2,"jm_zero4_b")]
    if o.shared_caller:
        _,regions,_,_=build(code,g)
        shared=regions[0x2b8d][0]
        assert len(shared)==1887 and 0xae7e in shared
        assert all(not shared&bodies[t] for t,n in specs)
        bodies[0x2b8d]=shared
        specs.append((0x2b8d,"jm_shared_carry_caller"))
    for entry,name in specs:
        body=bodies[entry]
        if entry in (0xca3c,0xcaa2):assert len(body)==22
        for pc in body:
            assert pc in lengths
        plan.append(f"F\t{entry}\t{name}\t"+",".join(f"{pc}:{lengths[pc]}" for pc in sorted(body)))
    for pc in (0x4329,0x433f,0x4356,0x436f,0xae7e):
        t=0xcaa2 if pc==0xae7e else 0xca3c
        assert (t,"call") in g[4][pc] and (pc+3,"barrier") in g[4][pc]
        assert code[pc]==0x12 and code[pc+3]==0x40
        if t==0xca3c:assert pc in bodies[0x4225]
    with o.out.open("x") as f:f.write("\n".join(plan)+"\n")
    print(f"CARRY_ABI_PLAN_PASS bodies={len(specs)} caller_sites=5")
if __name__=="__main__":main()
