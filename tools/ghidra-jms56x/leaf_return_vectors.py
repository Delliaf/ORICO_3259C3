#!/usr/bin/env python3
"""Generate concrete synthetic input/abstract output mask vectors for original leaf code."""
import argparse
import hashlib
from pathlib import Path
import pcode_flow as p
from leaf_returns import Leaves

NAMES=("ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL")
SENTINEL=0xdf65
def seed_values(seed,bank,dps):
    return [seed,(seed*3+0x73)&255,(0xe6&~24)|(bank*8)|(seed.bit_count()&1),0xa2,
            (0x1234+seed*257)&65535,(0x7654-seed*129)&65535,dps]
def ram(seed):
    b=bytearray((seed*29+i*17+(i>>2))&255 for i in range(256))
    b[0xa1]=SENTINEL&255;b[0xa2]=SENTINEL>>8
    return b
def build(code,g,nested=False):
    if nested:
        from nested_returns import Nested
        leaves=Nested(code,g)
    else:leaves=Leaves(code,g)
    regs=g[1];rows=[];rejected=0
    for target in sorted(leaves.bodies):
        for dps in (0,1):
            for bank in range(4):
                for seed in (0,0x35,0x80,0xff):
                    state={}
                    vals=seed_values(seed,bank,dps)
                    for n,v in zip(NAMES,vals):p.write(state,regs[n],p.val(regs[n][2],v))
                    for i,x in enumerate(ram(seed)):p.write(state,("INTMEM",i,1),p.val(1,x))
                    result=leaves.transfer(target,state,0xa0,SENTINEL)
                    if result is None:rejected+=1;continue
                    fields=[p.fmt(p.read(result,regs[n],code),regs[n][2]) for n in NAMES]
                    rv=[];rm=[]
                    for i in range(256):
                        v,k=p.read(result,("INTMEM",i,1),code);rv.append(v);rm.append(k)
                    rows.append((target,seed,bank,dps,fields,bytes(rv).hex(),bytes(rm).hex()))
    return rows,rejected

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);a.add_argument("--nested",action="store_true");o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    if digest!="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54":raise ValueError("baseline")
    g=p.load(o.pcode,code);rows,rejected=build(code,g,o.nested)
    with o.out.open("x") as f:
        f.write("H\t"+digest+"\t"+str(len(rows))+"\n")
        for t,seed,bank,dps,values,rv,rm in rows:
            f.write("\t".join([str(t),str(seed),str(bank),str(dps)]+values+[rv,rm])+"\n")
    print("LEAF_VECTOR_PASS",len(rows),"rejected",rejected,"targets",len({x[0] for x in rows}),"sha256",hashlib.sha256(o.out.read_bytes()).hexdigest())
if __name__=="__main__":main()
