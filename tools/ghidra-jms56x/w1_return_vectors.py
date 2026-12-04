#!/usr/bin/env python3
"""W1 abstract return masks for original flat-DPTR execution."""
import argparse
import hashlib
from pathlib import Path
import pcode_flow as p
from nested_returns import Nested
from w1_flow_plan import CODE
NAMES=("ACC","B","PSW","SP","DPTR")
def build(code,g):
    leaves=Nested(code,g);regs=g[1];rows=[];rejected=0
    sentinel=len(code)
    for target in sorted(leaves.bodies):
        for bank in range(4):
            for seed in (0,0x35,0x80,0xff):
                state={};vals=(seed,(seed*3+0x73)&255,(0xe6&~24)|(bank*8)|(seed.bit_count()&1),0xa2,(0x1234+seed*257)&65535)
                for n,v in zip(NAMES,vals):p.write(state,regs[n],p.val(regs[n][2],v))
                ram=bytearray((seed*29+i*17+(i>>2))&255 for i in range(256))
                ram[0xa1]=sentinel&255;ram[0xa2]=sentinel>>8
                for i,x in enumerate(ram):p.write(state,("INTMEM",i,1),p.val(1,x))
                result=leaves.transfer(target,state,0xa0,sentinel)
                if result is None:rejected+=1;continue
                fields=[p.fmt(p.read(result,regs[n],code),regs[n][2]) for n in NAMES]
                rv=[];rm=[]
                for i in range(256):
                    v,k=p.read(result,("INTMEM",i,1),code);rv.append(v);rm.append(k)
                rows.append((target,seed,bank,fields,bytes(rv).hex(),bytes(rm).hex()))
    return rows,rejected
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    if (len(code),digest)!=CODE[o.bank]:raise ValueError("baseline")
    g=p.load(o.pcode,code);rows,rejected=build(code,g)
    with o.out.open("x") as f:
        f.write(f"H\t{o.bank}\t{digest}\t{len(rows)}\n")
        for t,seed,bank,values,rv,rm in rows:
            f.write("\t".join([str(t),str(seed),str(bank)]+values+[rv,rm])+"\n")
    print("W1_RETURN_VECTOR_PASS",o.bank,"cases",len(rows),"rejected",rejected,"targets",len({x[0] for x in rows}),"sha256",hashlib.sha256(o.out.read_bytes()).hexdigest())
if __name__=="__main__":main()
