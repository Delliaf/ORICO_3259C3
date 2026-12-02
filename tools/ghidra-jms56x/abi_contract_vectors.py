#!/usr/bin/env python3
"""Replay conditional ABI contracts using the independently seeded existing harness.
Known exit bits and free preserved bits are checked; all other bits remain unknown.
No generated vectors or original-derived tables in Git.
"""
import argparse
import csv
import hashlib
from collections import defaultdict
from pathlib import Path
import pcode_flow as p
from w2_function_plan import SHA
from abi_contracts import initial,locations
NAMES=("ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL")
SEEDS=(0,1,0x35,0x55,0x80,0xaa,0xfe,0xff)
def seed_state(regs,bank,dps,seed,code):
    s=initial(regs,bank,dps,len(code))
    vals=(seed,(seed*3+0x73)&255,(0xe6&~24)|(bank*8)|(seed.bit_count()&1),0xa2,(0x1234+seed*257)&65535,(0x7654-seed*129)&65535,dps)
    for n,v in zip(NAMES,vals):p.write(s,regs[n],p.val(regs[n][2],v))
    for i in range(256):
        x=(seed*29+i*17+(i>>2))&255
        if i==0xa1:x=len(code)&255
        if i==0xa2:x=len(code)>>8
        p.write(s,("INTMEM",i,1),p.val(1,x))
    return s
def rows_for(code,g,table):
    grouped=defaultdict(dict)
    with table.open() as f:
        for r in csv.DictReader(f,delimiter="\t"):
            key=(int(r["entry"],16),int(r["bank"]),int(r["dps"]))
            n=r["location"];assert n not in grouped[key];grouped[key][n]=r
    rows=[];bits=0
    for (entry,bank,dps),data in sorted(grouped.items()):
        locs=locations(g[1],bank);assert data.keys()==locs.keys() and entry in g[3]
        for seed in SEEDS:
            s=seed_state(g[1],bank,dps,seed,code);result={}
            for n,loc in locs.items():
                r=data[n];width=loc[2];assert width==int(r["width"])
                iv,ik,v,k,keep=[int(r[field],16) for field in ("entry_value","entry_mask","exit_value","exit_mask","preserved_free_mask")]
                x,m=p.read(s,loc,code)
                assert m==p.mask(width) and x&ik==iv and not (keep&ik)
                assert not ((x^v)&keep&k)
                result[n]=(v|(x&keep),k|keep)
                assert result[n][0]&~result[n][1]==0
                bits+=(k|keep).bit_count()
            rv=bytearray(256);rm=bytearray(256)
            for i in range(8):rv[bank*8+i],rm[bank*8+i]=result[f"R{i}"]
            values=[p.fmt(result[n],g[1][n][2]) for n in NAMES]
            rows.append([str(entry),str(seed),str(bank),str(dps)]+values+[rv.hex(),rm.hex()])
    return rows,bits
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("contracts",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();assert len(code)==0xdf65 and hashlib.sha256(code).hexdigest()==SHA
    g=p.load(o.pcode,code);rows,bits=rows_for(code,g,o.contracts)
    with o.out.open("x") as f:
        f.write(f"H\t{SHA}\t{len(rows)}\n")
        for r in rows:f.write("\t".join(r)+"\n")
    print("ABI_CONTRACT_VECTORS_PASS cases="+str(len(rows))+" constrained_bits="+str(bits)+" sha256="+hashlib.sha256(o.out.read_bytes()).hexdigest())
if __name__=="__main__":main()
