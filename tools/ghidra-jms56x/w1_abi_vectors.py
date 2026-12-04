#!/usr/bin/env python3
"""Concrete checks of conditional W1 ABI masks with existing independent replay harnesses."""
import argparse
from collections import defaultdict
import csv
import hashlib
from pathlib import Path
from w1_flow_plan import CODE
import pcode_flow as p

NAMES=("ACC","B","PSW","SP","DPTR")
def need(ok,msg):
    if not ok:raise ValueError(msg)

def build(code,contract):
    groups=defaultdict(dict)
    with contract.open() as f:
        for r in csv.DictReader(f,delimiter="\t"):
            key=(int(r["entry"],16),int(r["PSW_bank"]));name=r["location"]
            need(name not in groups[key],"duplicate location")
            groups[key][name]=r
    result=[]
    for (entry,bank),locations in sorted(groups.items()):
        need(set(locations)==set(NAMES)|{f"R{i}" for i in range(8)},"location inventory")
        for seed in (0,0x35,0x80,0xff):
            values=dict(zip(NAMES,(seed,(seed*3+0x73)&255,(0xe6&~24)|(bank*8)|(seed.bit_count()&1),0xa2,(0x1234+seed*257)&65535)))
            ram=bytearray((seed*29+i*17+(i>>2))&255 for i in range(256))
            ram[0xa1]=len(code)&255;ram[0xa2]=len(code)>>8
            values.update({f"R{i}":ram[bank*8+i] for i in range(8)})
            masks={}
            for name,r in locations.items():
                iv,ik,v,k,keep=[int(r[n],16) for n in ("entry_value","entry_mask","exit_value","exit_mask","preserved_free_mask")]
                init=values[name]
                need(init&ik==iv and not keep&ik,"entry or free mask")
                need(not ((init^v)&keep&k),"conflicting output masks")
                masks[name]=((v&k)|(init&keep),k|keep)
            rv=bytearray(256);rm=bytearray(256)
            for i in range(8):rv[bank*8+i],rm[bank*8+i]=masks[f"R{i}"]
            result.append((entry,seed,bank,[p.fmt(masks[n],2 if n=="DPTR" else 1) for n in NAMES],rv.hex(),rm.hex()))
    return result

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ("code","contracts","out"):a.add_argument(n,type=Path)
    a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    need((len(code),digest)==CODE[o.bank],"baseline")
    rows=build(code,o.contracts)
    with o.out.open("x") as f:
        f.write(f"H\t{o.bank}\t{digest}\t{len(rows)}\n")
        for t,seed,bank,values,rv,rm in rows:f.write("\t".join([str(t),str(seed),str(bank)]+values+[rv,rm])+"\n")
    print("W1_ABI_VECTOR_PASS",o.bank,"cases",len(rows),"entries",len({x[0] for x in rows}),"sha256",hashlib.sha256(o.out.read_bytes()).hexdigest())
if __name__=="__main__":main()
