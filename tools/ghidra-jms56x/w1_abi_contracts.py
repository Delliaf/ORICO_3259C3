#!/usr/bin/env python3
"""W1 per-entry bounded leaf ABI contracts; no common C calling convention."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import pcode_flow as p
from leaf_returns import Leaves
from w1_flow_plan import CODE
from abi_contracts import cells,inventory,preserve

def contracts(code,g):
    model=Leaves(code,g);regs=g[1];ret=len(code);rows=[];refused=[];stats=Counter()
    if set(regs)!={"ACC","B","PSW","SP","DPTR"}:raise ValueError("W1 register model")
    for entry in sorted(model.bodies):
        for bank in range(4):
            s={}
            p.write(s,regs["PSW"],(bank*8,24))
            p.write(s,regs["SP"],p.val(1,0xa2))
            p.write(s,("INTMEM",0xa1,1),p.val(1,ret))
            p.write(s,("INTMEM",0xa2,1),p.val(1,ret>>8))
            locs={**regs,**{f"R{i}":("INTMEM",bank*8+i,1) for i in range(8)}}
            base=model.transfer(entry,s,0xa0,ret)
            if base is None:refused.append((entry,bank,"unknown-effect-or-frame"));continue
            tracked=set().union(*(cells(v) for v in locs.values()))
            try:read,write,defs=inventory(model,entry,s,tracked)
            except ValueError as e:refused.append((entry,bank,"inventory:"+str(e)));continue
            stats["contexts"]+=1
            for name,loc in sorted(locs.items()):
                cs=cells(loc);v,k=p.read(base,loc,code);iv,ik=p.read(s,loc,code)
                free=p.mask(loc[2])&~ik
                kept=free if not cs&write else preserve(model,entry,s,loc,base,ret)
                rows.append((entry,bank,name,loc[2],bool(cs&read),bool(cs&write),cs<=defs,iv,ik,v,k,kept))
                stats["full_free_preserved"]+=bool(free and kept==free)
                stats["locations_with_known_output"]+=bool(k)
                stats["read_before_write"]+=bool(cs&read)
                stats["may_write"]+=bool(cs&write)
    stats.update({"entries":len({r[0] for r in rows}),"rows":len(rows),"refused_contexts":len(refused),
                  "leaf_candidates":len(model.bodies),"call_targets":len(model.targets)})
    return rows,refused,stats,model.rejected

def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ("code","pcode","out"):a.add_argument(n,type=Path)
    a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest()
    if (len(code),digest)!=CODE[o.bank]:raise ValueError("baseline")
    g=p.load(o.pcode,code);rows,refused,stats,rejected=contracts(code,g)
    o.out.mkdir(mode=0o700,exist_ok=False)
    with (o.out/"contracts.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["entry","PSW_bank","location","width","may_read_before_write","may_write","definitely_written","entry_value","entry_mask","exit_value","exit_mask","preserved_free_mask"])
        for t,b,n,width,rd,wr,df,iv,ik,v,k,keep in rows:
            w.writerow([f"{t:04X}",b,n,width,int(rd),int(wr),int(df),*[f"{x:0{width*2}X}" for x in (iv,ik,v,k,keep)]])
    with (o.out/"refused.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["entry","PSW_bank","reason"])
        for t,b,r in refused:w.writerow([f"{t:04X}",b,r])
    with (o.out/"excluded.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["entry","reason"])
        for t,r in sorted(rejected.items()):w.writerow([f"{t:04X}",r])
    summary={"bank":o.bank,"baseline_sha256":digest,"graph_sha256":hashlib.sha256(o.pcode.read_bytes()).hexdigest(),"counts":dict(stats),
             "excluded":dict(Counter(rejected.values())),"scope":"conditional W1 single-DPTR acyclic leaf P-code; fixed entry PSW bank and SP=A2 with intact frame; no C parameter or silicon ABI proof"}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("W1_ABI_CONTRACT_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
