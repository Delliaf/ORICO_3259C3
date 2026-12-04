#!/usr/bin/env python3
"""Conditional per-entry architectural contracts for bounded W2 leaf code.

Read-before-write is a conservative byte access inventory, NOT formal C args.
Bit preservation is proven only in the abstract model, under the explicitly
fixed entry PSW bank, DPS and synthetic ordinary return frame.
"""
import argparse
from collections import Counter,deque
import csv
import hashlib
import json
from pathlib import Path
import pcode_flow as p
from leaf_returns import Leaves
from w2_function_plan import SHA

def cells(v):
    sp,a,n=v
    return {(sp,a+i) for i in range(n)}

def locations(regs,bank):
    r={n:regs[n] for n in ("ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL")}
    r.update({f"R{i}":("INTMEM",bank*8+i,1) for i in range(8)})
    return r

def initial(regs,bank,dps,ret):
    s={}
    p.write(s,regs["PSW"],(bank*8,24))
    p.write(s,regs["JM_DPSEL"],p.val(1,dps))
    p.write(s,regs["SP"],p.val(1,0xa2))
    p.write(s,("INTMEM",0xa1,1),p.val(1,ret))
    p.write(s,("INTMEM",0xa2,1),p.val(1,ret>>8))
    return s

def micro(ops,initial_state,defined,spaces,code,tracked):
    """Parallel must-write and may-read-before-write analysis on micro CFG.
    Compare the independently tracked known-bit result to the original engine.
    """
    s0={k:v for k,v in initial_state.items() if k[0]!="unique"}
    q=deque([0]);states={0:(s0,set(defined))};out=None
    reads=set();writes=set();iterations=0
    def merge(old,s,w):
        return (s.copy(),w.copy()) if old is None else (p.join(old[0],s),old[1]&w)
    def push(i,s,w):
        nonlocal out
        if i==len(ops):out=merge(out,s,w);return
        if not 0<=i<len(ops):raise ValueError("microbranch")
        new=merge(states.get(i),s,w)
        if states.get(i)!=new:states[i]=new;q.append(i)
    def rd(v,w):
        reads.update((cells(v)&tracked)-w)
    def wr(v,s,w,value):
        cs=cells(v)&tracked;writes.update(cs);w.update(cs);p.write(s,v,value)
    def indirect(sp,ptr,n):
        if ptr is not None:return cells((sp,ptr,n))&tracked
        return {k for k in tracked if k[0]==sp}
    while q:
        i=q.popleft();iterations+=1
        if iterations>max(128,32*len(ops)):raise ValueError("micro budget")
        s,w=states[i];s=s.copy();w=w.copy()
        if i==len(ops):out=merge(out,s,w);continue
        op,d,ins=ops[i]
        for v in ins:rd(v,w)
        vs=[p.read(s,v,code) for v in ins];ns=[v[2] for v in ins]
        if op in ("BRANCH","CBRANCH"):
            c=p.exact(vs[1],ns[1]) if op=="CBRANCH" else 1
            if c is None or c!=0:
                if ins[0][0]=="const":push(i+p.sext(ins[0][1],ins[0][2]),s,w)
                else:out=merge(out,s,w)
            if op=="CBRANCH" and (c is None or c==0):push(i+1,s,w)
            continue
        if op=="RETURN":
            out=merge(out,s,w);continue
        if op in ("LOAD","STORE"):
            sp=spaces.get(ins[0][1]) if ins[0][0]=="const" else None
            ptr=p.exact(vs[1],ns[1]);n=d[2] if op=="LOAD" else ins[2][2]
            if op=="LOAD":
                reads.update(indirect(sp,ptr,n)-w)
                v=p.read(s,(sp,ptr,n),code) if ptr is not None and sp in ("INTMEM","CODE") else p.TOP
                wr(d,s,w,v)
            elif sp=="INTMEM":
                writes.update(indirect(sp,ptr,n))
                if ptr is None:p.clear_space(s,sp)
                else:wr((sp,ptr,n),s,w,vs[2])
            else:raise ValueError("unsupported store")
        elif op=="CALLOTHER" or d is None:raise ValueError("opaque")
        else:wr(d,s,w,p.alu(op,vs,ns,d[2]) if vs else p.TOP)
        push(i+1,s,w)
    if out is None:raise ValueError("no micro exit")
    s,w=out;s={k:v for k,v in s.items() if k[0]!="unique"}
    reference,_,opaque=p.execute(ops,initial_state,spaces,code)
    if opaque or s!=reference:raise ValueError("micro state disagreement")
    return s,w,reads,writes

def inventory(model,entry,s,tracked):
    states={entry:(s,set())};reads=set();writes=set();retdefs=None
    for pc in model.bodies[entry]["order"]:
        state,defs=states[pc]
        after,defs,r,w=micro(model.ops[pc],state,defs,model.spaces,model.code,tracked)
        reads|=r;writes|=w
        if model.code[pc]==0x22:retdefs=defs if retdefs is None else retdefs&defs
        else:
            for t,k in model.edges[pc]:
                if t in states:states[t]=(p.join(states[t][0],after),states[t][1]&defs)
                else:states[t]=(after.copy(),defs.copy())
    return reads,writes,retdefs or set()

def preserve(model,entry,s,loc,base,ret):
    """For each free bit set that bit to 0 and 1, all other free input bits TOP.
    A preserved bit requires both abstract results to prove the same bit.
    Fixed bits are reported separately; SP is a frame location, not a result.
    """
    value,fixed=p.read(s,loc,model.code)
    kept=0
    for i in range(8*loc[2]):
        bit=1<<i
        if fixed&bit:continue
        good=True
        for v in (0,bit):
            t=s.copy();p.write(t,loc,(value|v,fixed|bit))
            r=model.transfer(entry,t,0xa0,ret)
            if r is None:good=False;break
            x,k=p.read(r,loc,model.code)
            if not k&bit or x&bit!=v:good=False;break
        if good:kept|=bit
    return kept

def contracts(code,g):
    model=Leaves(code,g);ret=len(code);rows=[];refused=[];stats=Counter()
    for entry in sorted(model.bodies):
        for bank in range(4):
            for dps in (0,1):
                s=initial(g[1],bank,dps,ret);locs=locations(g[1],bank)
                base=model.transfer(entry,s,0xa0,ret)
                if base is None:refused.append((entry,bank,dps,"unknown-effect-or-frame"));continue
                tracked=set().union(*(cells(v) for v in locs.values()))
                read,write,defs=inventory(model,entry,s,tracked)
                stats["contexts"]+=1
                for name,loc in locs.items():
                    cs=cells(loc);v,k=p.read(base,loc,code);iv,ik=p.read(s,loc,code)
                    # A storage location never written in the conservative
                    # inventory is unchanged, without probing each free bit.
                    kept=(p.mask(loc[2])&~ik) if not cs&write else preserve(model,entry,s,loc,base,ret)
                    # Fixed input bits are NOT counted as proven free preservation.
                    rows.append((entry,bank,dps,name,loc[2],bool(cs&read),bool(cs&write),cs<=defs,iv,ik,v,k,kept))
                    free=p.mask(loc[2])&~ik
                    stats["full_free_preserved"]+=bool(free and kept==free)
                    stats["locations_with_known_output"]+=bool(k)
                    stats["read_before_write"]+=bool(cs&read)
                    stats["may_write"]+=bool(cs&write)
    return rows,refused,stats

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes()
    if len(code)!=0xdf65 or hashlib.sha256(code).hexdigest()!=SHA:raise ValueError("baseline")
    g=p.load(o.pcode,code);rows,refused,stats=contracts(code,g)
    o.out.mkdir(mode=0o700,exist_ok=False)
    with (o.out/"contracts.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["entry","bank","dps","location","width","may_read_before_write","may_write","definitely_written","entry_value","entry_mask","exit_value","exit_mask","preserved_free_mask"])
        for t,b,d,n,width,rd,wr,df,iv,ik,v,k,keep in rows:
            w.writerow([f"{t:04X}",b,d,n,width,int(rd),int(wr),int(df),*[f"{x:0{width*2}X}" for x in (iv,ik,v,k,keep)]])
    with (o.out/"refused.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["entry","bank","dps","reason"])
        for t,b,d,r in refused:w.writerow([f"{t:04X}",b,d,r])
    stats.update({"entries":len({r[0] for r in rows}),"rows":len(rows),"refused_contexts":len(refused)})
    summary={"counts":dict(stats),"scope":"conditional flat W2 leaf model, entry PSW bank/DPS fixed, SP=A2 with intact frame; possible read-before-write is not C parameter, preserved free bits not observed hardware ABI"}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("ABI_CONTRACT_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
