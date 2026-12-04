#!/usr/bin/env python3
"""Conditional disjunctive contexts layered on the strict raw P-code analyzer.
Assumption: selector is 0 or 1 at each instruction boundary. Enumerate both
selectors and all four PSW register banks, never assume bank0. This is NOT a
claim that invalid selector states cannot occur on silicon or recover later.
"""
import argparse
from collections import Counter, defaultdict, deque
import csv
import json
from pathlib import Path
import pcode_flow as p

def refine(s,reg,mask,value,code):
    old,k=p.read(s,reg,code)
    if (old^value)&k&mask:return None
    t=s.copy();p.write(t,reg,((old&~mask)|(value&mask),k|mask));return t

def split(s,regs,code):
    for dps in (0,1):
        a=refine(s,regs["JM_DPSEL"],255,dps,code)
        if a is None:continue
        for bank in range(4):
            b=refine(a,regs["PSW"],24,bank*8,code)
            if b is not None:yield (dps,bank),b

def analyze(code,g,seed=None):
    spaces,regs,roots,ops,edges,issues=g
    states={};todo=deque();queued=set();updates=0;dropped=set()
    def push(pc,s):
        if pc not in ops:return
        have=False
        for ctx,t in split(s,regs,code):
            have=True;key=(pc,*ctx)
            new=p.join(states.get(key),t)
            if key not in states or new!=states[key]:
                states[key]=new
                if key not in queued:todo.append(key);queued.add(key)
        if not have:dropped.add(pc)
    for pc in sorted(roots):push(pc,(seed or {}).get(pc,{}))
    while todo:
        key=todo.popleft();queued.remove(key);updates+=1
        if updates>max(8000,len(ops)*8*128):raise ValueError("context convergence budget")
        pc,dps,bank=key
        after,_,_=p.execute(ops[pc],states[key],spaces,code)
        for t,k in edges[pc]:push(t,{} if k=="barrier" else after)
    return states,updates,dropped

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();g=p.load(o.pcode,code);spaces,regs,roots,ops,edges,issues=g
    states,it,dropped=analyze(code,g)
    o.out.mkdir(mode=0o700,exist_ok=False)
    accesses=Counter();calls=Counter();opaque=Counter()
    # Group raw P-code memory operations by their original instruction and
    # address space. The alternate DPTR paths belong to one logical site.
    sites={};call_sites={};ctx_at=defaultdict(set)
    with (o.out/"memory-contexts.tsv").open("w") as mf,(o.out/"call-contexts.tsv").open("w") as cf:
        m=csv.writer(mf,delimiter="\t",lineterminator="\n");c=csv.writer(cf,delimiter="\t",lineterminator="\n")
        m.writerow(["pc","dps_entry","bank_entry","pcode_index","operation","space","width","value","known_mask"])
        c.writerow(["caller","target","dps_entry","bank_entry","A","PSW","DPS","selected_DPTR"]+["R"+str(i) for i in range(8)]+["DPTR0","DPTR1"])
        for (pc,dps,bank),s in sorted(states.items()):
            ctx_at[pc].add((dps,bank))
            after,access,unknown=p.execute(ops[pc],s,spaces,code,True)
            for x in unknown:opaque[x]+=1
            for (i,op,sp,w),v in sorted(access.items()):
                n=ops[pc][i][2][1][2]
                m.writerow([f"{pc:04X}",dps,bank,i,op,sp,w,f"{v[0]:X}",f"{v[1]:X}"])
                accesses[sp+("_constant" if v[1]==p.mask(n) else "_unknown")]+=1
                key=(pc,op,sp,w,n);contexts=sites.setdefault(key,{})
                contexts[(dps,bank)]=p.joinv(contexts.get((dps,bank),v),v)
            for t,k in edges[pc]:
                if k!="call":continue
                ctx=p.context(s,regs,code) # BEFORE stack writes, not callee state
                primary=p.fmt(p.read(s,regs["DPTR"],code),2)
                secondary=p.fmt(p.read(s,regs["JM_DPTR1"],code),2)
                c.writerow([f"{pc:04X}",f"{t:04X}",dps,bank]+ctx[1:]+[primary,secondary])
                calls["contexts"]+=1
                calls["known_selected_dptr_contexts"]+="/" not in ctx[4]
                known=sum("/" not in v for v in ctx[5:])
                calls["contexts_with_known_rn"]+=known>0
                cs=call_sites.setdefault((pc,t),[])
                cs.append((dps,bank,ctx,known,primary,secondary))
    groups=Counter()
    with (o.out/"memory-sites.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["pc","operation","space","width","contexts_with_access","contexts_at_pc","status","addresses"])
        for (pc,op,sp,width,n),contexts in sorted(sites.items()):
            vals={v[0] for v in contexts.values() if v[1]==p.mask(n)}
            full=len(contexts)==len(ctx_at[pc]) and all(v[1]==p.mask(n) for v in contexts.values())
            status=("same" if len(vals)==1 else "multiple") if full else "partial" if vals else "unknown"
            w.writerow([f"{pc:04X}",op,sp,width,len(contexts),len(ctx_at[pc]),status,",".join(f"{v:04X}" for v in sorted(vals))])
            groups[sp+"_"+status]+=1
    helpers=Counter()
    for (pc,t),rows in call_sites.items():
        calls["sites"]+=1
        calls["sites_with_any_known_rn"]+=any(x[3]>0 for x in rows)
        calls["sites_with_any_known_selected_dptr"]+=any("/" not in x[2][4] for x in rows)
        if t in (0x59f7,0x5a10,0xab00,0xab1c):
            helpers["sites"]+=1
            helpers["sites_with_any_known_rn"]+=any(x[3]>0 for x in rows)
            # Phase15 5A10 reads the primary DPL/DPH as offset, not the
            # selected pointer. Values are pre-call, not proof of callee state.
            required=(1,2,3) if t in (0x59f7,0x5a10) else (3,4,5,6,7)
            def args(row):
                ctx=row[2]
                return tuple(ctx[5+i] for i in required)+((row[4],ctx[1]) if t==0x5a10 else ())
            def complete(row):return all("/" not in v for v in args(row))
            helpers["sites_with_any_complete_args"]+=any(map(complete,rows))
            helpers["sites_with_all_complete_args"]+=all(map(complete,rows))
            dps0=[r for r in rows if r[0]==0]
            helpers["sites_with_dps0_context"]+=bool(dps0)
            helpers["sites_with_all_complete_args_dps0"]+=bool(dps0) and all(map(complete,dps0))
            helpers["sites_with_same_complete_args_dps0"]+=bool(dps0) and all(map(complete,dps0)) and len({args(r) for r in dps0})==1
    summary={"instructions":len(ops),"instruction_contexts":len(states),"instructions_analyzed":len(ctx_at),
             "iterations":it,"known_invalid_selector_destinations_excluded":len(dropped),
             "raw_access_contexts":dict(accesses),"logical_memory_sites":dict(groups),"calls":dict(calls),"helpers":dict(helpers),
             "opaque_contexts":dict(opaque),
             "scope":"conditional on DPS in {0,1} at instruction boundaries; all PSW banks; candidate CFG, no return summaries or physical mapping. Address sets not global proofs."}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("CONTEXT_FLOW_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
