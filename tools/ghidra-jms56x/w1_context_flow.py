#!/usr/bin/env python3
"""W1 single-DPTR, PSW-bank-sensitive P-code analysis.
Logical origin-0 candidate code only; no physical bank/ROM/page assumptions.
"""
import argparse
from collections import Counter,defaultdict,deque
import csv
import json
from pathlib import Path
import pcode_flow as p
from leaf_returns import Leaves
from nested_returns import Nested
from w1_flow_plan import CODE
import hashlib

def split(s,reg,code):
    old,k=p.read(s,reg,code)
    for bank in range(4):
        value=bank*8
        if (old^value)&k&24:continue
        t=s.copy();p.write(t,reg,((old&~24)|value,k|24))
        yield bank,t

def analyze(code,g,model=None):
    spaces,regs,roots,ops,edges,issues=g
    states={};todo=deque();queued=set();updates=0
    def push(pc,s):
        if pc not in ops:return
        for bank,t in split(s,regs["PSW"],code):
            key=(pc,bank);new=p.join(states.get(key),t)
            if key not in states or new!=states[key]:
                states[key]=new
                if key not in queued:todo.append(key);queued.add(key)
    for pc in sorted(roots):push(pc,{})
    while todo:
        key=todo.popleft();queued.remove(key);updates+=1
        if updates>max(8000,len(ops)*4*128):raise ValueError("convergence budget")
        pc,bank=key;s=states[key]
        after,_,opaque=p.execute(ops[pc],s,spaces,code)
        cont=model.continuation(pc,s,after) if model and not opaque and model.callsite(pc) else None
        for t,k in edges[pc]:push(t,(cont if cont is not None else {}) if k=="barrier" else after)
    return states,updates

def report(code,g,states,out,model=None):
    spaces,regs,roots,ops,edges,issues=g
    contexts=defaultdict(set);sites={};calls=defaultdict(list);opaque=Counter();ret_sites=set();ret_contexts=0
    with (out/"calls.tsv").open("w") as f,(out/"raw-memory.tsv").open("w") as m:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");mw=csv.writer(m,delimiter="\t",lineterminator="\n")
        w.writerow(["caller","target","bank","A","PSW","SP","DPTR"]+["R"+str(i) for i in range(8)])
        mw.writerow(["pc","bank","pcode_index","operation","space","width","value","known_mask"])
        for (pc,bank),s in sorted(states.items()):
            contexts[pc].add(bank)
            after,access,unknown=p.execute(ops[pc],s,spaces,code,True)
            opaque.update(unknown)
            if model and model.callsite(pc) and not unknown and model.continuation(pc,s,after) is not None:
                ret_sites.add(pc);ret_contexts+=1
            for (i,op,sp,width),v in sorted(access.items()):
                n=ops[pc][i][2][1][2]
                mw.writerow([f"{pc:04X}",bank,i,op,sp,width,f"{v[0]:X}",f"{v[1]:X}"])
                key=(pc,op,sp,width,n);rows=sites.setdefault(key,{})
                rows[bank]=p.joinv(rows.get(bank,v),v)
            for t,k in edges[pc]:
                if k!="call":continue
                values=[p.fmt(p.read(s,regs[n],code),regs[n][2]) for n in ("ACC","PSW","SP","DPTR")]
                rn=[p.fmt(p.read(s,("INTMEM",bank*8+i,1),code),1) for i in range(8)]
                w.writerow([f"{pc:04X}",f"{t:04X}",bank]+values+rn)
                calls[(pc,t)].append((values,rn))
    groups=Counter()
    with (out/"memory-sites.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["pc","operation","space","width","contexts_with_access","contexts_at_pc","status","addresses"])
        for (pc,op,sp,width,n),rows in sorted(sites.items()):
            vals={v[0] for v in rows.values() if v[1]==p.mask(n)}
            full=len(rows)==len(contexts[pc]) and all(v[1]==p.mask(n) for v in rows.values())
            status=("same" if len(vals)==1 else "multiple") if full else "partial" if vals else "unknown"
            w.writerow([f"{pc:04X}",op,sp,width,len(rows),len(contexts[pc]),status,",".join(f"{v:04X}" for v in sorted(vals))])
            groups[sp+"_"+status]+=1
    summary={"instructions":len(ops),"instruction_contexts":len(states),"instructions_analyzed":len(contexts),
             "roots":len(roots),"candidate_edges":sum(map(len,edges.values())),"issues":dict(Counter(k for pc,k in issues)),
             "missing_targets":sum(t not in ops for es in edges.values() for t,k in es),
             "memory_sites":dict(groups),"opaque_contexts":dict(opaque),
             "call_sites":len(calls),"calls_with_any_known_Rn":sum(any(any("/" not in v for v in rn) for _,rn in rs) for rs in calls.values()),
             "calls_with_any_known_DPTR":sum(any("/" not in v[3] for v,_ in rs) for rs in calls.values()),
             "call_targets":len({t for es in edges.values() for t,k in es if k=="call"}),
             "scope":"logical W1 candidate graph, all four PSW banks; no physical mapping, paged MOVX or ROM proof"}
    if model:
        summary.update({"bounded_targets":len(model.bodies),"return_sites":len(ret_sites),"return_contexts":ret_contexts,
                        "return_rejections":dict(Counter(model.rejected.values()))})
    return summary

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path)
    a.add_argument("--bank",type=int,choices=(0,1),required=True);a.add_argument("--returns",choices=("none","leaf","nested"),default="none");o=a.parse_args()
    code=o.code.read_bytes();size,digest=CODE[o.bank]
    if len(code)!=size or hashlib.sha256(code).hexdigest()!=digest:raise ValueError("W1 identity")
    g=p.load(o.pcode,code)
    if set(g[1])!={"ACC","B","PSW","SP","DPTR"}:raise ValueError("W1 register model")
    model=Leaves(code,g) if o.returns=="leaf" else Nested(code,g) if o.returns=="nested" else None
    states,iterations=analyze(code,g,model)
    o.out.mkdir(mode=0o700,exist_ok=False)
    summary=report(code,g,states,o.out,model);summary.update({"bank":o.bank,"iterations":iterations,"return_model":o.returns})
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("W1_CONTEXT_FLOW_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
