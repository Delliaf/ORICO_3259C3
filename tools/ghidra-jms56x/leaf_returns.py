#!/usr/bin/env python3
"""Bounded, conditional normal-return transfer for original Ghidra P-code.

Only acyclic leaf regions with complete explicit exits and no non-stack
external writes. Unknown or opaque effects fail closed to the old TOP barrier.
This is not a hardware ABI, call/return reachability or IRQ proof.
"""
import argparse
from collections import Counter, defaultdict, deque
import csv
import hashlib
import json
from pathlib import Path
import pcode_flow as p
import context_flow as c

SUPPORTED={"COPY","INT_ADD","INT_SUB","INT_MULT","INT_AND","INT_OR","INT_XOR",
 "INT_NEGATE","INT_ZEXT","INT_SEXT","INT_LEFT","INT_RIGHT","INT_SRIGHT","SUBPIECE",
 "PIECE","INT_EQUAL","INT_NOTEQUAL","INT_LESS","INT_LESSEQUAL","INT_SLESS",
 "INT_SLESSEQUAL","INT_CARRY","INT_SCARRY","INT_SBORROW","INT_2COMP",
 "BOOL_NEGATE","BOOL_AND","BOOL_OR","BOOL_XOR","POPCOUNT","LZCOUNT",
 "BRANCH","CBRANCH","LOAD","STORE","CALLOTHER","RETURN"}
LIMIT=128
def overlaps(a,b):
    return a is not None and a[0]==b[0] and a[1]<b[1]+b[2] and b[1]<a[1]+a[2]
def space(ins,spaces):
    return spaces.get(ins[0][1]) if ins and ins[0][0]=="const" else None
class Leaves:
    def __init__(self,code,g):
        self.code=code;self.g=g
        self.spaces,self.regs,self.roots,self.ops,self.edges,issues=g
        self.issues={pc for pc,k in issues};self.bodies={};self.rejected={}
        self.targets=sorted({t for es in self.edges.values() for t,k in es if k=="call"})
        for t in self.targets:
            try:self.bodies[t]=self.scan(t)
            except ValueError as e:self.rejected[t]=str(e)
    def scan(self,entry):
        order=[];done=set();active=set();written=set();iram=False;returns=0
        def walk(pc):
            nonlocal iram,returns
            if pc in active:raise ValueError("cycle")
            if pc in done:return
            if pc not in self.ops or pc in self.issues:raise ValueError("missing-or-unresolved")
            if len(done)+len(active)>=LIMIT:raise ValueError("size-limit")
            active.add(pc)
            ins=self.ops[pc];edges=self.edges.get(pc,[])
            ret=self.code[pc]==0x22
            if ret:
                if edges or not ins or ins[-1][0]!="RETURN":raise ValueError("return-shape")
                returns+=1
            else:
                if not edges or any(k not in ("fall","branch") for t,k in edges):raise ValueError("call-or-special-exit")
            for name,d,args in ins:
                if name not in SUPPORTED:raise ValueError("unsupported-pcode")
                if name=="RETURN" and not ret:raise ValueError("nonordinary-return")
                if d is not None:
                    if d[0] not in ("register","unique","INTMEM"):raise ValueError("unmodeled-output")
                    if not ret and overlaps(d,self.regs["SP"]):raise ValueError("stack-pointer-write")
                    if d[0]=="INTMEM":iram=True
                    if d[0]=="register":
                        written.update(range(d[1],d[1]+d[2]))
                if name=="STORE":
                    if space(args,self.spaces)!="INTMEM":raise ValueError("external-store")
                    if ret:raise ValueError("return-store")
                    iram=True
                if name=="LOAD" and space(args,self.spaces) not in ("INTMEM","CODE","EXTMEM","SFR","BITS"):
                    raise ValueError("unknown-load-space")
            for t,k in edges:walk(t)
            active.remove(pc);done.add(pc);order.append(pc)
        walk(entry)
        if not returns:raise ValueError("no-return")
        return {"order":tuple(reversed(order)),"returns":returns,"register_writes":written,"iram_writes":iram}
    def callsite(self,pc):
        edges=self.edges.get(pc,[])
        calls=[t for t,k in edges if k=="call"];falls=[t for t,k in edges if k=="barrier"]
        op=self.code[pc]
        size=3 if op==0x12 else 2 if op&0x1f==0x11 else 0
        if size and len(edges)==2 and len(calls)==len(falls)==1 and falls[0]==pc+size and calls[0] in self.bodies:
            return calls[0],falls[0]
        return None
    def transfer(self,entry,initial,caller_sp=None,return_pc=None):
        """Join all explicit paths. Only conditional normal returns are modeled.
        If concrete SP and expected return are supplied, verify intact frame at
        every RET; otherwise unknown IRAM effects may prevent an actual return.
        """
        body=self.bodies.get(entry)
        if body is None:return None
        states={entry:initial};out=None
        for pc in body["order"]:
            if pc not in states:continue
            s=states[pc]
            if self.code[pc]==0x22 and caller_sp is not None:
                low=p.exact(p.read(s,("INTMEM",(caller_sp+1)&255,1),self.code),1)
                high=p.exact(p.read(s,("INTMEM",(caller_sp+2)&255,1),self.code),1)
                sp=p.exact(p.read(s,self.regs["SP"],self.code),1)
                if low is None or high is None or sp!=(caller_sp+2)&255 or (low|(high<<8))!=return_pc:return None
            after,_,opaque=p.execute(self.ops[pc],s,self.spaces,self.code)
            if opaque:return None
            if self.code[pc]==0x22:out=p.join(out,after)
            else:
                for t,k in self.edges[pc]:states[t]=p.join(states.get(t),after)
        return out
    def continuation(self,pc,before,after):
        site=self.callsite(pc)
        if site is None:return None
        target,ret=site
        spval=p.read(before,self.regs["SP"],self.code)
        sp=p.exact(spval,1)
        result=self.transfer(target,after,sp,ret)
        if result is None:return None
        # The body cannot write SP except its ordinary RET. Under normal
        # CALL/RET, the original SP is restored even if stack bytes were unknown.
        p.write(result,self.regs["SP"],spval)
        return result

def analyze(code,g,leaves):
    spaces,regs,roots,ops,edges,issues=g
    states={};todo=deque();queued=set();updates=0
    def push(pc,s):
        if pc not in ops:return
        for ctx,t in c.split(s,regs,code):
            key=(pc,*ctx);new=p.join(states.get(key),t)
            if key not in states or new!=states[key]:
                states[key]=new
                if key not in queued:todo.append(key);queued.add(key)
    for pc in sorted(roots):push(pc,{})
    while todo:
        key=todo.popleft();queued.remove(key);updates+=1
        if updates>max(8000,len(ops)*8*128):raise ValueError("convergence budget")
        pc,dps,bank=key;s=states[key]
        after,_,_=p.execute(ops[pc],s,spaces,code)
        cont=leaves.continuation(pc,s,after) if leaves.callsite(pc) else None
        for t,k in edges[pc]:push(t,(cont if cont is not None else {}) if k=="barrier" else after)
    return states,updates

def report(code,g,leaves,states,out):
    spaces,regs,roots,ops,edges,issues=g
    summary=Counter();sites={};contexts=defaultdict(set);calls=set();applied=set();good=set()
    with (out/"returns.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["caller","target","continuation","dps","bank","status","A","B","PSW","SP","DPTR0","DPTR1","DPS"]+["R"+str(i) for i in range(8)])
        for (pc,dps,bank),s in sorted(states.items()):
            contexts[pc].add((dps,bank))
            after,access,opaque=p.execute(ops[pc],s,spaces,code,True)
            for (i,op,sp,width),v in access.items():
                if sp!="EXTMEM":continue
                n=ops[pc][i][2][1][2];key=(pc,op,width,n)
                rows=sites.setdefault(key,{})
                rows[(dps,bank)]=p.joinv(rows.get((dps,bank),v),v)
            site=leaves.callsite(pc)
            if site is None:continue
            target,ret=site;calls.add(pc)
            result=leaves.continuation(pc,s,after)
            summary["eligible_contexts"]+=1
            if result is None:
                summary["fallback_contexts"]+=1
                w.writerow([f"{pc:04X}",f"{target:04X}",f"{ret:04X}",dps,bank,"TOP"]+["?"]*15);continue
            summary["applied_contexts"]+=1;applied.add(pc)
            values=[p.fmt(p.read(result,regs[k],code),regs[k][2]) for k in ("ACC","B","PSW","SP","DPTR","JM_DPTR1","JM_DPSEL")]
            info=p.context(result,regs,code)
            summary["known_A_returns"]+="/" not in values[0]
            summary["known_selected_DPTR_returns"]+="/" not in info[4]
            if "/" not in values[0] or "/" not in info[4] or any("/" not in v for v in info[5:]):good.add(pc)
            w.writerow([f"{pc:04X}",f"{target:04X}",f"{ret:04X}",dps,bank,"conditional"]+values+info[5:])
    groups=Counter()
    with (out/"memory-sites.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["pc","operation","space","width","contexts_with_access","contexts_at_pc","status","addresses"])
        for (pc,op,width,n),rows in sorted(sites.items()):
            vals={v[0] for v in rows.values() if v[1]==p.mask(n)}
            full=len(rows)==len(contexts[pc]) and all(v[1]==p.mask(n) for v in rows.values())
            status=("same" if len(vals)==1 else "multiple") if full else "partial" if vals else "unknown"
            w.writerow([f"{pc:04X}",op,"EXTMEM",width,len(rows),len(contexts[pc]),status,",".join(f"{v:04X}" for v in sorted(vals))])
            groups[status]+=1
    with (out/"leaf-bodies.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["entry","status","instructions","returns","may_write_registers","may_write_iram","reason"])
        for t in leaves.targets:
            if t not in leaves.bodies:w.writerow([f"{t:04X}","rejected","","","","",leaves.rejected[t]]);continue
            b=leaves.bodies[t]
            written=[k for k,v in regs.items() if any(i in b["register_writes"] for i in range(v[1],v[1]+v[2]))]
            w.writerow([f"{t:04X}","bounded",len(b["order"]),b["returns"],",".join(written),int(b["iram_writes"]),""])
    return {"call_targets":len(leaves.targets),"bounded_targets":len(leaves.bodies),"rejected":dict(Counter(leaves.rejected.values())),
            "eligible_sites":len(calls),"applied_sites":len(applied),"sites_with_known_return_values":len(good),
            "return_contexts":dict(summary),"XDATA":dict(groups)}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();g=p.load(o.pcode,code);leaves=Leaves(code,g)
    states,iterations=analyze(code,g,leaves)
    o.out.mkdir(mode=0o700,exist_ok=False)
    summary=report(code,g,leaves,states,o.out);summary.update({"contexts":len(states),"iterations":iterations,"scope":"conditional normal return, bounded acyclic leaf, valid DPS0/1, no physical bus or complete ABI proof"})
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("LEAF_RETURN_FLOW_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
