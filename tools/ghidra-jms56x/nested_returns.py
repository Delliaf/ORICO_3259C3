#!/usr/bin/env python3
"""Nested bounded normal-return summaries, layered on tested leaf flow.
No recursion, loops, external writes, unmodeled output or special dispatch.
"""
import argparse
import json
from pathlib import Path
import pcode_flow as p
import leaf_returns as l

MAX_EXPANDED=240
MAX_DEPTH=4
class Nested(l.Leaves):
    def __init__(self,code,g):
        self.code=code;self.g=g
        self.spaces,self.regs,self.roots,self.ops,self.edges,issues=g
        self.issues={pc for pc,k in issues};self.bodies={};self.rejected={};self.pending=set()
        self.targets=sorted({t for es in self.edges.values() for t,k in es if k=="call"})
        for t in self.targets:
            try:self.ensure(t)
            except ValueError:pass
    def ensure(self,entry):
        if entry in self.pending:raise ValueError("recursive-call")
        if entry in self.bodies:return self.bodies[entry]
        if entry in self.rejected:raise ValueError(self.rejected[entry])
        self.pending.add(entry)
        try:
            self.bodies[entry]=self.scan(entry)
            return self.bodies[entry]
        except ValueError as e:
            self.rejected[entry]=str(e);raise
        finally:self.pending.remove(entry)
    def ordinary(self,pc):
        edges=self.edges.get(pc,[])
        calls=[t for t,k in edges if k=="call"];falls=[t for t,k in edges if k=="barrier"]
        op=self.code[pc];size=3 if op==0x12 else 2 if op&0x1f==0x11 else 0
        if size and len(edges)==2 and len(calls)==len(falls)==1 and falls[0]==pc+size:
            return calls[0],falls[0]
        return None
    def scan(self,entry):
        order=[];done=set();active=set();written=set();iram=False;returns=0;expanded=0;depth=1;nested=0
        def walk(pc):
            nonlocal iram,returns,expanded,depth,nested
            if pc in active:raise ValueError("cycle")
            if pc in done:return
            if pc not in self.ops or pc in self.issues:raise ValueError("missing-or-unresolved")
            if len(done)+len(active)>=l.LIMIT:raise ValueError("size-limit")
            active.add(pc);expanded+=1
            ins=self.ops[pc];edges=self.edges.get(pc,[]);ret=self.code[pc]==0x22
            call=self.ordinary(pc)
            if ret:
                if edges or not ins or ins[-1][0]!="RETURN":raise ValueError("return-shape")
                returns+=1
            elif call:
                child=self.ensure(call[0]);expanded+=child["expanded"];depth=max(depth,1+child["depth"])
                nested+=1;iram=True;written.update(child["register_writes"])
                if sum(name=="CALL" for name,d,args in ins)!=1 or ins[-1][0]!="CALL" or ins[-1][2][0][0]!="CODE" or ins[-1][2][0][1]!=call[0]:
                    raise ValueError("call-pcode-shape")
            elif not edges or any(k not in ("fall","branch") for t,k in edges):
                raise ValueError("special-exit")
            if expanded>MAX_EXPANDED or depth>MAX_DEPTH:raise ValueError("expanded-budget")
            for name,d,args in ins:
                if name not in l.SUPPORTED and not (call and name=="CALL"):raise ValueError("unsupported-pcode")
                if name=="RETURN" and not ret:raise ValueError("nonordinary-return")
                if d is not None:
                    if d[0] not in ("register","unique","INTMEM"):raise ValueError("unmodeled-output")
                    if not ret and not call and l.overlaps(d,self.regs["SP"]):raise ValueError("stack-pointer-write")
                    if d[0]=="INTMEM":iram=True
                    if d[0]=="register":written.update(range(d[1],d[1]+d[2]))
                if name=="STORE":
                    if l.space(args,self.spaces)!="INTMEM":raise ValueError("external-store")
                    if ret:raise ValueError("return-store")
                    iram=True
                if name=="LOAD" and l.space(args,self.spaces) not in ("INTMEM","CODE","EXTMEM","SFR","BITS"):raise ValueError("unknown-load-space")
            if call:walk(call[1])
            else:
                for t,k in edges:walk(t)
            active.remove(pc);done.add(pc);order.append(pc)
        walk(entry)
        if not returns:raise ValueError("no-return")
        return {"order":tuple(reversed(order)),"returns":returns,"register_writes":written,"iram_writes":iram,
                "expanded":expanded,"depth":depth,"nested":nested}
    def transfer(self,entry,initial,caller_sp=None,return_pc=None):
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
            call=self.ordinary(pc)
            if call:
                after=self.continuation(pc,s,after)
                if after is None:return None
                states[call[1]]=p.join(states.get(call[1]),after)
            elif self.code[pc]==0x22:out=p.join(out,after)
            else:
                for t,k in self.edges[pc]:states[t]=p.join(states.get(t),after)
        return out

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();g=p.load(o.pcode,code);leaves=Nested(code,g)
    states,iterations=l.analyze(code,g,leaves)
    o.out.mkdir(mode=0o700,exist_ok=False)
    summary=l.report(code,g,leaves,states,o.out)
    summary.update({"nested_targets":sum(b["nested"]>0 for b in leaves.bodies.values()),"max_depth":max((b["depth"] for b in leaves.bodies.values()),default=0),
                    "max_expanded":max((b["expanded"] for b in leaves.bodies.values()),default=0),"contexts":len(states),"iterations":iterations,
                    "scope":"conditional normal return, bounded acyclic direct calls, DPS0/1; no physical bus or universal ABI"})
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("NESTED_RETURN_FLOW_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
