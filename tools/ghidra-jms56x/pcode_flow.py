#!/usr/bin/env python3
"""Conditional constant/known-bit analysis of Ghidra raw P-code CFG.
Only normal explicit edges; no physical map, IRQ timing or unknown caller ABI.
Unknown external/SFR reads, unknown call returns, opaque ops are conservative.
"""
import argparse
from collections import defaultdict,deque,Counter
import csv
import hashlib
import json
from pathlib import Path

def mask(n):return (1<<(8*n))-1
def val(n,x):return (x&mask(n),mask(n))
TOP=(0,0)
def joinv(a,b):
    k=a[1]&b[1]&~(a[0]^b[0]);return (a[0]&k,k)
def join(a,b):
    if a is None:return b.copy()
    return {k:v for k in a.keys()&b.keys() if (v:=joinv(a[k],b[k]))[1]}
def vn(s):
    if s=="-":return None
    a,b,c=s.split(":");return a,int(b,16),int(c)
def exact(v,n):return v[0] if v[1]==mask(n) else None
def read(s,v,code):
    sp,p,n=v
    if sp=="const":return val(n,p)
    if sp=="CODE" and 0<=p<=len(code)-n:return val(n,int.from_bytes(code[p:p+n],"big"))
    x=k=0
    for i in range(n):
        a,b=s.get((sp,p+i),TOP);x=(x<<8)|a;k=(k<<8)|b
    return x,k
def write(s,v,x):
    sp,p,n=v
    if sp not in ("register","unique","INTMEM"):return
    for i in range(n):
        shift=8*(n-1-i);k=(x[1]>>shift)&255;a=(x[0]>>shift)&k
        if k:s[(sp,p+i)]=(a,k)
        else:s.pop((sp,p+i),None)
def clear_space(s,sp):
    for k in list(s):
        if k[0]==sp:s.pop(k)
def sext(x,n):return x-(1<<(8*n)) if x&(1<<(8*n-1)) else x

def alu(op,vs,ns,n):
    x,k=vs[0];y,l=vs[1] if len(vs)>1 else TOP
    m=mask(n)
    if op=="COPY":return x&m,k&m
    if op=="INT_AND":
        z=(k&~x)|(l&~y);o=k&x&l&y;return o&m,(z|o)&m
    if op=="INT_OR":
        o=(k&x)|(l&y);z=k&~x&l&~y;return o&m,(z|o)&m
    if op=="INT_XOR":return (x^y)&k&l&m,k&l&m
    if op=="INT_NEGATE":return ~x&k&m,k&m
    if op=="INT_ZEXT":return x&m,(k|(m^mask(ns[0])))&m
    if op=="INT_SEXT":
        if k&(1<<(8*ns[0]-1)):
            ext=m^mask(ns[0]);return (x|ext if x&(1<<(8*ns[0]-1)) else x)&m,(k|ext)&m
        return x&m,k&m
    if op=="PIECE":return ((x<<(8*ns[1]))|y)&m,((k<<(8*ns[1]))|l)&m
    if op=="SUBPIECE" and exact(vs[1],ns[1]) is not None:
        return (x>>(8*y))&m,(k>>(8*y))&m
    if op in ("INT_LEFT","INT_RIGHT","INT_SRIGHT") and exact(vs[1],ns[1]) is not None:
        if y>=8*n:
            if op!="INT_SRIGHT":return val(n,0)
            return val(n,m if x&(1<<(8*n-1)) else 0) if k&(1<<(8*n-1)) else TOP
        if op=="INT_LEFT":return (x<<y)&m,((k<<y)|((1<<y)-1))&m
        high=m^ (m>>y)
        if op=="INT_RIGHT":return (x>>y)&m,((k>>y)|high)&m
        if k&(1<<(8*n-1)):return ((x>>y)|(high if x&(1<<(8*n-1)) else 0))&m,((k>>y)|high)&m
        return (x>>y)&m,(k>>y)&m
    if op in ("INT_EQUAL","INT_NOTEQUAL") and (x^y)&k&l:
        return val(n,int(op=="INT_NOTEQUAL"))
    if any(exact(v,w) is None for v,w in zip(vs,ns)):return TOP
    sx=sext(x,ns[0]);sy=sext(y,ns[1]) if len(ns)>1 else 0
    if op in ("INT_DIV","INT_REM","INT_SDIV","INT_SREM") and y==0:return TOP
    table={
      "INT_ADD":lambda:x+y,"INT_SUB":lambda:x-y,"INT_MULT":lambda:x*y,
      "INT_DIV":lambda:x//y,"INT_REM":lambda:x%y,"INT_2COMP":lambda:-x,
      "INT_EQUAL":lambda:int(x==y),"INT_NOTEQUAL":lambda:int(x!=y),
      "INT_LESS":lambda:int(x<y),"INT_LESSEQUAL":lambda:int(x<=y),
      "INT_SLESS":lambda:int(sx<sy),"INT_SLESSEQUAL":lambda:int(sx<=sy),
      "INT_CARRY":lambda:int(x+y>mask(ns[0])),
      "INT_SCARRY":lambda:int(not -(1<<(8*ns[0]-1))<=sx+sy<(1<<(8*ns[0]-1))),
      "INT_SBORROW":lambda:int(not -(1<<(8*ns[0]-1))<=sx-sy<(1<<(8*ns[0]-1))),
      "BOOL_NEGATE":lambda:int(not x),"BOOL_AND":lambda:int(bool(x) and bool(y)),
      "BOOL_OR":lambda:int(bool(x) or bool(y)),"BOOL_XOR":lambda:int(bool(x)!=bool(y)),
      "POPCOUNT":lambda:x.bit_count(),"LZCOUNT":lambda:8*ns[0]-x.bit_length(),
    }
    return val(n,table[op]()) if op in table else TOP

def execute(ops,initial,spaces,code,observe=False):
    """Micro-CFG inside a single instruction; relative P-code branches are signed.
    Distinct external exits are joined; graph edges never pruned here.
    """
    initial={k:v for k,v in initial.items() if k[0]!="unique"}
    todo=deque([0]);states={0:initial};out=None;access={};opaque=set();iterations=0
    def push(i,s):
        nonlocal out
        if i==len(ops):
            out=join(out,s);return
        if not 0<=i<len(ops):raise ValueError("invalid microbranch")
        new=join(states.get(i),s)
        if i not in states or new!=states[i]:states[i]=new;todo.append(i)
    while todo:
        i=todo.popleft();iterations+=1
        if iterations>max(128,32*len(ops)):return {},{},{"micro-budget"}
        if i==len(ops):out=join(out,states[i]);continue
        op,d,ins=ops[i];s=states[i].copy()
        vs=[read(s,v,code) for v in ins];ns=[v[2] for v in ins]
        if op in ("BRANCH","CBRANCH"):
            c=exact(vs[1],ns[1]) if op=="CBRANCH" else 1
            if c is None or c!=0:
                if ins[0][0]=="const":push(i+sext(ins[0][1],ins[0][2]),s)
                else:out=join(out,s)
            if op=="CBRANCH" and (c is None or c==0):push(i+1,s)
            continue
        if op in ("CALL","CALLIND","BRANCHIND","RETURN"):
            out=join(out,s);continue
        if op in ("LOAD","STORE"):
            sp=spaces.get(ins[0][1]) if ins[0][0]=="const" else None
            ptr=exact(vs[1],ns[1]);width=d[2] if op=="LOAD" else ins[2][2]
            if observe:
                key=(i,op,sp or "unknown",width)
                access[key]=joinv(access.get(key,vs[1]),vs[1])
            if sp is None or sp not in ("INTMEM","EXTMEM","CODE","SFR","BITS"):
                s.clear();opaque.add(op+"-unknown-space")
            elif op=="LOAD":
                v=read(s,(sp,ptr,width),code) if ptr is not None and sp in ("INTMEM","CODE") else TOP
                write(s,d,v)
            elif sp=="INTMEM":
                if ptr is None:clear_space(s,sp)
                else:write(s,(sp,ptr,width),vs[2])
            elif sp=="CODE":
                s.clear();opaque.add("CODE-write")
        elif op=="CALLOTHER":
            # Never assume a userop preserves state or has a normal return.
            s.clear();opaque.add("CALLOTHER")
        elif d is not None:
            write(s,d,alu(op,vs,ns,d[2]) if vs else TOP)
        else:
            s.clear();opaque.add(op)
        push(i+1,s)
    return {k:v for k,v in (out or {}).items() if k[0]!="unique"},access,opaque

def load(path,code):
    spaces={};regs={};roots=set();ops={};edges=defaultdict(list);lengths={};issues=[]
    with path.open() as f:
        h=f.readline().rstrip("\n").split("\t")
        if h!=["H",hashlib.sha256(code).hexdigest(),str(len(code))]:raise ValueError("CODE identity mismatch")
        for line in f:
            a=line.rstrip("\n").split("\t");k=a[0]
            if k=="S":spaces[int(a[1])]=a[2]
            elif k=="R":regs[a[1]]=vn(a[2])
            elif k=="T":roots.add(int(a[1]))
            elif k=="I":
                p=int(a[1]);n=int(a[2])
                if p in ops or n<1 or p<0 or p+n>len(code):raise ValueError("bad instruction")
                ops[p]=[];lengths[p]=n
            elif k=="P":
                p=int(a[1])
                if int(a[2])!=len(ops[p]):raise ValueError("bad pcode order")
                ops[p].append((a[3],vn(a[4]),[vn(x) for x in a[5:]]))
            elif k=="E":
                if a[3] not in ("call","fall","branch","barrier"):raise ValueError("edge kind")
                edges[int(a[1])].append((int(a[2]),a[3]))
            elif k=="X":issues.append((int(a[1]),a[2]))
            else:raise ValueError("unknown row "+k)
    last=0
    for p,n in sorted(lengths.items()):
        if p<last:raise ValueError("overlapping instruction ranges")
        last=p+n
    return spaces,regs,roots,ops,edges,issues

def analyze(code,graph,seed=None):
    spaces,regs,roots,ops,edges,issues=graph
    states={p:{} for p in roots if p in ops}
    if seed is not None:
        for p,s in seed.items():states[p]=s.copy()
    todo=deque(sorted(states));queued=set(todo);iterations=0
    while todo:
        p=todo.popleft();queued.remove(p);iterations+=1
        if iterations>max(1000,len(ops)*128):raise ValueError("global convergence budget")
        after,_,_=execute(ops[p],states[p],spaces,code)
        for t,k in edges[p]:
            if t not in ops:continue
            incoming={} if k=="barrier" else after
            new=join(states.get(t),incoming)
            if t not in states or new!=states[t]:
                states[t]=new
                if t not in queued:todo.append(t);queued.add(t)
    return states,iterations

def fmt(v,n):
    return f"{v[0]:0{2*n}X}" if v[1]==mask(n) else f"{v[0]:0{2*n}X}/{v[1]:0{2*n}X}"
def context(s,regs,code):
    values={k:read(s,v,code) for k,v in regs.items()}
    psw=values["PSW"]
    bank=(psw[0]&24)//8 if psw[1]&24==24 else None
    r=[read(s,("INTMEM",8*bank+i,1),code) if bank is not None else TOP for i in range(8)]
    selector=exact(values["JM_DPSEL"],1)
    dp=values["DPTR"] if selector==0 else values["JM_DPTR1"] if selector==1 else TOP
    return [str(bank) if bank is not None else "?",fmt(values["ACC"],1),fmt(values["PSW"],1),fmt(values["JM_DPSEL"],1),fmt(dp,2)]+[fmt(v,1) for v in r]

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();g=load(o.pcode,code);spaces,regs,roots,ops,edges,issues=g
    states,it=analyze(code,g)
    o.out.mkdir(mode=0o700,exist_ok=False)
    counts=Counter();calls=Counter();opaque=Counter()
    with (o.out/"memory.tsv").open("w") as mf,(o.out/"calls.tsv").open("w") as cf:
        m=csv.writer(mf,delimiter="\t",lineterminator="\n");c=csv.writer(cf,delimiter="\t",lineterminator="\n")
        m.writerow(["pc","pcode_index","operation","space","width","value","known_mask"])
        c.writerow(["caller","target","bank","A","PSW","DPS","selected_DPTR"]+["R"+str(i) for i in range(8)])
        for p,s in sorted(states.items()):
            after,access,unknown=execute(ops[p],s,spaces,code,True)
            for x in unknown:opaque[x]+=1
            for (i,op,sp,w),v in sorted(access.items()):
                # address width from pointer varnode
                n=ops[p][i][2][1][2]
                m.writerow([f"{p:04X}",i,op,sp,w,f"{v[0]:X}",f"{v[1]:X}"])
                counts[sp+("_constant" if v[1]==mask(n) else "_unknown")]+=1
            for t,k in edges[p]:
                if k!="call":continue
                ctx=context(after,regs,code);c.writerow([f"{p:04X}",f"{t:04X}"]+ctx)
                calls["sites"]+=1
                calls["known_bank"]+=ctx[0]!="?"
                calls["known_selected_dptr"]+="/" not in ctx[4]
                if t in (0x59f7,0x5a10,0xab00,0xab1c):
                    calls["helper_sites"]+=1;calls["helper_known_bank"]+=ctx[0]!="?"
    summary={"instructions":len(ops),"analyzed":len(states),"roots":len(roots),"iterations":it,
             "candidate_edges":sum(map(len,edges.values())),"missing_edge_targets":sum(t not in ops for es in edges.values() for t,k in es),
             "graph_issues":dict(Counter(k for p,k in issues)),"accesses":dict(counts),"calls":dict(calls),"opaque_sites":dict(opaque),
             "scope":"conditional candidate CFG; no complete indirect flow, caller return summaries, physical mapping or hardware proof"}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("FLOW_ANALYSIS_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
