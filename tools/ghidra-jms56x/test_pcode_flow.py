#!/usr/bin/env python3
"""Independent concrete-domain and small graph regression for P-code analysis."""
import argparse
import csv
import itertools
from pathlib import Path
import pcode_flow as p
import context_flow as c

checks=0
def check(b,msg="invariant"):
    global checks
    assert b,msg
    checks+=1
def v(x):return ("const",x,1)
def reg(x,n=1):return ("register",x,n)
def tmp(x,n=1):return ("unique",x,n)
def op(name,out,*ins):return name,out,list(ins)
R={"ACC":reg(11),"B":reg(10),"PSW":reg(72),"SP":reg(64),"DPTR":reg(130,2),"JM_DPTR1":reg(132,2),"JM_DPSEL":reg(134)}
S={1:"INTMEM",2:"EXTMEM",3:"CODE",4:"SFR"}
def concretize(a):
    x,k=a
    return [i for i in range(256) if i&k==x]
def oracle(a):
    assert a
    lo=hi=a[0]
    for x in a:lo&=x;hi|=x
    k=(~(lo^hi))&255
    return lo&k,k

def concrete():
    for a in range(256):
        for b in range(256):
            for name,expected in [("INT_ADD",a+b),("INT_SUB",a-b),("INT_MULT",a*b),("INT_AND",a&b),("INT_OR",a|b),("INT_XOR",a^b),("INT_CARRY",int(a+b>255)),("INT_EQUAL",int(a==b)),("INT_LESS",int(a<b))]:
                check(p.alu(name,[p.val(1,a),p.val(1,b)],[1,1],1)==p.val(1,expected),name)
    domains=[(0,0),(0,0xf0),(0x10,0xf0),(0x55,0xff),(0xaa,0xff),(0x80,0x80),(0,0x80),(0x20,0x38),(0,0xff),(0xff,0xff)]
    for a,b in itertools.product(domains,repeat=2):
        for name,f in [("INT_AND",lambda x,y:x&y),("INT_OR",lambda x,y:x|y),("INT_XOR",lambda x,y:x^y)]:
            check(p.alu(name,[a,b],[1,1],1)==oracle([f(x,y) for x in concretize(a) for y in concretize(b)]),name)
        check(p.joinv(a,b)==oracle(concretize(a)+concretize(b)),"join")
    for a in domains:
        for i in range(10):
            for name,f in [("INT_LEFT",lambda x:(x<<i)&255),("INT_RIGHT",lambda x:x>>i),("INT_SRIGHT",lambda x:(p.sext(x,1)>>i)&255)]:
                check(p.alu(name,[a,p.val(1,i)],[1,1],1)==oracle([f(x) for x in concretize(a)]),name)
    for a in range(256):
        for n in (1,2):
            check(p.alu("INT_ZEXT",[p.val(1,a)],[1],n)==p.val(n,a),"zext")
            check(p.alu("INT_SEXT",[p.val(1,a)],[1],n)==p.val(n,p.sext(a,1)),"sext")

def micro():
    code=bytes(range(256))
    s={}
    p.write(s,R["DPTR"],p.val(2,0x1234))
    check(p.read(s,reg(130),code)==p.val(1,0x12),"big endian high")
    p.write(s,reg(131),p.val(1,0x56))
    check(p.read(s,R["DPTR"],code)==p.val(2,0x1256),"overlap")
    # Local branch skips a write if condition known; unknown joins the exits.
    seq=[op("CBRANCH",None,v(2),R["ACC"]),op("COPY",R["B"],v(0x33)),op("COPY",R["PSW"],v(8))]
    after,_,_=p.execute(seq,s,S,code)
    check(p.read(after,R["B"],code)==p.TOP,"unknown branch joins")
    p.write(s,R["ACC"],p.val(1,0));after,_,_=p.execute(seq,s,S,code)
    check(p.read(after,R["B"],code)==p.val(1,0x33),"false branch")
    p.write(s,R["ACC"],p.val(1,1));after,_,_=p.execute(seq,s,S,code)
    check(p.read(after,R["B"],code)==p.TOP,"taken branch")
    # Unknown stack writes invalidate all possible IRAM aliases.
    p.write(s,("INTMEM",3,1),p.val(1,7))
    after,_,_=p.execute([op("STORE",None,v(1),R["SP"],v(9))],s,S,code)
    check(p.read(after,("INTMEM",3,1),code)==p.TOP,"unknown IRAM alias")
    after,access,_=p.execute([op("LOAD",R["ACC"],v(3),v(0x20)),op("LOAD",R["B"],v(2),v(0x20))],s,S,code,True)
    check(p.read(after,R["ACC"],code)==p.val(1,0x20),"CODE immutable")
    check(p.read(after,R["B"],code)==p.TOP,"XDATA volatile")
    check(len(access)==2,"address-space identity")
    after,_,unknown=p.execute([op("CALLOTHER",None,v(0))],s,S,code)
    check(after=={} and unknown=={"CALLOTHER"},"opaque havoc")
    # Unique variables are instruction-local, even if offsets repeat.
    after,_,_=p.execute([op("COPY",tmp(1),v(0x55))],s,S,code)
    check(not any(k[0]=="unique" for k in after),"unique lifetime")
    # Negative relative branch: exits through merged fixed point.
    after,_,_=p.execute([op("COPY",tmp(1),v(2)),op("INT_SUB",tmp(1),tmp(1),v(1)),op("CBRANCH",None,v(255),tmp(1))],s,S,code)
    check(p.read(after,R["DPTR"],code)==p.val(2,0x1256),"relative backedge")

def graph():
    code=bytes(16)
    # Caller sets both bank and selector; calls callee, unknown continuation
    # receives TOP. Divergent branches must not choose arbitrary constants.
    ops={0:[op("COPY",R["PSW"],v(8)),op("COPY",R["JM_DPSEL"],v(1)),op("COPY",("INTMEM",11,1),v(0x42))],
         1:[],2:[],3:[op("COPY",R["ACC"],v(1))],4:[op("COPY",R["ACC"],v(2))],5:[]}
    edges={0:[(1,"fall")],1:[(2,"call"),(3,"barrier"),(4,"barrier")],2:[],3:[(5,"fall")],4:[(5,"fall")],5:[]}
    g=(S,R,{0},ops,edges,[])
    states,_=p.analyze(code,g)
    check(p.read(states[2],("INTMEM",11,1),code)==p.val(1,0x42),"callee input")
    check(states[3]=={} and states[4]=={},"unknown return barrier")
    check(p.read(states[5],R["ACC"],code)==(0,0xfc),"join disagreement")
    ctx,_,_=c.analyze(code,g)
    check((2,1,1) in ctx and len([k for k in ctx if k[0]==2])==1,"bank/selector narrowing")
    check(p.read(ctx[(2,1,1)],("INTMEM",11,1),code)==p.val(1,0x42),"context argument")
    check(len([k for k in ctx if k[0]==3])==8,"all return contexts")
    check(all(p.read(s,R["ACC"],code)==(0,0xfc) for k,s in ctx.items() if k[0]==5),"context join")
    ops[0]=[op("COPY",R["JM_DPSEL"],v(2))]
    ctx,_,excluded=c.analyze(code,g)
    check(1 in excluded and not any(k[0]==1 for k in ctx),"invalid-selector assumption explicit")

def fixture(code,export):
    raw=code.read_bytes()
    g=p.load(export,raw)
    strict,_=p.analyze(raw,g)
    check(p.context(strict[9],g[1],raw)[4]=="0000/0000","strict unknown selector")
    ctx,_,_=c.analyze(raw,g)
    for dps in (0,1):
        a=ctx[(9,dps,0)]
        info=p.context(a,g[1],raw)
        check(info[1]=="42" and info[4]=="1234","actual Ghidra call precontext")
        check(p.context(ctx[(16,dps,0)],g[1],raw)[4]=="1234","actual Ghidra call propagation")
        check(p.context(ctx[(12,dps,0)],g[1],raw)[4]=="0000/0000","actual Ghidra return barrier")
    try:p.load(export,raw+b"\x00")
    except ValueError:check(True,"identity")
    else:check(False,"identity rejection")

if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("--fixture",nargs=2,type=Path);o=a.parse_args()
    concrete();micro();graph()
    if o.fixture:fixture(*o.fixture)
    print("PCODE_FLOW_REGRESSION_PASS checks="+str(checks))
