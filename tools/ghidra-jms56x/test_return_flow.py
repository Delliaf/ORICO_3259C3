#!/usr/bin/env python3
"""Real Ghidra-export regression for nested return summaries and refusal cases."""
import argparse
from pathlib import Path
import pcode_flow as p
import leaf_returns as l
from nested_returns import Nested

def fixture():
    b=bytearray(0xc4)
    head=bytes.fromhex("75 81 a0 75 d0 00 75 86 00 90 12 34 74 42")
    calls=b"".join(bytes([0x12,0,t]) for t in (0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0))
    b[:len(head+calls)+1]=head+calls+b"\x22"
    for pc,h in {
        0x30:"04 12 00 38 22",0x38:"04 22",
        0x40:"12 00 40 22",0x50:"80 fe",0x60:"f0 22",
        0x70:"75 81 01 22",0x80:"73",0x90:"75 86 02 90 45 67 22",
        0xa0:"78 a1 76 ff 22",0xb0:"60 03 74 11 22 74 22 22",
        0xc0:"75 98 50 22"
    }.items():
        x=bytes.fromhex(h);b[pc:pc+len(x)]=x
    return bytes(b)

def verify(code,graph):
    count=0
    def check(v,msg):
        nonlocal count
        if not v:raise AssertionError(msg)
        count+=1
    leaves=l.Leaves(code,graph);nested=Nested(code,graph)
    check(0x38 in leaves.bodies,"leaf accepted")
    check(0x30 not in leaves.bodies,"leaf refuses nested")
    check(nested.bodies[0x30]["depth"]==2,"nested depth")
    check(nested.bodies[0x30]["nested"]==1,"one child")
    for pc in (0x40,0x50,0x60,0x70,0x80,0xc0):
        check(pc not in nested.bodies,f"must reject {pc:04x}")
    check(nested.rejected[0x40]=="recursive-call","recursion")
    check(nested.rejected[0x50]=="cycle","loop")
    check(nested.rejected[0x60]=="external-store","external store")
    check(nested.rejected[0x70]=="stack-pointer-write","stack pointer")
    check(nested.rejected[0xc0]=="unmodeled-output","unmodeled SFR write")
    regs=graph[1];s={}
    for n,v in {"ACC":0x42,"SP":0xa0,"PSW":0,"DPTR":0x1234,"JM_DPTR1":0x7654,"JM_DPSEL":0,"B":0x73}.items():
        p.write(s,regs[n],p.val(regs[n][2],v))
    def call(pc,state=s):
        post,_,opaque=p.execute(graph[3][pc],state,graph[0],code)
        check(not opaque,"normal CALL must be modeled")
        return nested.continuation(pc,state,post)
    out=call(14)
    check(out is not None,"nested return")
    for n,v in {"ACC":0x44,"SP":0xa0,"DPTR":0x1234,"JM_DPTR1":0x7654,"JM_DPSEL":0,"B":0x73}.items():
        check(p.exact(p.read(out,regs[n],code),regs[n][2])==v,"return "+n)
    for a,v in {0xa1:17,0xa2:0,0xa3:0x34,0xa4:0}.items():
        check(p.read(out,("INTMEM",a,1),code)==p.val(1,v),"stack frame residue")
    check(0x90 in nested.bodies,"opaque body structurally eligible")
    check(call(32) is None,"invalid selector fallback")
    check(0xa0 in nested.bodies,"frame writer structurally eligible")
    check(call(35) is None,"known overwritten return frame fallback")
    out=call(38)
    check(out is not None,"two return paths")
    check(p.read(out,regs["ACC"],code)==(0,0xcc),"join alternative returns")
    states,_=l.analyze(code,graph,nested)
    check(p.read(states[(17,0,0)],regs["ACC"],code)==p.val(1,0x44),"propagation through actual call")
    states,_=l.analyze(code,graph,leaves)
    check(p.read(states[(17,0,0)],regs["ACC"],code)==p.TOP,"old leaf barrier")
    print("RETURN_FLOW_REGRESSION_PASS checks="+str(count))

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("--export",type=Path)
    o=a.parse_args()
    if o.export:
        code=o.code.read_bytes()
        if code!=fixture():raise ValueError("fixture identity")
        verify(code,p.load(o.export,code))
    else:
        with o.code.open("xb") as f:f.write(fixture())
if __name__=="__main__":main()
