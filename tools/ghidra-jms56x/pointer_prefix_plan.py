#!/usr/bin/env python3
"""Generate and execute bounded original W2 pointer-prefix cases in pinned native core.
No device access; explicit local contexts, not full reachability.
"""
import argparse
import ctypes as C
import hashlib
import itertools
from pathlib import Path
import subprocess
import tempfile
from native_code_provenance import CPU, Fault, READ, WRITE, CORE, CODE_SHA, need, variants

def fixtures():
    for bank,sp in itertools.product(range(4),(0x5f,0xaf)):
        ie=0x80 if sp==0xaf else 0
        for (entry,site,src,n,dst),x,d,regs in variants(0x41fd):
            yield entry,0xdf65 if site==0xdaf6 else site+3,bank,sp,ie,site==0xdaf6,x,d,regs,[(0xab2e,i) for i in range(src,src+n)],[(dst+i,src+i) for i in range(n)]
        for entry,src in ((0x0164,0x58a2),(0x02d6,0x58a6),(0x03cb,0x7dfb),(0x03d6,0x57e0),(0x03e9,0x58c8)):
            yield entry,0x03fb,bank,sp,ie,False,{}, {},{},[(0x5a0e,src)],[]
        yield 0x652e,0x6567,bank,sp,ie,False,{0x3419:2},{},{},[(0x5a0e,i) for i in range(0x58cc,0x5904)],[(0x1040+i,0x58cc+i) for i in range(56)]
        for entry,site in ((0x03e1,0x03f8),(0x40d2,0x40e0),(0x4118,0x4126),(0x4170,0x417e),(0x41dd,0x41eb)):
            for src in (0x59f7,0xabff):
                yield entry,site+3,bank,sp,ie,False,{}, {0x39:255,0x3a:src>>8,0x3b:src&255},{},[(0x5a0e,src)],[(0x35b4,-1)] if entry==0x03e1 else []
        for mode,speed,flag in ((1,0,0),(1,0,16),(0,2,0),(0,2,16),(0,0,0)):
            yield 0x00c4,0xdf65,bank,sp,ie,True,{0:speed,0x4c77:flag},{0x20:mode},{},[],None
        for entry,site in ((0x40d2,0x40e0),(0x4118,0x4126),(0x4170,0x417e),(0x41dd,0x41eb)):
            for src,n in ((0x5712,121),(0x7d8f,44),(0x578b,85),(0x7dbb,32),(0x7ddb,32)):
                for addr in sorted({src,src+n-1}):
                    yield entry,site+3,bank,sp,ie,False,{}, {0x39:255,0x3a:addr>>8,0x3b:addr&255},{},[(0x5a0e,addr)],[]
        for entry,site in ((0x89b1,0x89bc),(0x89df,0x89ea),(0x8a00,0x8a0b),(0xc23b,0xc246)):
            yield entry,site+3,bank,sp,ie,False,{0xc101:0xa5},{0x35:2},{6:0xc0,7:0xff},[],[]

def run(code_path,core,plan,out):
    code=code_path.read_bytes();need(hashlib.sha256(code).hexdigest()==CODE_SHA,"baseline")
    for n,h in CORE.items():
        b=(core/n).read_bytes();need(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,n+" identity")
    cb=(C.c_uint8*len(code)).from_buffer_copy(code);counts=[0,0,0,0,0]
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/"cpu.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-fPIC","-shared","-I",str(core),str(core/"cpu.c"),"-o",str(lib)],check=True)
        step=C.CDLL(str(lib)).emu_step_mapped_ie
        step.argtypes=[C.POINTER(CPU),C.POINTER(Fault),C.c_int,C.c_uint,C.c_void_p,C.c_uint];step.restype=C.c_int
        with plan.open("x") as pf,out.open("x") as of:
            for idx,(entry,stop,bank,sp,ie,tail,x,d,regs,wantc,wantw) in enumerate(fixtures()):
                c=CPU();c.pc=entry;c.code=cb;c.code_size=len(code)
                c.put(0xd0,bank*8);c.put(0x81,sp);c.put(0xa8,ie)
                c.put(0x82,0x34);c.put(0x83,0x12);c.put(0x84,0x54);c.put(0x85,0x76)
                for a,v in d.items():c.put(a,v)
                for a,v in regs.items():c.iram[bank*8+a]=v
                if tail:c.iram[sp+1]=stop&255;c.iram[sp+2]=stop>>8;c.put(0x81,sp+2)
                ram0=bytes(c.iram).hex().upper();sp0=c.get(0x81)
                xdict=dict(x);reads=[];writes=[];movc=[];events=[]
                @READ
                def rd(_,a,o):
                    if a not in xdict:return 1
                    o[0]=xdict[a];reads.append((a,o[0]));events.append(f"X{c.pc:04X}:{a:04X}:{o[0]:02X}")
                    return 0
                @WRITE
                def wr(_,a,v):
                    xdict[a]=v;writes.append((a,v));events.append(f"W{c.pc:04X}:{a:04X}:{v:02X}")
                    return 0
                c.xread,c.xwrite=rd,wr;fault=Fault()
                for n in range(20000):
                    if c.pc==stop:break
                    pc=c.pc;op=code[pc];addr=(c.dp()+c.get(0xe0))&65535 if op==0x93 else None
                    need(step(C.byref(c),C.byref(fault),1,0,None,1)==0,f"native trap {entry:04X}/{pc:04X}")
                    if addr is not None:
                        need(c.get(0xe0)==code[addr],"MOVC value");movc.append((pc,addr));events.append(f"C{pc:04X}:{addr:04X}:{code[addr]:02X}")
                else:raise ValueError("budget")
                need(movc==wantc,"CODE trace")
                if wantw is not None:need(writes==[(a,255 if b<0 else code[b]) for a,b in wantw],"write trace")
                else:
                    v=dict(writes);need(c.get(0x39)==255 and (c.get(0x3a)*256+c.get(0x3b),v[0x341a]*256+v[0x341b]) in ((0x5712,121),(0x7d8f,44),(0x578b,85),(0x7dbb,32),(0x7ddb,32)),"descriptor")
                need(c.get(0x81)==sp and c.get(0xa8)==ie and c.get(0x86)==0 and c.get(0xd0)&0x18==bank*8,"frame")
                pf.write(f"{idx}|{entry:04X}|{stop:04X}|{bank}|{sp0}|{ie}|{ram0}|"+",".join(f"{a:04X}:{v:02X}" for a,v in sorted(x.items()))+"\n")
                of.write(f"{idx}|{c.pc:04X}|{n}|"+"".join(f"{c.get(a):02X}" for a in (0xe0,0xf0,0xd0,0x81,0x82,0x83,0x84,0x85,0x86,0xa8))+"|"+bytes(c.iram).hex().upper()+"|"+",".join(events)+"\n")
                for i,v in enumerate((1,n,len(movc),len(reads),len(writes))):counts[i]+=v
    print("POINTER_PREFIX_NATIVE_PASS",counts)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for n in ("code","core","plan","out"):p.add_argument(n,type=Path)
    a=p.parse_args();run(a.code,a.core,a.plan,a.out)
