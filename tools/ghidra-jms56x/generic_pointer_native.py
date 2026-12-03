#!/usr/bin/env python3
"""W2 generic pointer kind/address-space contracts, native vs Ghidra fixture."""
import argparse
import ctypes as C
import hashlib
import itertools
from pathlib import Path
import subprocess
import tempfile
from native_code_provenance import CPU, Fault, READ, WRITE, CORE, CODE_SHA, need

def cases():
    for k,b,d in itertools.product(range(256),range(4),range(2)):
        yield k,b,d,(k*17+b*37+d*61)&255,0x5f if k&1 else 0xaf
    for k,b,d,l in itertools.product((0,1,0xfe,0xff),range(4),range(2),(0,0x7f,0x80,0xe0,0xff)):
        yield k,b,d,l,0x5f

def run(code_path,core,out):
    code=code_path.read_bytes()
    need(hashlib.sha256(code).hexdigest()==CODE_SHA,"baseline")
    for n,h in CORE.items():
        b=(core/n).read_bytes()
        need(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,n+" identity")
    cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    counts=[0]*4;steps=0
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/"cpu.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-fPIC","-shared","-I",str(core),str(core/"cpu.c"),"-o",str(lib)],check=True)
        step=C.CDLL(str(lib)).emu_step_mapped_ie
        step.argtypes=[C.POINTER(CPU),C.POINTER(Fault),C.c_int,C.c_uint,C.c_void_p,C.c_uint];step.restype=C.c_int
        with out.open("x") as f:
            for k,bank,dps,low,sp in cases():
                c=CPU();c.pc=0x59f7;c.code=cb;c.code_size=len(code)
                for i in range(256):c.iram[i]=(i*17+k+bank)&255
                c.put(0xd0,bank*8);c.put(0x81,sp+2);c.put(0xa8,0x85);c.put(0xe0,0);c.put(0xf0,0x53)
                c.put(0x82,0x34);c.put(0x83,0x12);c.put(0x84,0x21);c.put(0x85,0x43);c.put(0x86,dps)
                c.iram[bank*8+1]=low;c.iram[bank*8+2]=0x40;c.iram[bank*8+3]=k
                c.iram[sp+1]=0x65;c.iram[sp+2]=0xdf
                addr=0x4321 if dps else 0x4000+low
                val=code[addr]^255
                observed=[]
                @READ
                def rd(_,a,o):
                    if a!=addr:return 1
                    o[0]=val;observed.append((a,val));return 0
                @WRITE
                def wr(_,a,v):return 1
                c.xread,c.xwrite=rd,wr
                want=c.iram[low] if k==0 else val if k==1 else code[addr]
                event="";fault=Fault();n=0
                while c.pc!=0xdf65 and n<32:
                    pc=c.pc;op=code[pc]
                    if k==0xfe and op==0xe3:
                        before=(bytes(c.iram),bytes(c.sfr),c.pc)
                        reason=step(C.byref(c),C.byref(fault),1,0,None,1)
                        need(reason==4 and fault.pc==pc and before==(bytes(c.iram),bytes(c.sfr),c.pc),"paged trap")
                        event=f"P{pc:04X}:{low:04X}";break
                    if op==0x93:need((c.dp()+c.get(0xe0))&65535==addr,"CODE address")
                    need(step(C.byref(c),C.byref(fault),1,0,None,1)==0,f"native step {pc:04X}")
                    n+=1
                    if op==0x93:event=f"C{pc:04X}:{addr:04X}:{c.get(0xe0):02X}"
                    if op==0xe0:event=f"X{pc:04X}:{addr:04X}:{c.get(0xe0):02X}"
                    if op==0xe7:event=f"I{pc:04X}:{low:04X}:{c.get(0xe0):02X}"
                if k==0xfe:
                    need(c.pc==0x5a07 and not observed,"paged boundary");counts[2]+=1
                else:
                    need(c.pc==0xdf65 and c.get(0x81)==sp and c.get(0xe0)==want,"return")
                    need(observed==([(addr,val)] if k==1 else []),"XDATA trace")
                    counts[0 if k==0 else 1 if k==1 else 3]+=1
                need(c.get(0xa8)==0x85 and c.get(0x86)==dps and c.get(0xd0)&0x18==bank*8,"frame")
                f.write(f"{k}|{bank}|{dps}|{low}|{sp}|{c.pc:04X}|{n}|"+ "".join(f"{c.get(a):02X}" for a in (0xe0,0xf0,0xd0,0x81,0x82,0x83,0x84,0x85,0x86,0xa8))+"|"+bytes(c.iram).hex().upper()+"|"+event+"\n")
                steps+=n
    print("GENERIC_NATIVE_PASS",counts,"steps",steps)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for n in ("code","core","out"):p.add_argument(n,type=Path)
    a=p.parse_args();run(a.code,a.core,a.out)
