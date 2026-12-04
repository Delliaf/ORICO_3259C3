#!/usr/bin/env python3
"""Independent native ABI15 replay of W01/DIAG original caller-prefix witnesses.
Original views and pinned sources only; no firmware changes or device access.
"""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile

CODE_SHA = "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
CORE = {"cpu.c": "2e889be8ac81c5e39ccd64c0419969c8df880c6d",
        "cpu.h": "4bd4e7bcd6e033c8ea8e174bd6c8dc0fc1cea169",
        "w1_cpu.h": "6531553378c6b952ba20e4a86b016140fcd49eb8"}
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint16,C.POINTER(C.c_uint8))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint16,C.c_uint8)


def need(ok,why):
    if not ok: raise ValueError(why)


class CPU(C.Structure):
    _fields_=[("iram",C.c_uint8*256),("sfr",C.c_uint8*128),("pc",C.c_uint16),
              ("code",C.POINTER(C.c_uint8)),("code_size",C.c_size_t),
              ("ctx",C.c_void_p),("xread",READ),("xwrite",WRITE)]
    def get(self,a): return self.iram[a] if a<128 else self.sfr[a-128]
    def put(self,a,v):
        if a<128: self.iram[a]=v
        else: self.sfr[a-128]=v
    def dp(self):
        a=0x82+2*self.get(0x86)
        return self.get(a)|(self.get(a+1)<<8)


class Fault(C.Structure):
    _fields_=[("reason",C.c_int),("space",C.c_int),("pc",C.c_uint16),("address",C.c_uint16),
              ("opcode",C.c_uint8),("opcode_valid",C.c_uint8),("write",C.c_uint8),
              ("ie_access",C.c_uint8),("taskfile_write",C.c_uint8),("taskfile_value",C.c_uint8)]


# W01 Phase23E.1/DIAG6k input fixtures, not independently discovered paths.
FIXED=[(0x0448,0x0452,0x5878,42,0x3600),(0x1f4f,0x1f59,0xbdca,8,0x3a04),
       (0x2131,0x213b,0x5cc4,7,0x3a05),(0x28e0,0x28ea,0xbdb2,7,0x3a00),
       (0x3b14,0x3b2c,0x5cae,10,0x3a10),(0x3b22,0x3b2c,0x5cb9,10,0x3a10),
       (0x83eb,0x83f5,0x001e,4,0x35f0),(0xdaec,0xdaf6,0x6c0c,200,0x7300)]


def variants(seed):
    for row in FIXED: yield row,{}, {},{}
    for k in (0,1):
        yield (0x006f,0x0082,0x580a if k else 0x581c,18,0x3600),{}, {0x20:k},{}
    x={0x351e:seed>>8,0x351f:seed&255,0x3525:seed>>8,0x3526:seed&255}
    for k in range(3):
        yield (0x2247,0x228e,0x5bdc+5*k,5,seed+8),x,{0x47:k,0x35:7},{4:seed>>8,5:seed&255}
    yield (0x23c6,0x23da,0xbdca,8,seed+28),x,{},{}
    for k,site,n in ((0x40,0x69dd,2),(0x80,0x69f3,20),(0,0x6a06,20),(0xc0,0x6a1f,20),(1,0x6a38,20)):
        yield (0x69c0,site,0xc3ea,n,seed),x,{}, {5:k}
    for k,n in ((0x40,2),(0x80,22)):
        yield (0x9d5e,0x9d85,0xc3d4,n,seed),x,{}, {5:k}


def run(code_path,core):
    code=code_path.read_bytes()
    need(hashlib.sha256(code).hexdigest()==CODE_SHA,"W2 baseline identity")
    for n,h in CORE.items():
        b=(core/n).read_bytes()
        need(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,n+" identity")
    cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    counts={"copy":0,"generic":0,"unknown":0,"descriptor_producers":0,"descriptor_reads":0,"kind1_xdata":0,"code_reads":0,"xdata_reads":0,"xdata_writes":0,"steps":0}
    digest=hashlib.sha256(); intervals=set(); generic=set(); descriptors=set(); witnesses=set()
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/"cpu.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-fPIC","-shared","-I",str(core),str(core/"cpu.c"),"-o",str(lib)],check=True)
        step=C.CDLL(str(lib)).emu_step_mapped_ie
        step.argtypes=[C.POINTER(CPU),C.POINTER(Fault),C.c_int,C.c_uint,C.c_void_p,C.c_uint];step.restype=C.c_int
        def execute(entry,stop,bank,sp,ie,x,d,regs,tail=False):
            c=CPU();c.pc=entry;c.code=cb;c.code_size=len(code)
            # Original-prefix fixtures use zeroed unrelated state; no arbitrary
            # memory reads allowed. Explicit nonzero destination seed in caller.
            c.put(0xd0,bank*8);c.put(0x81,sp);c.put(0xa8,ie)
            c.put(0x82,0x34);c.put(0x83,0x12);c.put(0x84,0x54);c.put(0x85,0x76)
            for a,v in d.items(): c.put(a,v)
            for a,v in regs.items(): c.iram[bank*8+a]=v
            if tail:
                c.iram[sp+1]=stop&255;c.iram[sp+2]=stop>>8;c.put(0x81,sp+2)
            reads=[]; writes=[]; movc=[]; state=dict(x)
            @READ
            def rd(_,a,out):
                if a not in state:return 1
                out[0]=state[a];reads.append((a,out[0]));return 0
            @WRITE
            def wr(_,a,v):
                state[a]=v;writes.append((a,v));return 0
            c.xread,c.xwrite=rd,wr
            fault=Fault()
            for n in range(20000):
                if c.pc==stop:break
                pc=c.pc;op=code[pc];addr=(c.dp()+c.get(0xe0))&65535 if op==0x93 else None
                reason=step(C.byref(c),C.byref(fault),1,0,None,1)
                need(reason==0,f"entry {entry:04X} PC {pc:04X} trap {reason} addr {fault.address:04X}")
                if addr is not None:
                    need(c.get(0xe0)==code[addr],"MOVC value");movc.append((pc,addr))
            else:raise ValueError("budget")
            need(c.get(0x81)==sp and c.get(0xa8)==ie and c.get(0x86)==0 and c.get(0xd0)&0x18==bank*8,"frame")
            counts["steps"]+=n;counts["code_reads"]+=len(movc);counts["xdata_reads"]+=len(reads);counts["xdata_writes"]+=len(writes)
            digest.update(repr((entry,stop,bank,sp,ie,reads,writes,movc,bytes(c.iram).hex(),bytes(c.sfr).hex())).encode())
            return c,movc,writes,reads
        for bank,sp,ie,seed in itertools.product(range(4),(0x5f,0xaf),(0,0x80),(0x4100,0x41fd)):
            for (entry,site,src,n,dst),x,d,regs in variants(seed):
                _,m,w,_=execute(entry,0xdf65 if site==0xdaf6 else site+3,bank,sp,ie,x,d,regs,site==0xdaf6)
                need(m==[(0xab2e,i) for i in range(src,src+n)] and w==[(dst+i,code[src+i]) for i in range(n)],f"copy {site:04X}")
                intervals.add((site,src,src+n));counts["copy"]+=1
        for bank,sp,ie in itertools.product(range(4),(0x5f,0xaf),(0,0x80)):
            for entry,src in ((0x0164,0x58a2),(0x02d6,0x58a6),(0x03cb,0x7dfb),(0x03d6,0x57e0),(0x03e9,0x58c8)):
                c,m,w,_=execute(entry,0x03fb,bank,sp,ie,{}, {},{})
                need(m==[(0x5a0e,src)] and c.get(0xe0)==code[src],"generic literal");counts["generic"]+=1;generic.add((0x03f8,src,src+1))
            _,m,w,_=execute(0x652e,0x6567,bank,sp,ie,{0x3419:2},{},{})
            need(m==[(0x5a0e,i) for i in range(0x58cc,0x5904)] and w==[(0x1040+i,code[0x58cc+i]) for i in range(56)],"generic loop");counts["generic"]+=1;generic.add((0x654f,0x58cc,0x5904))
            for src in (0x59f7,0x5a10,0xab00,0xab1c,0xabff):
                for entry,site in ((0x03e1,0x03f8),(0x40d2,0x40e0),(0x4118,0x4126),(0x4170,0x417e),(0x41dd,0x41eb)):
                    _,m,w,_=execute(entry,site+3,bank,sp,ie,{}, {0x39:255,0x3a:src>>8,0x3b:src&255},{})
                    need(m==[(0x5a0e,src)],"mutable pointer");counts["unknown"]+=1;witnesses.add((site,src))
        # Actual producer selects descriptor. Consumers are explicitly seeded
        # at each byte; not a claim about autonomous scheduling or atomicity.
        for bank in range(4):
            sp=0x5f if bank%2==0 else 0xaf;ie=0x80 if bank&2 else 0
            for mode,speed,flag in ((1,0,0),(1,0,16),(0,2,0),(0,2,16),(0,0,0)):
                c,m,w,_=execute(0x00c4,0xdf65,bank,sp,ie,{0:speed,0x4c77:flag},{0x20:mode},{},True)
                src=c.get(0x3a)*256+c.get(0x3b);x=dict(w);n=x[0x341a]*256+x[0x341b]
                need(c.get(0x39)==255 and (src,n) in ((0x5712,121),(0x7d8f,44),(0x578b,85),(0x7dbb,32),(0x7ddb,32)) and not m,"descriptor producer")
                counts["descriptor_producers"]+=1
                for entry,site in ((0x40d2,0x40e0),(0x4118,0x4126),(0x4170,0x417e),(0x41dd,0x41eb)):
                    for addr in range(src,src+n):
                        q,m,w,reads=execute(entry,site+3,bank,sp,ie,{}, {0x39:255,0x3a:addr>>8,0x3b:addr&255},{})
                        need(m==[(0x5a0e,addr)] and q.get(0xe0)==code[addr] and not w and not reads,"descriptor consumer")
                        need(q.get(0x3a)*256+q.get(0x3b)==addr+1,"descriptor pointer increment")
                        counts["descriptor_reads"]+=1
                    descriptors.add((site,src,src+n))
            for entry,site in ((0x89b1,0x89bc),(0x89df,0x89ea),(0x8a00,0x8a0b),(0xc23b,0xc246)):
                for seed in range(16):
                    base=0xc0ff+seed;idx=seed%20;addr=base+idx
                    q,m,w,reads=execute(entry,site+3,bank,sp,ie,{addr:seed},{0x35:idx},{6:base>>8,7:base&255})
                    need(not m and not w and reads==[(addr,seed)] and q.get(0xe0)==seed and q.iram[bank*8+3]==1,"kind1 XDATA")
                    counts["kind1_xdata"]+=1
    def rows(values):return [[f"{a:04X}",f"{b:04X}",f"{c:04X}"] for a,b,c in sorted(values)]
    return {"counts":counts,"generic_intervals":rows(generic),"descriptor_intervals":rows(descriptors),
            "synthetic_witnesses":[[f"{a:04X}",f"{b:04X}"] for a,b in sorted(witnesses)],
            "copy_intervals":[[f"{a:04X}",f"{b:04X}",f"{c:04X}"] for a,b,c in sorted(intervals)],
            "trace_sha256":digest.hexdigest(),"global_code_data_equivalence_proven":False,
            "scope":"conditional original-prefix native ABI15 dual-DPTR; supplied context, no IRQ or hardware claim"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("code",type=Path);p.add_argument("core",type=Path)
    a=p.parse_args();print(json.dumps(run(a.code,a.core),sort_keys=True))
