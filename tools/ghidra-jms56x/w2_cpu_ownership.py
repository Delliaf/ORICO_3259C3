#!/usr/bin/env python3
"""W2 explicit SP/DPS writers and bounded reset/copy-helper ownership witnesses."""
import argparse
from collections import Counter
import csv
import ctypes as C
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from w1_callback_interleave import ARCHIVE,BACKUP,RAW,need,sha
from w1_ring_continuous import CPU,READ,WRITE
from w2_computed_replay import W2,FILES

DIRECT={0x05,0x15,0x42,0x43,0x52,0x53,0x62,0x63,0x75,0xc5,0xd5,0xf5,0xd0}|set(range(0x86,0x90))

def destination(data):
    op=data[0]
    return data[2] if op==0x85 else data[1] if op in DIRECT else None

def inventory(z,code,root):
    p=root/'decoder.py';p.write_bytes(z.read('phase2/audit.py'))
    spec=importlib.util.spec_from_file_location('owner_local_decoder',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    rows={};occupied=set();base_count=0;orphans=0
    def add(pc,n):
        need(pc not in rows and not occupied.intersection(range(pc,pc+n)) and pc+n<=len(code),'overlap/bounds')
        rows[pc]=code[pc:pc+n];occupied.update(range(pc,pc+n))
    for line in z.read('phase15/out/w2_LOCAL.asm').decode().splitlines():
        if line[4:6]!=': ' or line[6:].startswith('.'):continue
        pc=int(line[:4],16);n,s,_=m.dec(code,pc);need(s==line[6:],'archive decoder disagreement');add(pc,n);base_count+=1
    for r in csv.DictReader(z.read('phase16/out/w2_orphans.csv').decode().splitlines()):
        pc=int(r['start'],16);end=int(r['end_exclusive'],16);count=0
        while pc<end:
            n,s,_=m.dec(code,pc);need(s not in ('DB','RESERVED'),'orphan decode');add(pc,n);pc+=n;count+=1
        need(pc==end and count==int(r['instructions']),'orphan extent');orphans+=count
    need((base_count,orphans)==(28953,410),'inventory count')
    writers={a:sorted(p for p,d in rows.items() if destination(d)==a) for a in (0x81,0x86)}
    need(writers=={0x81:[0xcf52],0x86:[0xab0c,0xab0f,0xab13,0xab28,0xab2b,0xab30]},'explicit writer inventory')
    need(code[0xcf52:0xcf55]==bytes.fromhex('75816f'),'SP literal')
    return {'base_instructions':base_count,'orphan_instructions':orphans,'explicit_SP_writers':[f'{p:04X}' for p in writers[0x81]],'explicit_DPS_writers':[f'{p:04X}' for p in writers[0x86]],'implicit_stack_instructions':sum(d[0] in (0x12,0x22,0x32,0xc0,0xd0) or d[0]&31==17 for d in rows.values())}

def new_cpu(cb,code,bank,sp,ie,dps,seed):
    c=CPU();c.code=cb;c.code_size=len(code)
    for i in range(256):c.iram[i]=(i*17+seed)&255
    c.put(0xd0,bank*8);c.put(0x81,sp);c.put(0xa8,ie);c.put(0x86,dps)
    c.put(0x82,0x34);c.put(0x83,0x12);c.put(0x84,0x21);c.put(0x85,0x43)
    return c

def reset(step,code,cb):
    counts=Counter();digest=hashlib.sha256()
    for bank,sp,ie,dps in itertools.product(range(4),(0,0x5f,0x6f,0xff),(0,0x85),(0,1,2,255)):
        c=new_cpu(cb,code,bank,sp,ie,dps,0x53);writes=[];seen=set();status=0
        @READ
        def rd(_,a,o):return 1
        @WRITE
        def wr(_,a,v):writes.append((a,v));return 0
        c.xread,c.xwrite=rd,wr
        for n in range(26000):
            if c.pc==0x7c56:out='handoff';break
            if c.pc==0xcf41 and bank:
                state=bytes(c.iram)+bytes(c.sfr)
                if state in seen:out='IRAM-clear-cycle';break
                seen.add(state)
            status=step(C.byref(c))
            if status:out='strict-fault';break
            counts['retired_steps']+=1
        else:raise ValueError('reset budget')
        if bank:
            need(out=='IRAM-clear-cycle' and not writes and c.get(0x81)==sp,'nonzero bank cycle')
        elif dps>1:
            need(out=='strict-fault' and status==-20 and c.pc==0xcf44 and not writes,'invalid DPS')
        else:
            need(out=='handoff' and c.get(0x81)==0x6f and not any(c.iram),'reset state')
            need(writes==[(a,0) for a in range(0x3000,0x4ff0)],'reset clear range')
        need(c.get(0x86)==dps and c.get(0xa8)==ie,'reset IE/DPS')
        counts['cases']+=1;counts[out]+=1;counts['writes']+=len(writes)
        digest.update(repr((bank,sp,ie,dps,out,c.pc,n,status,len(writes),bytes(c.iram).hex(),bytes(c.sfr).hex())).encode())
    return {'counts':dict(sorted(counts.items())),'trace_sha256':digest.hexdigest()}

def copies(step,code,cb):
    counts=Counter();digest=hashlib.sha256()
    for entry,bank,ie,dps,length,layout in itertools.product((0xab00,0xab1c),range(4),(0,0x85),(0,1,2,255),(0,1,2,255),range(3)):
        src,dst=((0x4100,0x4200),(0xfffe,0x0001),(0x4100,0x4101))[layout] if entry==0xab00 else ((0x1000,0x4200),(0x2000,0xfffe),(len(code)-256,0x4100))[layout]
        n=length or 256;c=new_cpu(cb,code,bank,0xa0,ie,dps,0x35);c.pc=entry
        c.push(0xff);c.push(0xff)
        for r,v in ((3,length),(4,dst>>8),(5,dst&255),(6,src>>8),(7,src&255)):c.iram[bank*8+r]=v
        mem={(src+i)&65535:(i*29+bank)&255 for i in range(n)} if entry==0xab00 else {}
        expected=dict(mem);want=[]
        for i in range(n):
            a=(src+i)&65535;b=(dst+i)&65535;v=expected[a] if entry==0xab00 else code[a]
            want.append(('R' if entry==0xab00 else 'C',a,v));want.append(('W',b,v));expected[b]=v
        events=[]
        @READ
        def rd(_,a,o):
            if a not in mem or c.get(0x86)!=1 or c.get(0xa8)&128:return 1
            o[0]=mem[a];events.append(('R',a,o[0]));return 0
        @WRITE
        def wr(_,a,v):
            if c.get(0x86)!=0 or c.get(0xa8)&128:return 1
            mem[a]=v;events.append(('W',a,v));return 0
        c.xread,c.xwrite=rd,wr
        for i in range(2400):
            if c.pc==0xffff:break
            pc=c.pc;op=code[pc]
            if op==0x93:
                a=c.get(0x84)|c.get(0x85)<<8;need(c.get(0x86)==1 and not c.get(0xa8)&128,'CODE guard')
            need(step(C.byref(c))==0,f'copy fault {pc:04X}');counts['retired_steps']+=1
            if op==0x93:events.append(('C',a,c.get(0xe0)))
        else:raise ValueError('copy budget')
        need(events==want and mem==expected,'sequential copy oracle')
        need(c.get(0x86)==0 and c.get(0xa8)==ie and c.get(0x81)==0xa0 and c.get(0xd0)&24==bank*8,'copy frame/selector')
        need(c.iram[bank*8+3]==0,'length terminal')
        counts['cases']+=1;counts['initial_DPS_nonzero']+=dps!=0;counts['zero_length_256']+=length==0;counts['bytes_copied']+=n;counts['CODE_bytes']+=n if entry==0xab1c else 0
        digest.update(repr((entry,bank,ie,dps,length,layout,i,events,bytes(c.sfr).hex())).encode())
    return {'counts':dict(sorted(counts.items())),'trace_sha256':digest.hexdigest()}

def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(archive) as z:
        root=Path(td);inv=inventory(z,code,root)
        for n,p in FILES.items():(root/n).write_bytes(z.read(p))
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        return {'inventory':inv,'reset':reset(step,code,cb),'copy_helpers':copies(step,code,cb),'scope':'explicit classified writes and bounded archived C lift reset/copy contexts; no IRQ, physical SFR, downstream stack or global reachability proof'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
