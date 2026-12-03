#!/usr/bin/env python3
"""Owner-local W2 computed transfer qualification on archived machine-code C lift."""
import argparse
from collections import Counter, defaultdict
import csv
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from w1_callback_interleave import ARCHIVE,BACKUP,RAW,need,sha
from w1_ring_continuous import CPU,READ,WRITE

W2='2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'
# (guard start, computed JMP, source, selector subtraction, count, fallback)
TABLES=((0x0c69,0x0c86,0x3508,0,8,0x0f86),(0x0f94,0x0fb1,0x3508,0,9,0x12a8),
        (0x1bb4,0x1bc6,0x3513,0,8,0x1e98),(0x4397,0x43af,0x41,1,13,0x44ff),
        (0x5db6,0x5dce,0x46,1,11,0x5e93),(0x7729,0x7742,0x41,3,13,0x77b4),
        (0x7ffd,0x8013,0x41,4,12,0x807e),(0x81b3,0x81c8,0x46,1,9,0x8222),
        (0x9537,0x954d,0x41,4,12,0x9597))
FILES={'w1_cpu.h':'phase14/w1_cpu.h','w2_cpu.h':'phase15/w2_cpu.h','w2_lift_LOCAL.c':'phase15/out/w2_lift_LOCAL.c'}

def selected(c):
    p=0x82+2*c.get(0x86);return c.get(p)|c.get(p+1)<<8

def execute(step,code,cb,entry,bank,sp,ie,dps,acc=0,b=0,x=None,direct=None,dp=0x1234,dp1=0x4321,limit=512,terminal=None,copy_range=None):
    c=CPU();c.code=cb;c.code_size=len(code);c.pc=entry
    for a,v in ((0xd0,bank*8),(0x81,sp),(0xa8,ie),(0x86,dps),(0xe0,acc),(0xf0,b),(0x82,dp&255),(0x83,dp>>8),(0x84,dp1&255),(0x85,dp1>>8)):c.put(a,v)
    for a,v in (direct or {}).items():c.put(a,v)
    mem=dict(x or {});events=[];reads=[]
    @READ
    def rd(_,a,o):
        if a not in mem:return 1
        o[0]=mem[a];events.append(('R',a,o[0]));return 0
    @WRITE
    def wr(_,a,v):mem[a]=v;events.append(('W',a,v));return 0
    c.xread,c.xwrite=rd,wr
    for n in range(limit):
        if c.pc==terminal:return c,n,events,reads,'guard'
        pc=c.pc;need(pc<len(code),'unexpected execution outside view');op=code[pc]
        if op==0x93:
            a=(selected(c)+c.get(0xe0))&65535
            if copy_range is not None:need(copy_range[0]<=a<copy_range[1],'CODE outside inline region')
            reads.append(a)
        status=step(C.byref(c));need(status==0,f'W2 lift fault {pc:04X} {status}')
        if op==0x93:need(c.get(0xe0)==code[a],'CODE value')
        if op==0x73:return c,n+1,events,reads,pc
    raise ValueError('step budget')

def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with zipfile.ZipFile(archive) as z:
        sources={n:z.read(p) for n,p in FILES.items()}
        asm=z.read('phase15/out/w2_LOCAL.asm').decode().splitlines();instructions={int(l[:4],16):l[6:] for l in asm if len(l)>6 and l[4:6]==': ' and not l[6:].startswith('.')}
        jmps={p for p,l in instructions.items() if l=='JMP @A+DPTR'}
        need(jmps=={j for _,j,*_ in TABLES}|{0x5a78,0x5aad,0x5ad3,0x5aeb} and all(code[p]==0x73 for p in jmps),'computed inventory')
        catalog=defaultdict(dict);widths={}
        for r in csv.DictReader(z.read('phase16/out/w2_switches.csv').decode().splitlines()):
            call=int(r['call'],16);k=r['key'];catalog[call][k if k=='default' else int(k,16)]=int(r['target'],16);widths[call]=int(r['key_width'])
        copies=[(int(r['start'],16),int(r['end_exclusive'],16)) for r in csv.DictReader(z.read('phase16/out/w2_residual.csv').decode().splitlines()) if r['classification']=='inline_constant']
    counts=Counter();digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for n,v in sources.items():(root/n).write_bytes(v)
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        for entry,jmp,src,sub,size,fallback in TABLES:
            table=jmp+1;targets=[]
            for i in range(size):
                p=table+i*3;need(code[p]==2 and p in instructions,'LJMP table stub');t=int.from_bytes(code[p+1:p+3],'big');need(t in instructions,'stub target');targets.append(t)
            for key,bank,dps in itertools.product(range(256),range(4),range(2)):
                sp=0x5f if key&1 else 0xaf;ie=0x80 if key&2 else 0
                c,n,e,r,out=execute(step,code,cb,entry,bank,sp,ie,dps,x={src:key} if src>255 else None,direct={src:key} if src<256 else None,terminal=fallback)
                idx=(key-sub)&255
                if idx<size:
                    need(out==jmp and c.pc==table+3*idx,'arithmetic table index')
                    need(step(C.byref(c))==0 and c.pc==targets[idx],'LJMP target');n+=1;counts['arithmetic_taken']+=1
                else:need(out=='guard' and c.pc==fallback,'range guard');counts['arithmetic_guard']+=1
                want=[('R',src,key),('W',src,(key+1)&255),('R',src,(key+1)&255)] if src==0x3508 else [('R',src,key)] if src>255 else []
                need(e==want and not r and c.get(0x81)==sp and c.get(0xa8)==ie and c.get(0x86)==dps,'arithmetic contract')
                counts['arithmetic_cases']+=1;counts['arithmetic_steps']+=n;digest.update(repr((jmp,key,bank,dps,c.pc,n,e)).encode())
        for call,keys in sorted(catalog.items()):
            width=widths[call];lo=call+3;data={};p=lo
            need(code[call:lo]==bytes.fromhex('125a93' if width==1 else '125ab9'),'inline call')
            while True:
                t=int.from_bytes(code[p:p+2],'big')
                if t==0:data['default']=int.from_bytes(code[p+2:p+4],'big');p+=4;break
                key=int.from_bytes(code[p+2:p+2+width],'big');need(key not in data,'duplicate key');data[key]=t;p+=2+width
            need(data==keys and all(t in instructions for t in keys.values()),'catalog')
            for key in range(1<<(8*width)):
                bank=key%4;sp=0x5f if key&4 else 0xaf;ie=0x80 if key&8 else 0
                c,n,e,r,out=execute(step,code,cb,call,bank,sp,ie,0,key&255,key>>8,copy_range=(lo,p))
                need(out==(0x5aad if width==1 else 0x5ad3) and c.pc==keys.get(key,keys['default']) and not e and c.get(0x81)==sp and c.get(0xa8)==ie and c.get(0xe0)==0,'inline selector')
                counts[f'switch{8*width}_cases']+=1;counts['switch_steps']+=n;counts['switch_CODE_reads']+=len(r);digest.update(repr((call,key,c.pc,n,r)).encode())
        for lo,hi in copies:
            need(hi-lo==4 and code[lo-3:lo]==bytes.fromhex('125a62') and hi in instructions,'copy identity')
            for bank,sp,ie,dest in itertools.product(range(4),(0x5f,0xaf),(0,0x80),(0,0x4100,0xfffd,0xffff)):
                c,n,e,r,out=execute(step,code,cb,lo-3,bank,sp,ie,0,dp=dest,copy_range=(lo,hi))
                need(out==0x5a78 and c.pc==hi and r==list(range(lo,hi)) and e==[('W',(dest+i)&65535,v) for i,v in enumerate(code[lo:hi])] and c.get(0x81)==sp and c.get(0xa8)==ie,'inline copy')
                counts['copy_cases']+=1;counts['copy_steps']+=n;counts['copy_CODE_reads']+=len(r);counts['copy_XDATA_writes']+=len(e);digest.update(repr((lo,bank,sp,ie,dest,c.pc,n,r,e)).encode())
        for key,bank,dps in itertools.product(range(256),range(4),range(2)):
            target=(key*257+0x1234)&65535;alt=target^0x55aa
            c,n,e,r,out=execute(step,code,cb,0x5ae6,bank,0x5f,0x80,dps,direct={bank*8+1:target&255,bank*8+2:target>>8},dp1=alt)
            need(out==0x5aeb and c.pc==(alt if dps else target) and c.get(0x81)==0x5f and c.get(0xa8)==0x80 and not e and not r,'dynamic trampoline')
            counts['trampoline_cases']+=1;counts['trampoline_steps']+=n;digest.update(repr((key,bank,dps,c.pc,n)).encode())
    return {'counts':dict(sorted(counts.items())),'computed_sites':len(jmps),'arithmetic_sites':len(TABLES),'switch_tables':len(catalog),'constant_sites':len(copies),'source_sha256':{k:sha(v) for k,v in sources.items()},'trace_sha256':digest.hexdigest(),'scope':'archived W2 C lift, local entry/guard contracts; synthetic inputs and selected DPTR model; no target-body, IRQ, physical or global reachability proof'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
