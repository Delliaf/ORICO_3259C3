#!/usr/bin/env python3
"""Local W2 IRQ event paths with explicit UART readiness and nested frame oracle."""
import argparse
from collections import Counter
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
from w2_computed_replay import W2,FILES
from w2_cpu_ownership import new_cpu

VECTORS={3:(0x976a,0x97d8),0x13:(0x7391,0x7447),0x3b:(0x6e5d,0x6f1e),0x43:(0x8721,0x87a3)}
POLL=(0xdcd9,0xdce4)
TX=(0xdce1,0xdcec)


def maskset(bits):
    return [sum(x for x,on in zip(bits,p) if on) for p in itertools.product((0,1),repeat=len(bits))]


def fixtures():
    for a,b,alt,flag in itertools.product((0,128),maskset((1,16,32)),range(3),(0,1)):
        yield 3,{0xe:a,0xf:b,9:0xab,0x35b5:flag,0x48:8 if alt!=0 else 7,0x4b:128 if alt==2 else 0,0x42:0x25},3,flag,0x0e
    for a,b,mode,flag,status in itertools.product(maskset((1,128)),maskset((2,8,128)),(2,3),(0,1),(0,2)):
        x={0x7000:a,0x7018:b,0x7095:status,0x7096:0x42,0x7097:0x81}
        x.update({0x4b00+i:1<<i for i in range(4)});x.update({0x634c+i:0x80>>i for i in range(4)})
        yield 0x13,x,mode,flag,0x0e
    for a,b,c in itertools.product(maskset((2,4,32)),maskset((2,16,128)),(0,1)):
        yield 0x3b,{0x5004:a,0x5005:b,0x5006:c},3,0,0x0e
    for a,b,v,mode,flag in itertools.product(maskset((1,16)),(0,1),(0,1,2,3),(2,3),(0,1)):
        yield 0x43,{0x7ce0:a,0x7cfc:b,0x7cd0:v,0x7cd4:v,0x35b3:0x20},mode,flag,0x0e if flag else 0x0d


def oracle(vec,mem,ram):
    x=dict(mem);r=bytearray(ram);events=[];last=None
    def rd(a):
        nonlocal last
        last=a;v=x[a];events.append(('R',a,v));return v
    def wr(a,v):
        nonlocal last
        last=a;x[a]=v;events.append(('W',a,v))
    def bit(k,v):
        a=0x20+k//8;r[a]=(r[a]&~(1<<(k%8)))|(v<<(k%8))
    def getbit(k):return (r[0x20+k//8]>>(k%8))&1
    def call(a):events.append(('L',a,0))
    def uart(v,helper=0xdce4):
        r[15]=v;call(helper);events.append(('U',0x99,v))
    if vec==3:
        a,b=rd(0xe),rd(0xf);r[0x32]=a;r[0x33]=b
        if b&16:call(0xde95);wr(9,rd(9)&254);bit(0x70,1);bit(0x75,1)
        elif b&32:
            call(0xce9c);wr(0xf,32)
            if rd(0x48)==8 and rd(0x4b)&128:bit(0x71,1)
            else:call(0xd567);wr(0x35b6,1);wr(0x42,rd(0x42)|128);wr(0x35b4,255)
            if getbit(0x71):bit(0x75,1)
        elif b&1:wr(0xf,1);bit(0x72,0);uart(0x4c)
        if a&128:
            wr(0xe,128)
            if rd(0x35b5):bit(0x72,1);bit(0x75,1);uart(0x55)
    elif vec==0x13:
        a=rd(0x7000);r[0x30]=a
        if a&128:call(0xdeb4);wr(0x7008,255)
        if a&1:
            b=rd(0x7018);r[0x31]=b
            if b&128:
                wr(0x7018,128)
                if r[0x34]==3:
                    call(0xc98e);bit(0x7d,0);status=bool(rd(0x7095)&2);old=bool(getbit(0x7b))
                    if status!=old:uart(0x52 if status else 0x59,0xdcd9);bit(0x7b,int(status));bit(0x7d,1)
                    if getbit(0x7d):bit(0x7c,1);bit(0x75,1)
            if b&2:
                wr(0x7018,2)
                for i in range(4):r[15]=rd(0x4b00+i);r[14]=rd(0x634c+i);wr(0x4b00+i,r[15]|r[14])
                wr(0x4b04,rd(0x7096));wr(0x4b05,rd(0x7097));wr(0x78e4,0x40)
            if b&8:wr(0x7018,8);wr(0x78e3,0x40)
    elif vec==0x3b:
        a,b,c=rd(0x5004),rd(0x5005),rd(0x5006);r[0x30:0x33]=bytes((a,b,c))
        if c&1:wr(0x5006,1);bit(0x71,1);bit(0x75,1);wr(0x4c44,0)
        if a&2:wr(0x5004,2);bit(0x72,0);bit(0x73,1);bit(0x75,1);wr(0x4c43,0);uart(0x57)
        elif a&4:wr(0x5004,4);bit(0x72,0);bit(0x74,1);bit(0x75,1);wr(0x4c43,0);uart(0x48)
        elif a&32:wr(0x5004,32);bit(0x0e,1);bit(0x75,1);uart(0x44)
        if b&2:wr(0x5005,2);wr(0x4c44,0)
        elif b&16:wr(0x5005,16);bit(0x72,1);bit(0x75,1);uart(0x55)
        elif b&128:wr(0x5005,128);bit(0x72,0);uart(0x4c)
    else:
        a=rd(0x7ce0)
        if a:
            if rd(0x7ce0)&1:
                wr(0x7ce0,1);wr(0x35b8,rd(0x7cd0))
                if rd(0x35b8)==0:wr(0x35b2,1)
            elif rd(0x7ce0)&16:
                wr(0x7ce0,16);wr(0x35bc,rd(0x7cd4));v=rd(0x35bc);wr(0x35b3,rd(0x35b3)|(2 if v&1 else 1))
                if not rd(0x35bc)&2:wr(0x35b3,rd(0x35b3)|4)
            wr(0x7ce0,0)
        if rd(0x7cfc) and rd(0x7cfc)&1:
            wr(0x7cfc,1)
            if r[0x34]==3 and r[0x47]==0x0e:bit(0x7d,0);bit(0x7c,1);bit(0x75,1)
    return events,r,x,last


def exercise(step,code,cb):
    totals=Counter();digest=hashlib.sha256();per={};covered=set();branches=set();helpers=set()
    for idx,(vec,x,mode,flag,field) in enumerate(fixtures()):
        start,reti=VECTORS[vec];counts=per.setdefault(f'{vec:02X}',Counter())
        need(code[vec:vec+3]==bytes((2,start>>8,start&255)) and code[reti]==0x32,'vector identity')
        for bank,dps,delay in itertools.product(range(4),(0,1),(0,2,None)):
            sp=0x6f if idx&1 else 0xaf;ie=0x85 if idx&2 else 0;seed=0x35 if idx&4 else 0x80
            c=new_cpu(cb,code,bank,sp,ie,dps,seed);c.pc=vec;c.put(0xe0,seed);c.put(0xf0,seed^255);c.put(0xd0,bank*8|0xc0|(seed.bit_count()&1))
            c.put(0x34,mode);c.put(0x47,field);c.put(0x2f,(c.get(0x2f)&~8)|(flag<<3));c.put(0x2e,(c.get(0x2e)&~2)|(flag<<1));c.put(0x98,0x40);c.put(0x99,0x37)
            ram=bytearray(c.iram);before=bytearray(c.sfr);want,expected,xend,last=oracle(vec,x,ram)
            frames=[(sp+2,0x4567)];c.push(0x67);c.push(0x45);mem=dict(x);events=[];polls=0;peak=sp+2;wait=False;txs=[]
            @READ
            def rd(_,a,o):
                if a not in mem:return 1
                o[0]=mem[a];events.append(('R',a,o[0]));return 0
            @WRITE
            def wr(_,a,v):mem[a]=v;events.append(('W',a,v));return 0
            c.xread,c.xwrite=rd,wr
            for n in range(256):
                pc=c.pc;op=code[pc];oldsp=c.get(0x81)
                if pc in POLL:
                    if delay is None and polls==8:wait=True;break
                    if delay is not None and polls==delay:c.put(0x98,c.get(0x98)|2)
                    polls+=1
                if op==0x12:
                    t=int.from_bytes(code[pc+1:pc+3],'big');events.append(('L',t,0));helpers.add(t);frames.append((oldsp+2,pc+3))
                if op in (0x22,0x32):need(oldsp==frames[-1][0],'return SP')
                status=step(C.byref(c));peak=max(peak,c.get(0x81));covered.add(pc)
                if op in (0x22,0x32):need(c.pc==frames.pop()[1] and c.get(0x81)==oldsp-2,'return address')
                if op==0x12:need(c.pc==t and c.get(0x81)==oldsp+2,'call frame')
                for fs,ret in frames:need(c.iram[fs-1]|c.iram[fs]<<8==ret,'active frame')
                if op in (0x20,0x30,0x40,0x50,0x60,0x70,0xd5) or 0xb4<=op<=0xbf:branches.add((pc,c.pc))
                if pc in TX:
                    need(delay is not None and polls==delay+1 and not c.get(0x98)&2,'UART poll contract');v=c.get(0x99);events.append(('U',0x99,v));txs.append(v);polls=0
                counts['visits']+=1
                if status:
                    need(status==-6 and pc==reti and c.pc==0x4567 and not frames,'RETI boundary');break
            else:raise ValueError('IRQ budget')
            if wait:
                stop=next(i for i,e in enumerate(want) if e[0]=='U');need(events==want[:stop] and not txs and c.get(0x98)==0x40,'wait prefix');counts['TI_waits']+=1
            else:
                need(events==want and mem==xend,'event oracle')
                if dps:before[4]=last&255;before[5]=last>>8
                if txs:before[0x99-128]=txs[-1]
                need(bytes(c.sfr)==bytes(before),'SFR poststate')
                need(bytes(c.iram[:sp+1])==bytes(expected[:sp+1]) and bytes(c.iram[peak+1:])==bytes(expected[peak+1:]),'IRAM poststate')
                counts['complete']+=1;counts['DPTR1_changed']+=bool(dps);counts['bank1_R6_R7_changed']+=bytes(c.iram[14:16])!=bytes(ram[14:16])
            counts['cases']+=1;counts['reads']+=sum(k=='R' for k,*_ in events);counts['writes']+=sum(k=='W' for k,*_ in events);counts['UART']+=len(txs);counts['max_stack']=max(counts['max_stack'],peak-sp)
            digest.update(repr((idx,vec,bank,dps,delay,events,c.pc,bytes(c.sfr).hex(),bytes(c.iram).hex())).encode())
    for counts in per.values():
        totals.update({k:v for k,v in counts.items() if k!='max_stack'});totals['max_stack']=max(totals['max_stack'],counts['max_stack'])
    return {'counts':dict(sorted(totals.items())),'vectors':{k:dict(sorted(v.items())) for k,v in per.items()},'covered_instruction_count':len(covered),'conditional_edge_count':len(branches),'nested_helpers':[f'{x:04X}' for x in sorted(helpers)],'trace_sha256':digest.hexdigest(),'scope':'explicit IRQ entry and external TI readiness, original-derived C lift; no physical IRQ arbitration or timing proof'}


def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(archive) as z:
        root=Path(td)
        for n,p in FILES.items():(root/n).write_bytes(z.read(p))
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        return exercise(step,code,cb)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
