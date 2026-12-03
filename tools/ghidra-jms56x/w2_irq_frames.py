#!/usr/bin/env python3
"""Bounded original W2 interrupt-vector frames; explicit injected entry, no IRQ delivery."""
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

# vector, handler, RETI, number of software saves, final selected DPTR (if used),
# initialized XDATA, expected ordered bus events, direct IRAM assignments, bit changes
R=lambda a,v:('R',a,v)
W=lambda a,v:('W',a,v)
CASES=(
 ('stub-B',0x0b,0x22,0x22,0,None,{},(),{},()),
 ('stub-1B',0x1b,0x2a,0x2a,0,None,{},(),{},()),
 ('stub-23',0x23,0xdf52,0xdf52,0,None,{},(),{},()),
 ('stub-2B',0x2b,0xdf51,0xdf51,0,None,{},(),{},()),
 ('03-idle',3,0x976a,0x97d8,5,0x000f,{0xe:0,0xf:0},(R(0xe,0),R(0xf,0)),{0x32:0,0x33:0},()),
 ('13-idle',0x13,0x7391,0x7447,5,0x7000,{0x7000:0},(R(0x7000,0),),{0x30:0},()),
 ('3B-idle',0x3b,0x6e5d,0x6f1e,5,0x5006,{0x5004:0,0x5005:0,0x5006:0},(R(0x5004,0),R(0x5005,0),R(0x5006,0)),{0x30:0,0x31:0,0x32:0},()),
 ('43-idle',0x43,0x8721,0x87a3,4,0x7cfc,{0x7ce0:0,0x7cfc:0},(R(0x7ce0,0),R(0x7cfc,0)),{},()),
 ('03-ack',3,0x976a,0x97d8,5,0x35b5,{0xe:0x80,0xf:0,0x35b5:0},(R(0xe,0x80),R(0xf,0),W(0xe,0x80),R(0x35b5,0)),{0x32:0x80,0x33:0},()),
 ('13-nonzero',0x13,0x7391,0x7447,5,0x7000,{0x7000:2},(R(0x7000,2),),{0x30:2},()),
 ('3B-ack',0x3b,0x6e5d,0x6f1e,5,0x4c44,{0x5004:0,0x5005:2,0x5006:1},(R(0x5004,0),R(0x5005,2),R(0x5006,1),W(0x5006,1),W(0x4c44,0),W(0x5005,2),W(0x4c44,0)),{0x30:0,0x31:2,0x32:1},((0x71,1),(0x75,1))),
 ('43-flag',0x43,0x8721,0x87a3,4,0x7cfc,{0x7ce0:0,0x7cfc:1},(R(0x7ce0,0),R(0x7cfc,1),R(0x7cfc,1),W(0x7cfc,1)),{},((0x7d,0),(0x7c,1),(0x75,1))),
 ('43-status',0x43,0x8721,0x87a3,4,0x7cfc,{0x7ce0:1,0x7cd0:0x42,0x7cfc:0},(R(0x7ce0,1),R(0x7ce0,1),W(0x7ce0,1),R(0x7cd0,0x42),W(0x35b8,0x42),R(0x35b8,0x42),W(0x7ce0,0),R(0x7cfc,0)),{},()),
)

def exercise(step,code,cb):
    total=Counter();digest=hashlib.sha256();per=[]
    for name,vector,handler,reti,saves,last_dp,initial,want,assign,bits in CASES:
        need(code[vector:vector+3]==bytes((2,handler>>8,handler&255)) and code[reti]==0x32,'vector/RETI identity')
        counts=Counter()
        for bank,sp,ie,dps,seed in itertools.product(range(4),(0x6f,0x7f,0xaf,0xf8),(0,0x85),(0,1),(0x35,0x80)):
            c=new_cpu(cb,code,bank,sp,ie,dps,seed);c.pc=vector;c.put(0xe0,seed);c.put(0xf0,seed^255);c.put(0xd0,bank*8|0xc0|(seed.bit_count()&1))
            c.put(0x34,3);c.put(0x47,0x0e)
            before=bytes(c.sfr);ram=bytearray(c.iram);ret=0x4567
            c.push(ret&255);c.push(ret>>8);mem=dict(initial);events=[];peak=sp+2
            @READ
            def rd(_,a,o):
                if a not in mem:return 1
                o[0]=mem[a];events.append(('R',a,o[0]));return 0
            @WRITE
            def wr(_,a,v):mem[a]=v;events.append(('W',a,v));return 0
            c.xread,c.xwrite=rd,wr
            for n in range(256):
                pc=c.pc;need(pc<len(code),'unexpected target')
                status=step(C.byref(c));peak=max(peak,c.get(0x81))
                if status:
                    need(status==-6 and pc==reti and c.pc==ret,'RETI boundary');break
                need(c.iram[sp+1]==ret&255 and c.iram[sp+2]==ret>>8,'active IRQ frame')
            else:raise ValueError('IRQ budget')
            need(events==list(want) and peak-sp==saves+2,'IRQ bus/depth')
            expected=bytearray(before)
            if last_dp is not None and dps:expected[0x84-128]=last_dp&255;expected[0x85-128]=last_dp>>8
            need(bytes(c.sfr)==bytes(expected),'IRQ SFR result')
            for a,v in assign.items():ram[a]=v
            for bit,v in bits:
                a=0x20+bit//8;ram[a]=(ram[a]&~(1<<(bit%8)))|(v<<(bit%8))
            # Stack bytes are consumed, not cleared; no claims about saved stack residue.
            need(bytes(c.iram[:sp+1])==bytes(ram[:sp+1]) and bytes(c.iram[peak+1:])==bytes(ram[peak+1:]),'nonstack IRAM')
            counts['cases']+=1;counts['RETI_boundaries']+=1;counts['instruction_visits']+=n+1;counts['reads']+=sum(k=='R' for k,*_ in events);counts['writes']+=sum(k=='W' for k,*_ in events);counts['DPTR1_changed']+=dps==1 and last_dp is not None;counts['max_stack_bytes']=max(counts['max_stack_bytes'],peak-sp)
            digest.update(repr((name,bank,sp,ie,dps,seed,n,events,bytes(c.iram).hex(),bytes(c.sfr).hex())).encode())
        total.update({k:v for k,v in counts.items() if k!='max_stack_bytes'});total['max_stack_bytes']=max(total['max_stack_bytes'],counts['max_stack_bytes']);per.append({'case':name,'counts':dict(sorted(counts.items()))})
    return {'counts':dict(sorted(total.items())),'fixtures':per,'trace_sha256':digest.hexdigest(),'scope':'explicit synthetic IRQ frame, selected no-event/ack paths on archived C lift; RETI boundary not actual IRQ delivery or hardware restoration proof'}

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
