#!/usr/bin/env python3
"""Compose original-derived W2 copies and one explicit IRQ at EA-visible boundaries."""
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
from w2_irq_events import VECTORS,POLL,oracle

# Actual handler event fixtures that exercise bank1 scratch or preserve it.
IRQ={3:{0xe:0,0xf:1},0x13:{0x7000:1,0x7018:2,0x7096:0x42,0x7097:0x81,**{0x4b00+i:1<<i for i in range(4)},**{0x634c+i:0x80>>i for i in range(4)}},0x3b:{0x5004:2,0x5005:0,0x5006:0},0x43:{0x7ce0:1,0x7cd0:0x42,0x7cfc:0}}
ALT={3:0x414c,0x13:0x1008,0x3b:0x4157,0x43:0x4100}


def exercise(step,code,cb):
    counts=Counter();digest=hashlib.sha256();per={}
    for entry,bank,ie,dps,length,vec,cut in itertools.product((0xab00,0xab1c),range(4),(0,0x85),(0,1),(1,2,0),IRQ,('entry','saved-EA','restored-EA','none')):
        n=length or 256;src=0x4100;dst=0x5200;sp=0xa0
        c=new_cpu(cb,code,bank,sp,ie,dps,0x35);c.pc=entry;c.push(0xff);c.push(0xff)
        for r,v in ((3,length),(4,dst>>8),(5,dst&255),(6,src>>8),(7,src&255)):c.iram[bank*8+r]=v
        c.put(0x98,0x40);c.put(0x99,0x37)
        last=entry+(0x1b if entry==0xab00 else 0x1c);cuts={'entry':entry,'saved-EA':entry+2,'restored-EA':last}
        eligible=[];copy_events=[];irq_events=[];in_irq=False;injected=False;denied=False;peak=sp+2;visits=0
        mem={a:(a*17+(a>>8)*29)&255 for start in {src,ALT[vec]} for a in range(start,start+n)};mem.update(IRQ[vec]);initial=dict(mem)
        @READ
        def rd(_,a,o):
            if a not in mem:return 1
            o[0]=mem[a];(irq_events if in_irq else copy_events).append(('R',a,o[0]));return 0
        @WRITE
        def wr(_,a,v):mem[a]=v;(irq_events if in_irq else copy_events).append(('W',a,v));return 0
        c.xread,c.xwrite=rd,wr
        for _ in range(2400):
            pc=c.pc
            if pc==0xffff:break
            if c.get(0xa8)&128:eligible.append(pc)
            if cut!='none' and pc==cuts[cut]:
                if not c.get(0xa8)&128:denied=True
                else:
                    need(not injected,'duplicate injection');injected=True;in_irq=True
                    before=bytes(c.sfr);ram=bytearray(c.iram);pre=c.get(0x81);c.push(pc&255);c.push(pc>>8);c.pc=vec
                    want,expected,xend,last_dp=oracle(vec,mem,ram);frames=[(pre+2,pc)]
                    for i in range(256):
                        p=c.pc;op=code[p];oldsp=c.get(0x81)
                        if p in POLL:c.put(0x98,c.get(0x98)|2)
                        if op==0x12:
                            t=int.from_bytes(code[p+1:p+3],'big');irq_events.append(('L',t,0));frames.append((oldsp+2,p+3))
                        if op in (0x22,0x32):need(oldsp==frames[-1][0],'IRQ return SP')
                        status=step(C.byref(c));visits+=1;peak=max(peak,c.get(0x81))
                        if p in (0xdce1,0xdcec):irq_events.append(('U',0x99,c.get(0x99)))
                        if op==0x12:need(c.pc==t and c.get(0x81)==oldsp+2,'IRQ CALL')
                        if op in (0x22,0x32):need(c.pc==frames.pop()[1] and c.get(0x81)==oldsp-2,'IRQ RET')
                        for fs,r in frames:need(c.iram[fs-1]|c.iram[fs]<<8==r,'IRQ frame')
                        if status:
                            need(status==-6 and p==VECTORS[vec][1] and c.pc==pc and not frames,'IRQ RETI');break
                    else:raise ValueError('IRQ budget')
                    need(irq_events==want and mem==xend and c.get(0x81)==pre,'IRQ oracle')
                    # No model of real interrupt delivery: restore only the simulated execution PC via RETI.
                    need(c.get(0x86)==before[6] and c.get(0xa8)==before[0xa8-128] and c.get(0xd0)==before[0xd0-128],'IRQ selector/IE/PSW')
                    need(bytes(c.iram[:pre+1])==bytes(expected[:pre+1]),'IRQ nonstack IRAM');in_irq=False
            op=code[pc];a=None
            if op==0x93:a=(c.get(0x84)|c.get(0x85)<<8)+c.get(0xe0);a&=65535
            if op in (0x93,0xe0,0xf0):need(not c.get(0xa8)&128,'copy EA guard')
            need(step(C.byref(c))==0,'copy step');visits+=1;peak=max(peak,c.get(0x81))
            if op==0x93:copy_events.append(('C',a,c.get(0xe0)))
            need(c.iram[sp+1]==255 and c.iram[sp+2]==255,'copy caller frame')
        else:raise ValueError('copy budget')
        changed=bool(injected and cut in ('entry','saved-EA') and bank==1 and vec!=0x43);actual_src=ALT[vec] if changed else src
        want=[]
        for i in range(n):
            a=actual_src+i;v=initial[a] if entry==0xab00 else code[a];want.extend((('R' if entry==0xab00 else 'C',a,v),('W',dst+i,v)))
        need(copy_events==want and all(mem[dst+i]==want[2*i+1][2] for i in range(n)),'copy oracle')
        need(eligible==([entry,entry+2,last] if ie&128 else []),'EA-visible boundaries')
        need(injected==bool(ie&128 and cut!='none') and denied==bool(not ie&128 and cut!='none'),'EA-only admission model')
        need(c.get(0x81)==sp and c.get(0xa8)==ie and c.get(0x86)==0,'copy return')
        counts['cases']+=1;counts['injected']+=injected;counts['EA_denied']+=denied;counts['changed_source']+=changed;counts['different_payload']+=changed and any(want[2*i+1][2]!=(initial[src+i] if entry==0xab00 else code[src+i]) for i in range(n));counts['visits']+=visits;counts['copy_bytes']+=n;counts['EA_visible_boundary_visits']+=len(eligible);counts['max_stack']=max(counts['max_stack'],peak-sp)
        v=per.setdefault(f'{vec:02X}',Counter());v['injected']+=injected;v['changed_source']+=changed
        digest.update(repr((entry,bank,ie,dps,length,vec,cut,copy_events,irq_events,bytes(c.sfr).hex(),bytes(c.iram).hex())).encode())
    return {'counts':dict(sorted(counts.items())),'vectors':{k:dict(sorted(v.items())) for k,v in per.items()},'trace_sha256':digest.hexdigest(),'scope':'explicit single IRQ at EA-visible copy boundaries; no interrupt controller, priority, real bank1 caller, or physical timing proof'}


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
