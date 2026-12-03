#!/usr/bin/env python3
"""Explicit UART/IRQ interleavings on original-derived W2 lift, not hardware delivery."""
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
from w2_uart_contract import HELPERS
from w2_irq_events import VECTORS,POLL,TX,oracle

FIX={3:{0xe:0,0xf:1},0x3b:{0x5004:2,0x5005:0,0x5006:0},0x43:{0x7ce0:1,0x7cd0:0x42,0x7cfc:0}}
CUTS=(0,2,5,8,10)

def exercise(step,code,cb):
    counts=Counter();digest=hashlib.sha256();per={}
    for entry,bank,ie,vec,cut,grant in itertools.product(HELPERS,range(4),(0,0x85),FIX,CUTS,(False,True)):
        c=new_cpu(cb,code,bank,0xa0,ie,0,0x35);c.pc=entry;c.iram[bank*8+7]=0xa6;c.put(0x98,0x52);c.put(0x99,0x37);c.push(255);c.push(255)
        mem=dict(FIX[vec]);events=[];transmits=[];polls=0;injected=False;irq_wait=False;fg_wait=False;ready=1;fg_sample=0;stale=False
        @READ
        def rd(_,a,o):
            if a not in mem:return 1
            o[0]=mem[a];events.append(('R',a,o[0]));return 0
        @WRITE
        def wr(_,a,v):mem[a]=v;events.append(('W',a,v));return 0
        c.xread,c.xwrite=rd,wr
        for _ in range(64):
            pc=c.pc
            if pc==0xffff:break
            if pc==entry+cut and not injected and ie&128:
                injected=True;pre=c.get(0x81);old=bytes(c.sfr);ram=bytearray(c.iram);want,expected,xend,last=oracle(vec,mem,ram)
                c.push(pc&255);c.push(pc>>8);c.pc=vec;frames=[(pre+2,pc)];ipolls=0
                for i in range(128):
                    p=c.pc;op=code[p];sp=c.get(0x81)
                    if p in POLL:
                        if not c.get(0x98)&2 and grant and ipolls==0:
                            c.put(0x98,c.get(0x98)|2);ready+=1
                        if ipolls==8:irq_wait=True;break
                        ipolls+=1
                    if op==0x12:
                        t=int.from_bytes(code[p+1:p+3],'big');events.append(('L',t,0));frames.append((sp+2,p+3))
                    if op in (0x22,0x32):need(sp==frames[-1][0],'IRQ RET SP')
                    status=step(C.byref(c))
                    if p in TX:
                        v=c.get(0x99);events.append(('U',0x99,v));transmits.append(('irq',v,ready))
                    if op in (0x22,0x32):need(c.pc==frames.pop()[1] and c.get(0x81)==sp-2,'IRQ RET address')
                    for fs,r in frames:need(c.iram[fs-1]|c.iram[fs]<<8==r,'IRQ frame')
                    if status:
                        need(status==-6 and p==VECTORS[vec][1] and c.pc==pc and not frames,'IRQ exit');break
                else:raise ValueError('IRQ budget')
                if irq_wait:
                    j=next(i for i,e in enumerate(want) if e[0]=='U');need(events==want[:j],'IRQ wait prefix');break
                need(events==want and mem==xend and c.get(0x81)==pre,'IRQ events')
                need(c.get(0xe0)==old[0xe0-128] and c.get(0xd0)==old[0xd0-128] and c.get(0xa8)==ie,'IRQ restored sampled ACC/PSW/IE')
                need(bytes(c.iram[:pre+1])==bytes(expected[:pre+1]),'IRQ nonstack IRAM')
            if pc==entry:
                if polls==8:fg_wait=True;break
                fg_sample=ready if c.get(0x98)&2 else 0;polls+=1
            need(step(C.byref(c))==0,'foreground step')
            if pc==entry+8:
                prior=bool(transmits and transmits[-1][0]=='irq')
                stale=prior and fg_sample>0
                transmits.append(('fg',c.get(0x99),ready))
            need(c.iram[0xa1]==255 and c.iram[0xa2]==255,'foreground frame')
        else:raise ValueError('foreground budget')
        # Independent outcome oracle: transmitting IRQ before foreground sample consumes TI;
        # at the middle cuts, foreground continues using the earlier sampled ready bit.
        txirq=vec!=0x43;active=bool(ie&128);want_irq_wait=active and txirq and cut in (8,10) and not grant
        want_fg_wait=active and txirq and cut==0
        want_stale=active and txirq and cut in (2,5,8) and not want_irq_wait
        need((irq_wait,fg_wait,stale)==(want_irq_wait,want_fg_wait,want_stale),'outcome oracle')
        if not (irq_wait or fg_wait):need(c.pc==0xffff and c.get(0x81)==0xa0,'foreground return')
        fg=[v for who,v,e in transmits if who=='fg'];irq=[v for who,v,e in transmits if who=='irq']
        value=0x4c if vec==3 else 0x57
        want_fg=[] if (want_fg_wait or (want_irq_wait and cut==8)) else [value if active and txirq and bank==1 and cut!=10 and not irq_wait else 0xa6]
        want_irq=[value] if active and txirq and not want_irq_wait else []
        need(fg==want_fg and irq==want_irq,'TX oracle')
        outcome='irq_wait' if irq_wait else 'fg_wait' if fg_wait else 'complete'
        counts['cases']+=1;counts[outcome]+=1;counts['injected']+=injected;counts['stale_sample_TX']+=stale;counts['same_ready_epoch_TX']+=stale and len(transmits)==2 and transmits[0][2]==transmits[1][2] and ready==1;counts['changed_foreground_byte']+=bool(fg and fg[0]!=0xa6)
        v=per.setdefault(str(cut),Counter());v[outcome]+=1;v['stale_sample_TX']+=stale
        digest.update(repr((entry,bank,ie,vec,cut,grant,events,transmits,c.pc,bytes(c.sfr).hex(),bytes(c.iram).hex())).encode())
    return {'counts':dict(sorted(counts.items())),'cuts':{k:dict(sorted(v.items())) for k,v in per.items()},'trace_sha256':digest.hexdigest(),'scope':'explicit EA-only IRQ insertion, synthetic TI grants, original-derived C lift; no physical UART buffering, IRQ priority or reachability proof'}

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
