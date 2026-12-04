#!/usr/bin/env python3
"""Close the classified direct IRQ graph against executed event fixtures, without IRQ delivery assumptions."""
import argparse
import csv
import ctypes as C
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from w1_callback_interleave import ARCHIVE,BACKUP,RAW,need,sha
from w1_nested_frames import flow,COND,BIT_WRITE
from w2_cpu_ownership import destination
from w2_computed_replay import W2,FILES
import w2_irq_events as irq
from w1_ring_continuous import CPU


def decoded(z,code,root):
    p=root/'decoder.py';p.write_bytes(z.read('phase2/audit.py'))
    spec=importlib.util.spec_from_file_location('owner_local_decoder',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    rows={};occupied=set()
    def add(pc,n,target):
        need(pc not in rows and pc+n<=len(code) and not occupied.intersection(range(pc,pc+n)),'instruction bounds')
        d=code[pc:pc+n];k,t=flow(pc,d)
        if k in ('call','jump','cond'):need(t==target,'encoded direct target')
        rows[pc]=d;occupied.update(range(pc,pc+n))
    for line in z.read('phase15/out/w2_LOCAL.asm').decode().splitlines():
        if line[4:6]!=': ' or line[6:].startswith('.'):continue
        pc=int(line[:4],16);n,s,t=m.dec(code,pc);need(s==line[6:],'archive decoder disagreement');add(pc,n,t)
    need(len(rows)==28953,'main count')
    for r in csv.DictReader(z.read('phase16/out/w2_orphans.csv').decode().splitlines()):
        pc=int(r['start'],16);end=int(r['end_exclusive'],16);count=0
        while pc<end:
            n,s,t=m.dec(code,pc);need(s not in ('DB','RESERVED'),'orphan decode');add(pc,n,t);pc+=n;count+=1
        need(pc==end and count==int(r['instructions']),'orphan extent')
    need(len(rows)==29363,'full count');return rows


def closure(rows,vec,reti):
    todo=[(vec,2,())];seen=set();pcs=set();edges=set();calls=set();peak=2
    while todo:
        state=todo.pop()
        if state in seen:continue
        need(len(seen)<4096,'closure budget');seen.add(state);pc,depth,frames=state
        need(pc in rows and 2<=depth<=64 and len(frames)<=8,'closure state')
        d=rows[pc];op=d[0];pcs.add(pc);k,t=flow(pc,d);fall=pc+len(d);peak=max(peak,depth)
        need(op not in (0x73,0xa5) and destination(d)!=0x81,'unknown flow or explicit SP write')
        if op==0xc0:depth+=1
        elif op==0xd0:depth-=1;need(depth>=(frames[-1][1] if frames else 2),'POP crossed frame')
        if op==0x32:need(pc==reti and depth==2 and not frames,'RETI stack');continue
        if k=='ret':
            need(frames and depth==frames[-1][1],'RET frame');todo.append((frames[-1][0],depth-2,frames[:-1]))
        elif k=='call':
            calls.add(t);todo.append((t,depth+2,frames+((fall,depth+2),)))
        elif k=='cond':
            for x in (t,fall):edges.add((pc,x));todo.append((x,depth,frames))
        else:todo.append((t,depth,frames))
    return pcs,edges,calls,peak,len(seen)


def ownership(rows,graphs):
    psw={p:d for p,d in rows.items() if destination(d)==0xd0};rs=[p for p,d in rows.items() if d[0] in BIT_WRITE and d[1] in (0xd3,0xd4)]
    literal={0x6e67,0x739b,0x9774,0xc96c};restores={0x6f14,0x743d,0x879b,0x97ce,0xc98b}
    need(set(psw)==literal|restores and not rs,'PSW ownership inventory')
    need(all(psw[p]==bytes((0x75,0xd0,8)) for p in literal) and all(psw[p]==bytes((0xd0,0xd0)) for p in restores),'PSW write identity')
    bodies={p for start,end in irq.VECTORS.values() for p in rows if start<=p<=end}
    orphan={p for p in rows if 0xc96a<=p<=0xc98d};incoming=[];orphan_incoming=[]
    for pc,d in rows.items():
        if pc in bodies:continue
        op=d[0];k,t=flow(pc,d);fall=pc+len(d)
        if op in (0x32,0x73,0xa5) or k=='ret':continue
        successors=(t,fall) if k in ('cond','call') else (t,)
        for q in successors:
            if q in bodies:incoming.append((pc,q))
            if q in orphan and pc not in orphan:orphan_incoming.append((pc,q))
    need(set(incoming)=={(v,s) for v,(s,e) in irq.VECTORS.items()},'external direct handler entry')
    need(not any({0xab00,0xab1c}&g[0] for g in graphs.values()),'copy inside IRQ direct closure')
    need(not orphan_incoming,'orphan logger incoming direct edges')
    return {'orphan_bank1_set_restore':['C96C','C98B'],'orphan_external_direct_entries':len(orphan_incoming),'literal_bank1_sites':[f'{p:04X}' for p in sorted(literal)],'PSW_pop_sites':[f'{p:04X}' for p in sorted(restores)],'RS_bit_write_sites':len(rs),'external_direct_handler_entries':len(incoming),'copy_entries_in_direct_IRQ_closure':0}


def extras():
    # Nonzero status bits ignored by the normal event branches; distinguish JZ from bit guards.
    yield 3,{0xe:0,0xf:2,9:0xab,0x35b5:0,0x48:8,0x4b:128,0x42:0x25},3,0,0x0e
    yield 0x3b,{0x5004:1,0x5005:1,0x5006:2},3,0,0x0e
    yield 0x43,{0x7ce0:2,0x7cfc:2,0x7cd0:0,0x7cd4:0,0x35b3:0x20},3,0,0x0e


def replay(step,code,cb,graphs):
    pcs=set();edges=set();calls=set()
    def tracked(ptr):
        c=C.cast(ptr,C.POINTER(CPU)).contents;pc=c.pc;op=code[pc];status=step(ptr);pcs.add(pc)
        if op in COND:edges.add((pc,c.pc))
        if op==0x12:calls.add(c.pc)
        return status
    baseline=irq.exercise(tracked,code,cb)
    need(baseline['trace_sha256']=='352b888ad3adc096ef9868b8e3db65d1ecdd00b00080c57ae435eb5f0086f020','prior replay identity')
    p0=set(pcs);e0=set(edges);f=irq.fixtures
    try:irq.fixtures=extras;extra=irq.exercise(tracked,code,cb)
    finally:irq.fixtures=f
    wantp=set().union(*(g[0] for g in graphs.values()));wante=set().union(*(g[1] for g in graphs.values()));wantc=set().union(*(g[2] for g in graphs.values()))
    need(pcs<=wantp and edges<=wante and calls<=wantc,'execution outside direct closure')
    return {'baseline_trace_sha256':baseline['trace_sha256'],'extra_trace_sha256':extra['trace_sha256'],'extra_cases':extra['counts']['cases'],'extra_complete':extra['counts']['complete'],'static_instructions':len(wantp),'static_conditional_edges':len(wante),'static_nested_helpers':len(wantc),'baseline_instructions':len(p0),'baseline_conditional_edges':len(e0),'combined_instructions':len(pcs),'combined_conditional_edges':len(edges),'combined_nested_helpers':len(calls),'missing_instructions':len(wantp-pcs),'missing_conditional_edges':len(wante-edges),'missing_helpers':len(wantc-calls)}


def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(archive) as z:
        root=Path(td);rows=decoded(z,code,root);graphs={v:closure(rows,v,e) for v,(s,e) in irq.VECTORS.items()};own=ownership(rows,graphs)
        for n,p in FILES.items():(root/n).write_bytes(z.read(p))
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        cov=replay(step,code,cb,graphs)
    return {'coverage':cov,'ownership':own,'views':{f'{v:02X}':{'instructions':len(g[0]),'conditional_edges':len(g[1]),'helpers':len(g[2]),'static_stack_peak_including_IRQ_frame':g[3],'context_states':g[4]} for v,g in graphs.items()},'scope':'classified explicit direct IRQ closure and finite event replay; no computed/unknown entry, real reset or asynchronous delivery proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
