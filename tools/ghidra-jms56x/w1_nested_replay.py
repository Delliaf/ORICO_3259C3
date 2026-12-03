#!/usr/bin/env python3
"""Check conditional W1 static frame contracts on the archived machine-code C lift."""
import argparse
from collections import Counter
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import tempfile
import zipfile
from w1_callback_interleave import KINDS, need, sha
from w1_ring_continuous import CPU, READ, WRITE, compile_lift, load_private
from w1_nested_frames import analyze, flow


def replay(code, rows, step, bank):
    strict,st=analyze(rows);isolated,iso=analyze(rows,True)
    need(set(st)<=set(iso),'strict subset')
    cb=(C.c_uint8*len(code)).from_buffer_copy(code);counts=Counter();digest=hashlib.sha256();nested_ops=set();peaks=Counter()
    for entry,contract in sorted(iso.items()):
        for rb,seed,ie in itertools.product(range(4),(0,0x35,0x80,0xff),(0,0x80)):
            cpu=CPU();cpu.code=cb;cpu.code_size=len(code);cpu.pc=entry
            for i in range(256):cpu.iram[i]=(i*17+seed+(i>>2))&255
            for i in range(128):cpu.sfr[i]=(i*29+seed)&255
            cpu.put(0xd0,rb*8|(seed.bit_count()&1));cpu.put(0xe0,seed);cpu.put(0x81,0xa2);cpu.put(0xa8,ie)
            cpu.iram[0xa1]=0xff;cpu.iram[0xa2]=0xff
            frames=[(0xa2,0xffff)];mem={};events=[];peak=0;deep=0;path=[]
            @READ
            def rd(_,a,o):
                v=mem.get(a,(a*29+(a>>8)*17+seed)&255);o[0]=v;events.append(('R',a,v));return 0
            @WRITE
            def wr(_,a,v):
                if entry in st:return 1
                mem[a]=v;events.append(('W',a,v));return 0
            cpu.xread,cpu.xwrite=rd,wr
            for n in range(1000):
                if cpu.pc==0xffff:break
                pc=cpu.pc;need(pc in rows,'unclassified execution');d=bytes.fromhex(rows[pc]['bytes']);op=d[0];k,t=flow(pc,d);sp=cpu.get(0x81)
                need(sp>=frames[-1][0],'frame depth');path.append(pc)
                # These contexts are synthetic CPU register and XDATA states, not hardware.
                if k=='call':frames.append((sp+2,pc+len(d)));deep=max(deep,len(frames)-1)
                if k=='ret':
                    frame_sp,ret=frames[-1];need(sp==frame_sp,'RET at wrong SP')
                status=step(C.byref(cpu),bank)
                if status!=0:
                    need(status==-4 and op in (0x83,0x93),'unexpected lift fault')
                    addr=((pc+1 if op==0x83 else cpu.get(0x82)|cpu.get(0x83)<<8)+cpu.get(0xe0))&65535
                    need(addr>=len(code),'CODE fault within view')
                    counts['fault_cases']+=1;counts[f'fault_{status}']+=1;break
                counts['retired_steps']+=1;peak=max(peak,cpu.get(0x81)-0xa2)
                if k=='call':need(cpu.pc==t and cpu.get(0x81)==sp+2,'CALL transfer')
                if k=='ret':
                    need(cpu.pc==ret and cpu.get(0x81)==sp-2,'RET transfer');frames.pop();counts['RET']+=1
                for fsp,expected in frames:
                    need(cpu.iram[fsp-1]|cpu.iram[fsp]<<8==expected,'active frame overwritten')
                need(peak<=contract['peak'] and deep<=contract['call_depth'],'static bound exceeded')
                if contract['call_depth']:nested_ops.add(op)
            else:raise ValueError('step budget')
            if cpu.pc==0xffff:
                need(not frames and cpu.get(0x81)==0xa0,'top-level frame')
                counts['completed']+=1;counts['strict_completed']+=entry in st;counts['nested_completed']+=bool(contract['call_depth']);peaks[peak]+=1
            else:need(status!=0,'nonreturn without fault')
            counts['cases']+=1;counts['strict_cases']+=entry in st;counts['nested_cases']+=bool(contract['call_depth'])
            counts['xdata_reads']+=sum(k=='R' for k,*_ in events);counts['xdata_writes']+=sum(k=='W' for k,*_ in events)
            digest.update(repr((entry,rb,seed,ie,status,path,events,cpu.pc,bytes(cpu.iram).hex(),bytes(cpu.sfr).hex())).encode())
    need(counts['completed']+counts['fault_cases']==counts['cases'],'case accounting')
    return {'bank':bank,'counts':dict(sorted(counts.items())),'observed_peak_histogram':dict(sorted(peaks.items())), 'nested_opcode_count':len(nested_ops),'trace_sha256':digest.hexdigest(),'static_strict':strict,'static_isolated':isolated}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();codes,sources=load_private(a.archive,a.backup)
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(a.archive) as z:
        step=compile_lift(sources,Path(td));out=[]
        for b,code in enumerate(codes):
            decoded=z.read(f'local_only/decoded_bank{b}.bin');need(decoded[:-4]==code,'decoded view')
            rows={};pos=0
            for r in map(json.loads,z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()):
                data=bytes.fromhex(r['bytes']);need(r['offset']==pos and decoded[pos:pos+len(data)]==data,'classification')
                if r['kind'] in KINDS:rows[pos]=r
                pos+=len(data)
            need(pos==len(code)+4,'coverage');out.append(replay(code,rows,step,b))
    print(json.dumps({'views':out,'scope':'static normal-return frame bounds checked on archived C lift with synthetic register/XDATA state; fault cases excluded; no physical ABI/IRQ proof'},sort_keys=True))
if __name__=='__main__':main()
