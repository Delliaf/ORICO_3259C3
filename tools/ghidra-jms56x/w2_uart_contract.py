#!/usr/bin/env python3
"""W2 UART latch ownership, init and orphan formatter (explicit TI fixtures)."""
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
from w1_ring_continuous import CPU
from w2_computed_replay import W2,FILES
from w2_cpu_ownership import new_cpu,destination
from w2_irq_cfg import decoded
from w1_nested_frames import BIT_WRITE

HELPERS=(0xdcd9,0xdce4,0xdcef)

def inventory(rows):
    direct={a:sorted(p for p,d in rows.items() if destination(d)==a) for a in (0x98,0x99)}
    bits={a:sorted(p for p,d in rows.items() if d[0] in BIT_WRITE and d[1]==a) for a in range(0x98,0xa0)}
    need(direct=={0x98:[0xa973,0xdcde,0xdce9,0xdcf4],0x99:[0xdce1,0xdcec,0xdcf7]},'UART byte writes')
    need(bits[0x99]==[0xa979] and sum(map(len,bits.values()))==1,'SCON bit writes')
    # SETB bit 99 addresses SCON.1, not the byte SBUF at direct 99.
    need(rows[0xa979]==b'\xd2\x99','TI seed')
    return {'SCON_byte_writers':direct[0x98],'SBUF_byte_writers':direct[0x99],'SCON_bit_writers':bits[0x99]}

def init(step,code,cb):
    count=0
    for bank,dps,ie,seed in itertools.product(range(4),(0,1),(0,0xff),(0,0x55,0xff)):
        c=new_cpu(cb,code,bank,0xa0,ie,dps,seed);c.pc=0xa963
        before=bytes(c.iram);c.put(0x98,seed);c.put(0x99,seed^255)
        for n in range(32):
            if c.pc==0xa985:break
            need(step(C.byref(c))==0,'init step')
        else:raise ValueError('init budget')
        need((c.get(0x98),c.get(0x99),c.get(0xa8),c.get(0x89),c.get(0x8d),c.get(0x8b),c.get(0x87))==(0x52,seed^255,4,0x21,0xf2,0,0x80),'init UART state')
        need(bytes(c.iram)==before and c.get(0x86)==dps and c.get(0x81)==0xa0,'init frame')
        count+=1
    return count

def uart(step,c,entry,delay,frame_sp,stop):
    """Existing translated helper only; external readiness is explicit."""
    c.pc=entry;polls=0;tx=[];status='budget'
    for _ in range(32):
        if c.pc==stop:status='return';break
        if c.pc==entry:
            if delay is None and polls==8:status='wait';break
            if delay==polls:c.put(0x98,c.get(0x98)|2)
            polls+=1
        pc=c.pc;need(step(C.byref(c))==0,'UART step')
        if pc==entry+8:tx.append(c.get(0x99))
        need(c.iram[frame_sp-1]|c.iram[frame_sp]<<8==stop,'UART active frame')
    need(status!='budget','UART budget')
    return status,tx,polls

def senders(step,code,cb):
    counts=Counter()
    for entry,bank,val,delay in itertools.product(HELPERS,range(4),range(256),(0,2,None)):
        c=new_cpu(cb,code,bank,0xa0,0x85,0,0x35);c.iram[bank*8+7]=val;c.put(0x98,0x50);c.put(0x99,val^255);c.push(255);c.push(255)
        state,tx,polls=uart(step,c,entry,delay,0xa2,0xffff)
        if delay is None:need(state=='wait' and not tx and c.get(0x99)==val^255 and c.get(0x81)==0xa2,'withheld TI');counts['wait']+=1
        else:need(state=='return' and tx==[val] and polls==delay+1 and c.get(0x81)==0xa0 and c.get(0x98)==0x50,'send contract');counts['return']+=1
        need(c.get(0xa8)==0x85 and c.get(0xd0)&24==bank*8,'send context');counts['cases']+=1
    return dict(counts)

def formatter(step,code,cb,rows):
    counts=Counter();digest=hashlib.sha256();table=code[0xbdd2:0xbde2];need(table==b'0123456789ABCDEF','hex table')
    for bank,dps,value,delay in itertools.product(range(4),(0,1),range(256),(0,2,None)):
        c=new_cpu(cb,code,bank,0xa0,0x85,dps,0x35);c.put(0xd0,bank*8|0xc0);c.iram[15]=value;c.put(0x98,0x50);c.put(0x99,0x37)
        before=bytes(c.sfr);ram=bytes(c.iram);c.push(255);c.push(255);c.pc=0xc96a;tx=[];reads=[];wait=False;peak=0xa2
        for _ in range(40):
            if c.pc==0xffff:break
            pc=c.pc;d=rows[pc];op=d[0];c.pc+=len(d)
            def acc(v):c.put(0xe0,v);c.put(0xd0,(c.get(0xd0)&254)|(c.get(0xe0).bit_count()&1))
            def rb():return ((c.get(0xd0)>>3)&3)*8
            if op==0xc0:c.push(c.get(d[1]))
            elif op==0x75:c.put(d[1],d[2])
            elif op==0xce:
                i=rb()+6;v=c.iram[i];c.iram[i]=c.get(0xe0);acc(v)
            elif op==0xef:acc(c.iram[rb()+7])
            elif op==0xee:acc(c.iram[rb()+6])
            elif op==0xc4:acc((c.get(0xe0)<<4|c.get(0xe0)>>4)&255)
            elif op==0x54:acc(c.get(0xe0)&d[1])
            elif op==0x90:c.put(0x82+2*dps,d[2]);c.put(0x83+2*dps,d[1])
            elif op==0x93:
                a=(c.get(0x82+2*dps)|(c.get(0x83+2*dps)<<8))+c.get(0xe0);need(0xbdd2<=a<0xbde2,'formatter CODE');reads.append(a);acc(code[a])
            elif op==0xff:c.iram[rb()+7]=c.get(0xe0)
            elif op==0x7f:c.iram[rb()+7]=d[1]
            elif op==0x12:
                ret=c.pc;need(d[1:]==b'\xdc\xe4','formatter call');c.push(ret&255);c.push(ret>>8);peak=max(peak,c.get(0x81))
                state,out,_=uart(step,c,0xdce4,delay,c.get(0x81),ret);tx.extend(out)
                if state=='wait':wait=True;break
            elif op==0xd0:c.put(d[1],c.iram[c.get(0x81)]);c.put(0x81,c.get(0x81)-1)
            elif op==0x22:
                sp=c.get(0x81);c.pc=c.iram[sp-1]|c.iram[sp]<<8;c.put(0x81,sp-2)
            else:raise ValueError(f'unknown orphan instruction {pc:04X}')
            peak=max(peak,c.get(0x81))
        else:raise ValueError('formatter budget')
        want=list(f'{value:02X} '.encode())
        if wait:need(not tx and reads==[0xbdd2+(value>>4)] and c.get(0x81)==0xa5,'formatter wait');counts['wait']+=1
        else:
            need(c.pc==0xffff and c.get(0x81)==0xa0 and tx==want and reads==[0xbdd2+(value>>4),0xbdd2+(value&15)],'formatter return')
            need(c.get(0xd0)&0xfe==before[0xd0-128]&0xfe and c.get(0xa8)==0x85 and c.get(0x86)==dps,'formatter context')
            need(c.iram[14]==value and c.iram[15]==32,'bank1 scratch')
            need(bytes(c.iram[:14])==ram[:14] and bytes(c.iram[16:0xa1])==ram[16:0xa1],'nonstack IRAM')
            counts['return']+=1
        counts['cases']+=1;counts['TX']+=len(tx);counts['CODE_reads']+=len(reads);counts['peak']=max(counts['peak'],peak-0xa0)
        digest.update(repr((bank,dps,value,delay,tx,reads,c.pc,bytes(c.sfr).hex(),bytes(c.iram).hex())).encode())
    return {'counts':dict(counts),'trace_sha256':digest.hexdigest()}

def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with tempfile.TemporaryDirectory() as td,zipfile.ZipFile(archive) as z:
        root=Path(td);rows=decoded(z,code,root)
        for n,p in FILES.items():(root/n).write_bytes(z.read(p))
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        return {'inventory':inventory(rows),'init_cases':init(step,code,cb),'senders':senders(step,code,cb),'formatter':formatter(step,code,cb,rows),'scope':'classified software writes; explicit UART TI input; orphan opcode subset plus archived lift; no physical UART or entry reachability proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
