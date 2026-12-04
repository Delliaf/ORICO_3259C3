#!/usr/bin/env python3
"""W2 actual callback caller prefixes and literal producer inventory, local C lift."""
import argparse
from collections import Counter, defaultdict
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from w2_computed_replay import W2,FILES,execute
from w1_callback_interleave import ARCHIVE,BACKUP,RAW,need,sha
from w1_ring_continuous import CPU

# entry, actual transfer, source pair, copied pair, gate bit, skip boundary
SITES=((0x6a76,0x6a80,0x58,0x56,None,None),(0x6a83,0x6a90,0x5c,0x5a,0x0f,0x6a93),
       (0x7710,0x771a,0x54,0x52,None,None),(0x7a08,0x7a12,0x54,0x52,None,None),
       (0x7cc0,0x7ccd,0x60,0x5e,0x13,0x7cd0),(0x7cd0,0x7cda,0x68,0x66,None,None),
       (0x7cdd,0x7cea,0x6c,0x6a,0x10,0x7ced),(0x892c,0x8939,0x54,0x52,0x11,0x893c),
       (0xd228,0xd232,0x54,0x52,None,None))

def audit(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65] and sha(code)==W2,'W2 identity');cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    with zipfile.ZipFile(archive) as z:
        sources={n:z.read(p) for n,p in FILES.items()}
        asm=z.read('phase15/out/w2_LOCAL.asm').decode().splitlines();instructions={int(l[:4],16):l[6:] for l in asm if len(l)>6 and l[4:6]==': ' and not l[6:].startswith('.')}
    transfers={p for p,s in instructions.items() if s in ('LCALL 0x5AE6','LJMP 0x5AE6')}
    need(transfers=={s[1] for s in SITES} and all(code[p] in (2,18) and code[p+1:p+3]==b'\x5a\xe6' for p in transfers),'caller inventory')
    pairs={s[2] for s in SITES};literals=defaultdict(list);paired=set()
    for p,s in instructions.items():
        if p+3 in instructions and code[p:p+1]==b'\x75' and code[p+3:p+4]==b'\x75' and code[p+1] in pairs and code[p+4]==code[p+1]+1:
            a=code[p+1];v=code[p+2]*256+code[p+5];need(v in instructions,'literal boundary');literals[a].append(v);paired.update((p,p+3))
    direct_other=Counter()
    for p,s in instructions.items():
        # Explicit MOV destination inventory only; indirect/alias writes unknown.
        if p not in paired:
            for a in pairs:
                for d in (a,a+1):
                    if s.startswith(f'MOV 0x{d:02X},'):direct_other[a]+=1
    inventory=[{'pair':f'{a:02X}/{a+1:02X}','literal_sites':len(literals[a]),'distinct_literal_targets':len(set(literals[a])),'unpaired_direct_MOV_destinations':direct_other[a]} for a in sorted(pairs)]
    counts=Counter();digest=hashlib.sha256();per_site=[]
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for n,v in sources.items():(root/n).write_bytes(v)
        lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+td,str(root/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));step=dll.w2_step;step.argtypes=[C.POINTER(CPU)];step.restype=C.c_int
        for entry,call,pair,copy,gate,skip in SITES:
            local=Counter();tail=code[call]==2
            for target,bank,dps,sp,ie,enabled in itertools.product(sorted(set(literals[pair])|{0,0xffff}),range(4),range(2),(0x5f,0xaf),(0,0x80),(0,1) if gate is not None else (1,)):
                alt=target^0x55aa;d={pair:target>>8,pair+1:target&255,copy:0x12,copy+1:0x34}
                if gate is not None:d[0x20+gate//8]=(1<<(gate%8)) if enabled else 0
                c,n,e,r,out=execute(step,code,cb,entry,bank,sp,ie,dps,direct=d,dp1=alt,terminal=skip if not enabled else None)
                overlap=enabled and not tail and sp==0x5f and pair==0x60
                expected_pair=(((call+3)&255)<<8)|((call+3)>>8) if overlap else target
                need(not e and not r and c.get(0xa8)==ie and c.get(0x86)==dps and c.ptr(pair)==expected_pair,'caller state')
                local['source_frame_overlap']+=bool(overlap)
                local['source_changed']+=expected_pair!=target
                if not enabled:
                    need(out=='guard' and c.pc==skip and c.get(0x81)==sp and c.ptr(copy)==0x1234,'gate bypass');local['guard_bypass']+=1
                else:
                    need(out==0x5aeb and c.pc==(alt if dps else target) and c.ptr(copy)==target and c.get(0x81)==sp+(0 if tail else 2),'dispatch')
                    need(c.iram[bank*8+2]==target>>8 and c.iram[bank*8+1]==target&255,'R2:R1')
                    if not tail:need(c.iram[sp+1]==(call+3)&255 and c.iram[sp+2]==(call+3)>>8,'LCALL frame')
                    local['tail_dispatch' if tail else 'call_dispatch']+=1;local['DPS1_alternate']+=dps==1
                local['cases']+=1;local['steps']+=n;digest.update(repr((call,target,bank,dps,sp,ie,enabled,c.pc,c.get(0x81),n)).encode())
            counts.update(local);per_site.append({'site':f'{call:04X}','pair':f'{pair:02X}/{pair+1:02X}','counts':dict(sorted(local.items()))})
    return {'pairs':inventory,'sites':per_site,'counts':dict(sorted(counts.items())),'trace_sha256':digest.hexdigest(),'scope':'actual local callback prefixes and adjacent literal producer inventory; supplied pair and gate, DPS1 conditional alternate, no target-body or global producer/IRQ proof'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
