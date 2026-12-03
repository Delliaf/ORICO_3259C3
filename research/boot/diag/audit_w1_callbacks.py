#!/usr/bin/env python3
"""Offline W1 callback producers and scheduler dispatch prefixes; no device I/O."""
import argparse, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
# Tuple: direct IRAM high byte, final computed JMP PC.
SITES=(((0x41,0xa51a),(0x54,0xa766),(0x56,0xa87c),(0x5e,0xaaa0),(0x4e,0xab25),(0x14,0xabfe),(0x50,0xacce),(0x3f,0xad4b)),((0x1e,0x2403),(0x1a,0x275c)))
# Guard start, jump, nonzero outcome (forced target or RET), XDATA address, pointer high.
GUARDS=(((0xa507,0xa51a,0xad99,0xfd38,0x41),(0xa753,0xa766,0xada9,0xeaab,0x54),(0xab18,0xab25,None,0xea5b,0x4e),(0xabf1,0xabfe,None,0xea5b,0x14)),((0x23f0,0x2403,0x27b5,0xfd38,0x1e),))
SCHED=((0x93c0,0x93c3,0x93eb,0x2c),(0x1e0c,0x1e0f,0x1e37,0x3b))

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    for sub in ('phase2','phase10','phase13','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import dec,ops,pat
    from assemble_w1 import Assembler
    from window1_codec import transform,BANKS,verify_inner
    assert hashlib.sha256((root/'phase10/vm_w1.py').read_bytes()).hexdigest()==VM_HASH
    from vm_w1 import VM
    asm=Assembler(root/'phase2/audit.py');out=[]
    for i,(o,n) in enumerate(BANKS):
        c=transform(raw[o:o+n]);assert verify_inner(c)
        lines=(root/f'phase13/out/bank{i}_W1_LOCAL.asm').read_text().splitlines();assert asm.assemble(lines)==c
        ins={}
        for line in lines:
            line=line.split(';',1)[0].strip()
            if not line:continue
            a,t=line.split(':',1);a=int(a,16);t=t.strip()
            if not t.startswith('.db '):
                k,d,_=dec(c,a);assert d==t;ins[a]=k
        result={'view':i,'pointers':[],'literal_cases':0,'guard_cases':0,'scheduler_cases':0}
        for r,j in SITES[i]:
            assert c[j-7:j+1]==bytes((0x85,r+1,0x82,0x85,r,0x83,0xe4,0x73))
            pairs=[];refs=[]
            for a,k in sorted(ins.items()):
                if c[a]==0x75 and c[a+1]==r and a+3 in ins and c[a+3:a+5]==bytes((0x75,r+1)):
                    pairs.append((a,(c[a+2]<<8)|c[a+5]))
                q=a+1
                for f in pat.findall(ops[c[a]]):
                    if f=='d' and c[q] in (r,r+1):refs.append(a)
                    q+=2 if f in 'wl' else 1
            assert all(t in ins for a,t in pairs)
            paired={b for a,t in pairs for b in (a,a+3)}
            result['pointers'].append({'high':f'{r:02X}','jump':f'{j:04X}','pairs':len(pairs),'targets':sorted({f'{t:04X}' for a,t in pairs}),'unpaired_direct_refs':len(set(refs)-paired)})
            for a,t in pairs:
                for bank in range(4):
                    for ea in (0,1):
                        v=VM(c,d={0x86:0,0xd0:bank<<3,0xa8:ea<<7,r:255,r+1:255})
                        assert v.run(a,stop=a+6)==('stop',a+6)
                        assert v.run(j-7,stop=j)==('stop',j) and v.dp==t and v.a==0
                        assert v.get(0xa8)==ea<<7 and not v.writes
                        result['literal_cases']+=1
        for start,j,forced,addr,r in GUARDS[i]:
            for value in range(256):
                for bank in range(4):
                    v=VM(c,x={addr:value},d={0x86:0,0xd0:bank<<3,0xa8:0x85,r:0x12,r+1:0x34})
                    got=v.run(start,stop=j)
                    if value and forced is None:assert got==('ret',j+1)
                    else:assert got==('stop',j) and v.dp==(forced if value else 0x1234) and v.a==0
                    assert v.get(0xa8)==0x85 and v.reads==[addr] and not v.writes
                    result['guard_cases']+=1
        start,ret,j,r=SCHED[i]
        # Distinct two-stage pointers; stop before JMP, do not execute arbitrary targets.
        for bank in range(4):
            for old in (0x3000,0x3ffc,0xfffc,0xfffe,0xffff):
                for nxt in (0x4000,0xd000,0xfffe,0xffff,0):
                    for target in (0x0000,0x0102,0xffff):
                        a,b=(old+2)&65535,(old+3)&65535;d,e=nxt,(nxt+1)&65535
                        if len({a,b,d,e})!=4:continue
                        v=VM(c,x={a:nxt>>8,b:nxt&255,d:target>>8,e:target&255},d={0x86:0,0xd0:bank<<3,0xa8:0xff,r:old>>8,r+1:old&255})
                        assert v.run(start,stop=j)==('stop',j)
                        assert v.stack==[ret&255,ret>>8] and v.ret==[]
                        assert v.dp==target and v.a==0 and v.get(0xa8)==0x85
                        assert v.get(r)==nxt>>8 and v.get(r+1)==nxt&255
                        assert v.reads==[a,b,d,e] and not v.writes
                        result['scheduler_cases']+=1
        out.append(result)
    return {'baseline_sha256':BASE,'views':out,'scope':'local original W1 instruction prefixes; synthetic memory and split stack, no target execution, IRQ, physical alias or hardware claim'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
