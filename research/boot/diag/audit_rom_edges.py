#!/usr/bin/env python3
"""Offline direct control-flow closure and W1 SFR callback witness."""
import argparse, collections, csv, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    for sub in ('phase2','phase10','phase13','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import dec,ops,pat
    from assemble_w1 import Assembler
    from window1_codec import transform, BANKS, verify_inner
    assert hashlib.sha256((root/'phase10/vm_w1.py').read_bytes()).hexdigest()==VM_HASH
    from vm_w1 import VM
    asm=Assembler(root/'phase2/audit.py')
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    result={'baseline_sha256':BASE,'views':{},'scope':'classified instruction boundaries; local SFR writer/consumer fragments, no global reachability, IRQ or physical mapping proof'}
    for name,c,p in [(f'w1b{i}',transform(raw[o:o+n]),root/f'phase13/out/bank{i}_W1_LOCAL.asm') for i,(o,n) in enumerate(BANKS)]+[('w2',w,root/'phase15/out/w2_LOCAL.asm')]:
        if name.startswith('w1'):assert verify_inner(c)
        lines=p.read_text().splitlines();assert asm.assemble(lines)==c
        ins={};occupied=set()
        for l in lines:
            l=l.split(';',1)[0].strip()
            if not l:continue
            a,t=l.split(':',1);a=int(a,16);t=t.strip()
            if t.startswith('.db '):continue
            n,d,_=dec(c,a);assert t==d and not occupied.intersection(range(a,a+n));ins[a]=n;occupied.update(range(a,a+n))
        if name=='w2':
            with (root/'phase16/out/w2_orphans.csv').open() as f:
                for row in csv.DictReader(f):
                    a,b=int(row['start'],16),int(row['end_exclusive'],16)
                    while a<b:
                        n,t,_=dec(c,a);assert asm.encode(a,t)==c[a:a+n] and not occupied.intersection(range(a,a+n));ins[a]=n;occupied.update(range(a,a+n));a+=n
                    assert a==b
        direct=collections.Counter();missing=[];jumps=[];refs=[];pairs=[];consumers=[]
        for a in sorted(ins):
            n,t,target=dec(c,a);op=c[a];k=a+1
            if target is not None:
                direct[t.split()[0]]+=1
                if target not in ins:missing.append((a,target))
            if op==0x73:
                jumps.append(a)
                for r in (0xa2,0xb2):
                    if a>=7 and all(z in ins for z in (a-7,a-4,a-1)) and c[a-7:a]==bytes((0x85,r,0x82,0x85,r+1,0x83,0xe4)):
                        consumers.append((a,r))
            for f in pat.findall(ops[op]):
                v=c[k];k+=2 if f in 'wl' else 1
                if f=='d' and v in (0xa2,0xa3,0xb2,0xb3):refs.append((a,t))
            if op==0x75 and c[a+1] in (0xa3,0xb3) and a+3 in ins and c[a+3]==0x75 and c[a+4]==c[a+1]-1:
                pairs.append((a,c[a+1]-1,(c[a+2]<<8)|c[a+5]))
        assert not missing and all(t in ins for a,r,t in pairs)
        replay=0
        for a,r,t in pairs:
            for bank in range(4):
                for ea in (0,1):
                    v=VM(c,d={0x86:0,0xd0:bank<<3,0xa8:ea<<7,r:0xff,r+1:0xff})
                    assert v.run(a,stop=a+6)==('stop',a+6)
                    assert (v.get(r+1)<<8)|v.get(r)==t and not v.writes
                    for j,rr in consumers:
                        if r!=rr:continue
                        assert v.run(j-7,stop=j)==('stop',j)
                        assert v.dp==t and v.a==0 and v.get(0xa8)==ea<<7 and not v.writes
                        replay+=1
        paired_sites={b for a,r,t in pairs for b in (a,a+3)}
        result['views'][name]={'instructions':len(ins),'direct_edges':dict(direct),'external_or_nonboundary_direct_targets':len(missing),'computed_jump_sites':[f'{a:04X}' for a in jumps],'literal_sfr_pairs':len(pairs),'distinct_pair_targets':len({(r,t) for a,r,t in pairs}),'direct_sfr_reference_sites':len(refs),'nonpair_references':[f'{a:04X}: {t}' for a,t in refs if a not in paired_sites],'sfr_jump_consumers':[{ 'pc':f'{a:04X}','pair_low':f'{r:02X}'} for a,r in consumers],'paired_writer_consumer_cases':replay}
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
