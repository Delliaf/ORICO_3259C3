#!/usr/bin/env python3
"""Bounded original W2 CODE source contracts; no device access or patch."""
import argparse, csv, hashlib, json, re, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def hx(a):return f'{a:04X}'
def run(root,backup):
    for sub in ('phase2','phase10'):sys.path.insert(0,str(root/sub))
    from audit import load,dec
    from vm_w1 import VM
    assert sha((root/'phase10/vm_w1.py').read_bytes())=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    rr={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line)
        if m and not m[2].startswith('.'):
            p=int(m[1],16);n,s,t=dec(w,p);assert s==m[2];rr[p]=(n,s,t)
    with (root/'phase16/out/w2_orphans.csv').open() as f:
        for j in csv.DictReader(f):
            p=int(j['start'],16);end=int(j['end_exclusive'],16)
            while p<end:
                assert p not in rr;rr[p]=dec(w,p);p+=rr[p][0]
            assert p==end
    assert len(rr)==29363
    copies=[p for p,(_,_,t) in sorted(rr.items()) if t==0xab1c]
    readers=[p for p,(_,_,t) in sorted(rr.items()) if t==0x59f7]
    assert copies==[0x82,0x452,0x1f59,0x213b,0x228e,0x23da,0x28ea,0x3b2c,0x69dd,0x69f3,0x6a06,0x6a1f,0x6a38,0x83f5,0x9d85,0xdaf6]
    assert readers==[0x3f8,0x40e0,0x4126,0x417e,0x41eb,0x654f,0x89bc,0x89ea,0x8a0b,0xc246]
    ranges=set();counts={'copy':0,'generic_literal':0,'descriptor_producer_consumer':0,'generic_loop':0,'generic_xdata':0,'preserved_pointer':0}
    def add(site,source,n,kind):
        assert source+n<=len(w);ranges.add((site,source,n,kind))
    def copy(entry,site,source,n,dest,x=None,d=None,bits=None):
        x={**(x or {}),**{source+i:w[source+i]^255 for i in range(n)}}
        v=VM(w,x=x,d={0xa8:0x95,0x86:0,**(d or {})},bits=bits)
        r=v.run(entry,stop=site+3 if site!=0xdaf6 else None)
        assert r==(('stop',site+3) if site!=0xdaf6 else ('ret',0xab38)),(hx(entry),r)
        assert v.writes==[((dest+i)&65535,w[source+i]) for i in range(n)],(hx(entry),v.writes[:5])
        assert v.get(0xa8)==0x95 and v.get(0x86)==0 and not v.ret
        add(site,source,n,'copy');counts['copy']+=1
    for seed in range(256):
        d={0xd0:8*(seed%4)};bank=8*(seed%4)
        for entry,site,src,n,dest in ((0x448,0x452,0x5878,42,0x3600),(0x1f4f,0x1f59,0xbdca,8,0x3a04),(0x2131,0x213b,0x5cc4,7,0x3a05),(0x28e0,0x28ea,0xbdb2,7,0x3a00),(0x83eb,0x83f5,0x001e,4,0x35f0),(0xdaec,0xdaf6,0x6c0c,200,0x7300)):
            copy(entry,site,src,n,dest,d=d)
        for mode,src in ((0,0x581c),(1,0x580a)):copy(0x006f,0x0082,src,18,0x3600,d=d,bits={0:mode})
        dest=0x9000+seed
        for entry,src in ((0x2253,0x5bdc),(0x2261,0x5be1),(0x2274,0x5be6)):
            off=seed%22;x={0x351e:dest>>8,0x351f:dest&255};dd={**d,0x35:off,bank+4:dest>>8,bank+5:dest&255}
            copy(entry,0x228e,src,5,dest+off+1,x,dd)
        copy(0x23c6,0x23da,0xbdca,8,dest+28,{0x351e:dest>>8,0x351f:dest&255},d)
        for port,src in ((0x44,0x5cae),(0x45,0x5cb9)):copy(0x3b0c,0x3b2c,src,10,0x3a10,{0x3457:0x44,0x3458:0x45},{**d,0x40:port})
        for entry,site,n in ((0x69cf,0x69dd,2),(0x69e5,0x69f3,20),(0x69f8,0x6a06,20),(0x6a11,0x6a1f,20),(0x6a2a,0x6a38,20),(0x9d67,0x9d85,2),(0x9d77,0x9d85,22)):
            copy(entry,site,0xc3d4 if site==0x9d85 else 0xc3ea,n,dest,{0x3525:dest>>8,0x3526:dest&255},d)
    assert {s for s,_,_,_ in ranges}==set(copies)
    # Literal single-byte CODE readers: actual pointer construction through 03F8.
    for entry,src in ((0x0164,0x58a2),(0x02d6,0x58a6),(0x03cb,0x7dfb),(0x03d6,0x57e0),(0x03e9,0x58c8)):
        v=VM(w,x={src:w[src]^255});assert v.run(entry,stop=0x03fb)==('stop',0x03fb) and v.a==w[src] and not v.reads and not v.writes
        add(0x03f8,src,1,'generic-literal');counts['generic_literal']+=1
    # 03E1 reaches the same consumer without setting the pointer: cannot bound it locally.
    for src in (0x59f7,0xab1c,0x5712,0xdf64):
        v=VM(w,d={0x39:255,0x3a:src>>8,0x3b:src&255});assert v.run(0x03e1,stop=0x03fb)==('stop',0x03fb) and v.a==w[src] and v.writes==[(0x35b4,255)]
        counts['preserved_pointer']+=1
    # Real descriptor producer, then explicit local consumer (not scheduler proof).
    for mode,speed,flag in ((1,0,0),(1,0,16),(0,2,0),(0,2,16),(0,0,0)):
        v=VM(w,x={0: speed,0x4c77:flag},bits={0:mode});assert v.run(0x00c4)[0]=='ret'
        src=(v.get(0x3a)<<8)|v.get(0x3b);n=(v.x[0x341a]<<8)|v.x[0x341b];assert v.get(0x39)==255
        assert (src,n) in ((0x5712,121),(0x7d8f,44),(0x578b,85),(0x7dbb,32),(0x7ddb,32))
        for entry,site in ((0x40d2,0x40e0),(0x4118,0x4126),(0x4170,0x417e),(0x41dd,0x41eb)):
            for i in range(n):
                p=src+i;q=VM(w,d={0x39:255,0x3a:p>>8,0x3b:p&255});assert q.run(entry,stop=site+3)==('stop',site+3) and q.a==w[p] and not q.reads and not q.writes
                assert (q.get(0x3a)<<8|q.get(0x3b))==p+1;counts['descriptor_producer_consumer']+=1
            add(site,src,n,'descriptor-explicit-sequence')
    v=VM(w);assert v.run(0x6536,stop=0x6567)==('stop',0x6567);assert v.writes==[(0x1040+i,w[0x58cc+i]) for i in range(56)] and not v.reads
    add(0x654f,0x58cc,56,'generic-loop');counts['generic_loop']+=1
    for entry,site in ((0x89b1,0x89bc),(0x89df,0x89ea),(0x8a00,0x8a0b),(0xc23b,0xc246)):
        for seed in range(256):
            addr=0xc0ff+seed;idx=seed%20;target=addr+idx
            v=VM(w,x={target:seed},d={6:addr>>8,7:addr&255,0x35:idx});assert v.run(entry,stop=site+3)==('stop',site+3) and v.reads==[target] and v.a==seed and v.r(3)==1 and not v.writes
            counts['generic_xdata']+=1
    # W08.15 proposed whole helper extents, not a byte-level comparison of packed builds.
    extents=((0x59f7,0x5a10),(0x5a10,0x5a32),(0xab00,0xab1c),(0xab1c,0xab39))
    overlaps=[{'site':hx(s),'source':hx(a),'length':n} for s,a,n,_ in sorted(ranges) if any(a<e and a+n>b for b,e in extents)]
    return {'baseline_sha256':BASE,'boundaries':len(rr),'counts':counts,'total':sum(counts.values()),'ranges':[{'site':hx(s),'source':hx(a),'length':n,'kind':k} for s,a,n,k in sorted(ranges)],'helper_extent_overlaps':overlaps,'unbounded_local_consumer':'03E1->03F8 preserves incoming pointer; four descriptor readers use mutable IRAM39..3B; no global bound','scope':'explicit local fixtures only, not reachable source completeness, no live reads'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r['counts'],r['total'],r['helper_extent_overlaps'])
