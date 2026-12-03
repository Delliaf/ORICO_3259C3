#!/usr/bin/env python3
"""Offline cross-family XDATA idiom survey. No device I/O, no patches.
Exact byte patterns are separate from candidate instruction-aligned evidence.
Requires owner-supplied inputs and phase2/3 tools. No register semantics inferred.
"""
import argparse, csv, hashlib, json, zipfile, re, importlib.util
from pathlib import Path
from collections import defaultdict, Counter
from w1_flow import decoder, trace, transfer, UNKNOWN
from phase3 import expand
from vendor_compare import checked, load_image, BASELINE, DLL, MP, MFG, OLD_MFG, mfg, crc
from window1_codec import transform, verify_inner

def sha(b): return hashlib.sha256(b).hexdigest()
def hx(x): return f'{x:04X}'
def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(fields);w.writerows(rows)

def vectors(c,origin=0,spacing=8):
    # W1/W2 vectors differ from donor 57x table (16-byte slots).
    if spacing==16: return [p for p in range(origin,origin+0x100,16) if p+2<len(c) and c[p] in (2,0x12)]
    return [p for p in (0,3,11,19,27,35,43,51,59,67,75,83,91,99,107,115,123) if p<len(c) and c[p]==2]

def generic(c,dec,origin=0,spacing=8):
    def d(c,p): return (1,'DB',None) if p<origin else dec(c,p)
    return trace(c,d,vectors(c,origin,spacing))[0]

# Only exact, contiguous instructions; raw data can mimic every pattern.
# Longest first. Branch-target byte is intentionally excluded from comparison key.
PATTERNS=[('rmw_and_or',rb'\x90(..)\xe0\x54(.)\x44(.)\xf0',(0,3,4,6,8)),
 ('rmw_or_and',rb'\x90(..)\xe0\x44(.)\x54(.)\xf0',(0,3,4,6,8)),
 ('rmw_and',rb'\x90(..)\xe0\x54(.)\xf0',(0,3,4,6)),
 ('rmw_or',rb'\x90(..)\xe0\x44(.)\xf0',(0,3,4,6)),
 ('rmw_xor',rb'\x90(..)\xe0\x64(.)\xf0',(0,3,4,6)),
 ('test_bit',rb'\x90(..)\xe0([\x20\x30])([\xe0-\xe7]).',(0,3,4)),
 ('test_mask',rb'\x90(..)\xe0\x54(.)([\x60\x70]).',(0,3,4,6)),
 ('write_imm',rb'\x90(..)\x74(.)\xf0',(0,3,5)),
 ('write_zero',rb'\x90(..)\xe4\xf0',(0,3,4)),
 ('read',rb'\x90(..)\xe0',(0,3))]

def idioms(c,n,origin=0):
    used=set()
    for kind,pat,offs in PATTERNS:
        for m in re.finditer(pat,c[origin:],re.S):
            p=m.start()+origin
            if p in used:continue
            used.add(p);addr=int.from_bytes(m[1],'big')
            args=':'.join(x.hex().upper() for x in m.groups()[1:])
            if kind=='write_zero':kind2='write_imm';args='00'
            else:kind2=kind
            aligned=all(p+i in n for i in offs)
            # Exact contiguous fallthrough sequence, not a proof of runtime execution.
            yield (p,addr,kind2,args,aligned,sha(m[0]))

def local_xdata(c,n):
    """Straight-line constant DPTR observations after a decoded MOV DPTR,#imm.
    Stop on branches/calls/alternate direct entries/unknown state. Does not resolve
    indirect entry points, dynamic pointer arithmetic or hardware DPTR-bank state.
    """
    targets={t for _,_,t in n.values() if t is not None}
    for anchor,(length,s,_) in sorted(n.items()):
        if not s.startswith('MOV DPTR,#'):continue
        state=transfer(s,UNKNOWN);p=anchor+length
        for _ in range(64):
            if p not in n or p in targets:break
            l,ins,t=n[p];op=ins.split()[0]
            if t is not None or op in ('LCALL','ACALL','RET','RETI','JMP','RESERVED','DB'):break
            if ins.startswith('MOV DPTR,#'):break
            lo,hi,a=state
            if lo is None or hi is None:break
            if ins in ('MOVX A,@DPTR','MOVX @DPTR,A'):
                yield p,hi*256+lo,'read' if ins.startswith('MOVX A') else 'write',None if ins.startswith('MOVX A') else a,anchor
            # Unmodeled SFR changes can select banked DPTR. Stop conservatively.
            if op in ('MOV','INC','DEC','ANL','ORL','XRL','POP','XCH'):
                dst=ins.split(' ',1)[1].split(',')[0]
                if dst.startswith('0x') and int(dst,16)>=0x80 and int(dst,16) not in (0x82,0x83,0xe0):break
            state=transfer(ins,state);p+=l

def w2_nodes(c,audit):
    s=importlib.util.spec_from_file_location('audit_w2',audit);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
    end=len(c);seed=vectors(c)+[0x20ad,0xd042,0xd349,0xc946,0xc8fe,0xce0f,0xddf8,0xdd9a,0x48ea,0x208c,0x7f42,0x5d06,0x5d97]
    while True:
        n,e,conf,_=m.trace(c,seed,end)
        assert not conf, f'W2 overlapping graph {conf[:3]}'
        add=set()
        for p in n:
            b=c[p:p+6]
            if len(b)==6 and b[:2]==b'\x75\x5c' and b[3:5]==b'\x75\x5d':
                t=b[2]*256+b[5]
                if 0<t<end:add.add(t)
        if 0x7742 in n:
            for i in range(13):
                p=0x7743+i*3;assert c[p]==2;add.add(p)
        add-=set(seed)
        if not add: return n
        seed.extend(sorted(add))

def decode_w1(b):
    raw=b[0x1000:0xfffc];end=(len(raw.rstrip(b'\0'))+3)&~3
    d=transform(raw[:end]);assert verify_inner(d);return d[:-4]

def main():
    p=argparse.ArgumentParser();p.add_argument('audit');p.add_argument('baseline');p.add_argument('vendor_zip');p.add_argument('mptool');p.add_argument('donors');p.add_argument('radxa');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    dec=decoder(a.audit);base=checked(load_image(a.baseline),BASELINE);assert base[0x10000:0x1fffc]==base[0x30000:0x3fffc]
    images={};inventory=[]
    def add(name,family,c,n,origin,sourcehash,notes):
        assert name not in images
        images[name]=(family,c,n,origin)
        inventory.append(dict(name=name,family=family,input_sha256=sourcehash,code_sha256=sha(c[origin:]),origin=hx(origin),code_bytes=len(c)-origin,candidate_nodes=len(n),candidate_bytes=sum(v[0] for v in n.values()),notes=notes))
    for bank in (0,1):
        c=decode_w1(base[bank*0x20000:(bank+1)*0x20000]);n=expand(c,dec,bank)[0];add(f'orico_w1b{bank}','W1',c,n,0,BASELINE,'W1 offset only; expanded phase3')
    c=base[0x10000:0x10000+0xdf65];add('orico_w2','W2',c,w2_nodes(c,a.audit),0,BASELINE,'W2 CPU; W04 graph extension')
    with zipfile.ZipFile(a.vendor_zip) as z: dll=checked(z.read(next(n for n in z.namelist() if n.endswith('/JMFWUpdateDll.dll'))),DLL)
    mp=checked(Path(a.mptool).read_bytes(),MP)
    for name,b in [('mfg4020',checked(mp[0x1cc250:0x1cc250+65536],OLD_MFG)),('mfg4021',checked(dll[0xf94f0:0xf94f0+65536],MFG))]:
        mfg(b,dec);c=b[0x200:-16];add(name,'MFG',c,generic(c,dec),0,sha(b),'MFG code offset; verified resource CRC')
    dd=Path(a.donors)
    for name,path in [('ce702_2018',next(dd.glob('JMS561_fw107*'))),('ce702_2024',next(dd.glob('JMS561B_fw107*'))),('radxa_8136',Path(a.radxa))]:
        b=path.read_bytes();assert len(b)==0x40000 and b[:0x20000]==b[0x20000:]
        c=decode_w1(b);add(name+'_w1','561_W1',c,generic(c,dec),0,sha(b),'inner CRC verified; bank duplicates; generic CFG')
        c=b[0x10000:0x1fff0].rstrip(b'\0');assert crc(b[0x10000:0x1fff8])==int.from_bytes(b[0x1fff8:0x1fffc],'big')
        add(name+'_w2','561_W2',c,generic(c,dec),0,sha(b),'outer W2 CRC verified; bank duplicates; generic CFG')
    seen=set()
    for f in sorted(dd.glob('JMS578*.bin')):
        b=f.read_bytes()
        if len(b)!=0xc600 or b[0x200:0x204]!=b'\x5a\xc3\x69\xe1':continue
        payload=b[0x400:0xc400];h=sha(payload)
        if h in seen:continue
        seen.add(h);c=bytes(0x4000)+payload;name=f.name.split('_')[1]
        # Distinguish aliases with same version but different code.
        add('578_'+name+'_'+h[:8],'578',c,generic(c,dec,0x4000,16),0x4000,sha(b),'candidate CPU mapping 4000, package code 400..C3FF; dedup by code; CRC not asserted')
    # 567 image origin hypothesis supported by 16-byte entry stubs calling 4200
    # and coherent 8051 routine at package offset 200; no validated physical map or CRC.
    for f in sorted(dd.glob('JMS567*.bin')):
        b=f.read_bytes()
        if b[:5]!=b'\x12\x42\x00\xd3\x22':continue
        payload=b[:0xc000];h=sha(payload)
        if h in seen:continue
        seen.add(h);c=bytes(0x4000)+payload;n=generic(c,dec,0x4000,16);assert 0x4200 in n;add('567_'+f.name.split('_')[1]+'_'+h[:8],'567_candidate',c,n,0x4000,sha(b),'candidate CPU mapping 4000, package code 0000..BFFF; coherent vector entry; CRC and physical map unverified')
    rows=[];by=defaultdict(set);rawby=defaultdict(set);count=Counter();site=defaultdict(list);local=[]
    for name,(family,c,n,origin) in images.items():
        for pc,addr,op,val,anchor in local_xdata(c,n):local.append((name,family,hx(pc),hx(addr),op,'?' if val is None else f'{val:02X}',hx(anchor)))
        for pc,addr,k,arg,aligned,digest in idioms(c,n,origin):
            rows.append((name,family,hx(pc),hx(addr),k,arg,aligned,digest));rawby[(addr,k,arg)].add(name)
            if aligned:by[(addr,k,arg)].add(name);site[(addr,k,arg,name)].append(hx(pc));count[name]+=1
    csvout(a.out/'idioms_local.csv',['image','family','pc_or_offset','xdata','operation','operand','candidate_aligned','pattern_sha256'],rows)
    comparisons=[]
    for (addr,k,arg),names in sorted(rawby.items()):
        aligned=by[(addr,k,arg)];orico={x for x in aligned if x.startswith('orico')};others=aligned-orico
        if not orico:continue
        comparisons.append((hx(addr),k,arg,';'.join(sorted(orico)),';'.join(sorted(others)),len(others),';'.join(sorted(names-aligned))))
    csvout(a.out/'cross_registers.csv',['xdata','operation','operand','orico_aligned','other_aligned','other_count','raw_only_images'],comparisons)
    focus=[]
    targets={0x0002,0x3b00,0x4420,0x7072,0x7280,0xf0f4,0xf1f4,0xf2f4,0xf3f4,0xfc02,0xfc3d,0xfaa6,0xfab3,0xfa06,0xfa13,0xfb03,0xfb08,0xfc8a,0xfbff,0xfb09,0xfa09,0xfa0d,0xfc3c,0xec86,0xeca4}
    for (addr,k,arg),names in sorted(rawby.items()):
        if addr in targets:
            for name in sorted(names):focus.append((hx(addr),k,arg,name,';'.join(site[(addr,k,arg,name)]),name in by[(addr,k,arg)]))
    csvout(a.out/'focus_registers.csv',['xdata','operation','operand','image','aligned_sites','aligned'],focus)
    csvout(a.out/'local_xdata.csv',['image','family','pc_or_offset','xdata','operation','constant_A','dptr_anchor'],local)
    # Unified address-level dictionary, no assertion that all XDATA is MMIO.
    merged=defaultdict(lambda:defaultdict(set))
    for name,family,pc,addr,op,val,anchor in local:merged[addr][name].add(int(pc,16))
    for name,family,pc,addr,op,val,aligned,digest in rows:
        if not aligned:continue
        p=int(pc,16);c=images[name][1]
        if op=='write_imm':offsets=[4 if c[p+3]==0xe4 else 5]
        elif op.startswith('rmw_'):offsets=[3,8 if op in ('rmw_and_or','rmw_or_and') else 6]
        else:offsets=[3]
        merged[addr][name].update(p+i for i in offsets)
    compact=[]
    for addr,items in sorted(merged.items()):
        if not any(n.startswith('orico') for n in items):continue
        compact.append((addr,len(items.get('orico_w1b0',())),len(items.get('orico_w1b1',())),len(items.get('orico_w2',())),sum(1 for n in items if n.startswith('ce702') or n.startswith('radxa')),sum(1 for n in items if n.startswith('mfg')),sum(1 for n in items if n.startswith('578_')),sum(1 for n in items if n.startswith('567_'))))
    csvout(a.out/'register_dictionary.csv',['xdata','orico_w1b0_candidate_sites','orico_w1b1_candidate_sites','orico_w2_candidate_sites','561_support_blocks','mfg_support_blocks','578_support_blocks','567_candidate_support_blocks'],compact)
    # Same exact instruction idiom, not address alone. Count unique registers separately.
    shared=[x for x in comparisons if x[5]];regsets={f:sorted({int(x[3],16) for x in rows if x[1]==f and x[6]}) for f in sorted(set(v[0] for v in images.values()))}
    cross=[]
    for f in sorted(regsets):
        for g in sorted(regsets):
            if f<g:cross.append((f,g,len(set(regsets[f])&set(regsets[g]))))
    csvout(a.out/'family_overlap.csv',['family_a','family_b','shared_addresses'],cross)
    ce702=[]
    for w in ('w1','w2'):
        a18={k for k,v in by.items() if 'ce702_2018_'+w in v};a24={k for k,v in by.items() if 'ce702_2024_'+w in v}
        ce702.append(dict(window=w,old=len(a18),new=len(a24),shared=len(a18&a24),only_old=len(a18-a24),only_new=len(a24-a18)))
    result=dict(ce702=ce702,baseline=BASELINE,inventory=inventory,raw_sites=len(rows),aligned_sites=sum(count.values()),orico_unique_idioms=len(comparisons),cross_aligned_idioms=len(shared),cross_aligned_registers=len({r[0] for r in shared}),family_address_counts={f:len(v) for f,v in regsets.items()},aligned_counts=dict(count),focus_addresses=[hx(x) for x in sorted(targets)],local_xdata_sites=len(local),orico_dictionary_addresses=len(compact),orico_local_sites=sum(x[0].startswith('orico') for x in local),orico_dictionary_sites=sum(sum(r[1:4]) for r in compact),orico_dictionary_other_support=sum(any(r[4:]) for r in compact),dictionary_w1_addresses=sum(bool(r[1] or r[2]) for r in compact),dictionary_w2_addresses=sum(bool(r[3]) for r in compact),dictionary_w1_w2_overlap=sum(bool((r[1] or r[2]) and r[3]) for r in compact))
    (a.out/'summary.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='inventory'},indent=2))
if __name__=='__main__':main()
