#!/usr/bin/env python3
"""Offline UART gate and E8/IE context replay; no device operations."""
import argparse, csv, hashlib, itertools, json, re, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b): return hashlib.sha256(b).hexdigest()
def hx(v): return f'{v:04X}'
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'): sys.path.insert(0,str(root/sub))
    from audit import load,dec,ops,pat
    from window1_codec import transform,verify_inner
    from vm_w1 import VM
    assert sha((root/'phase10/vm_w1.py').read_bytes())=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup); assert len(raw)==524288 and sha(raw)==BASE
    codes={}; rows={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc]; enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]; d=transform(enc); assert verify_inner(d) and transform(d)==enc
        name=f'W1b{i}'; codes[name]=d[:-4]; rr={}; cursor=0
        for line in (root/f'phase13/out/bank{i}_lossless_LOCAL.jsonl').read_text().splitlines():
            j=json.loads(line); p=j['offset']; b=bytes.fromhex(j['bytes']); assert p==cursor and d[p:p+len(b)]==b; cursor+=len(b)
            if j['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p); assert n==len(b) and s==j['instruction_or_note']; rr[p]=(n,s,t)
        assert cursor==len(d); rows[name]=rr
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]; codes['W2']=w; rr={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line)
        if m and not m[2].startswith('.'):
            p=int(m[1],16); n,s,t=dec(w,p); assert s==m[2]; rr[p]=(n,s,t)
    with (root/'phase16/out/w2_orphans.csv').open() as f:
        for j in csv.DictReader(f):
            p=int(j['start'],16); end=int(j['end_exclusive'],16)
            while p<end:
                assert p not in rr; rr[p]=dec(w,p); p+=rr[p][0]
            assert p==end
    rows['W2']=rr
    # Direct-byte and bit address spaces are disjoint; MOV d,d encoded source first.
    scans={}
    for name,c in codes.items():
        hit=[]
        for p,(n,s,t) in sorted(rows[name].items()):
            op=c[p]; template=ops[op]; k=p+1; direct=[]; bits=[]
            for f in pat.findall(template):
                v=c[k]; k+=2 if f in 'wl' else 1
                if f=='d': direct.append(v)
                if f=='b': bits.append(v)
            assert k==p+n
            for i,v in enumerate(direct):
                if v not in (0xa8,0xb8,0xe8): continue
                if op==0x85: role='read' if i==0 else 'write'
                elif template.startswith(('MOV d,','POP d')): role='write'
                elif template.startswith(('INC d','DEC d','ORL d','ANL d','XRL d','DJNZ d','XCH A,d')): role='rmw'
                else: role='read'
                hit.append([hx(p),f'{v:02X}',role,s])
            for v in bits:
                if v in (0xac,0xbc): hit.append([hx(p),f'bit {v:02X}','operand',s])
        scans[name]=hit
    assert all(not any(x[1] in ('B8','bit AC','bit BC') for x in h) for h in scans.values())
    assert [x[0] for x in scans['W2'] if x[1]=='E8' and x[2]=='write']==['0031','A968','D4DF','D71E','D72F','DC55']
    # Reuse pinned conservative DPTR product domains, not a new whole-program solution.
    dp=root/'phase16/out/flow/all_movx_LOCAL.csv'; assert sha(dp.read_bytes())=='2a0e39cd67cfc09ae2671556e8cc9292741280bdcb7c9108ccbd22c5e06a9c1e'
    with dp.open() as f: domains=list(csv.DictReader(f))
    assert len(domains)==4318
    addresses={}
    for i,gate in enumerate((0xe7e4,0xd265)):
        name=f'W1b{i}'; d={int(j['site'],16):j for j in domains if int(j['bank'])==i}; c=codes[name]
        assert set(d)=={p for p in rows[name] if c[p] in (0xe0,0xf0)}
        addresses[name]={}
        for addr in (gate,0xfc03):
            h={}
            for p,j in sorted(d.items()):
                if (int(j['dpl_bitmap'],16)>>(addr&255)&1) and (int(j['dph_bitmap'],16)>>(addr>>8)&1):
                    role='write' if c[p]==0xf0 else 'read'; h.setdefault(role,{}).setdefault(j['domain'],[]).append(hx(p))
            addresses[name][hx(addr)]=h
    assert addresses['W1b1']['D265']['write']['bounded']==['0BE8','0CF6','13D6','189F','1915','1CB3','209A','21DE','2555']
    counts={'startup':0,'guard_restore':0,'mode_enable':0,'selector':0,'bounded_loops':0}
    # Exact zeroing loop, without IRQ/DPS transitions; surrounding bytes are sentinels.
    for name,entry,stop in [('W1b0',0xa1d1,0xa1df),('W1b1',0x22cd,0x22db)]:
        for val,bank in itertools.product((0,1,128,255),range(4)):
            v=VM(codes[name],x={0xcfff:0x5a,0xf000:0xa5,0xe7e4:val,0xd265:val},d={0xd0:bank*8}); assert v.run(entry,stop=stop,limit=40000)==('stop',stop)
            assert v.writes==[(a,0) for a in range(0xd000,0xf000)] and v.x[0xcfff]==0x5a and v.x[0xf000]==0xa5; counts['startup']+=1
    ies=[base|a|b for base,a,b in itertools.product((0,0x7e),(0,1),(0,128))]
    for (enter,leave,guard,saved),ie,e8 in itertools.product(((0xd49f,0xd713,8,0x6e),(0xd4b3,0xd724,11,0x6f)),ies,range(256)):
        v=VM(w,d={0xa8:ie,0xe8:e8,saved:0xff}); assert v.run(enter)[0]=='ret'
        assert (v.get(0xa8),v.get(0xe8),v.bit(guard),v.get(saved))==(ie&0x7e,2,1,e8)
        # Repeated acquire skips snapshot and does not change current state.
        v.put(0xe8,0x5a); v.put(0xa8,(ie^0x81)); assert v.run(enter)[0]=='ret'
        assert (v.get(0xe8),v.get(0xa8),v.get(saved))==(0x5a,ie^0x81,e8)
        # Restore only bits 0/7, preserve unrelated bits from release time.
        other=(ie^0x7e)&0x7e; v.put(0xa8,other); assert v.run(leave)[0]=='ret'
        assert (v.get(0xa8),v.get(0xe8),v.bit(guard))==(other|(ie&0x81),e8,0)
        v.put(0xe8,0x33); v.put(0xa8,0x55); assert v.run(leave)[0]=='ret'; assert (v.get(0xe8),v.get(0xa8))==(0x33,0x55); assert not v.writes; counts['guard_restore']+=1
    for flag,ie,e8 in itertools.product((0,1),ies,range(256)):
        v=VM(w,d={0xa8:ie,0xe8:e8},bits={0:flag}); assert v.run(0x002e)[0]=='ret'
        assert (v.get(0xa8),v.get(0xe8))==((ie|0x80) if flag else (ie|0x81),3 if flag else e8); counts['mode_enable']+=1
    c=codes['W1b1']
    for sel in range(256):
        v=VM(c,d={0x96:sel}); assert v.run(0x140c)[0]=='ret' and v.dp==0xd200+sel; counts['selector']+=1
    # Test the 5 locally bounded writers with actual loop setup and bodies; one helper stub only.
    for x in range(256):
        for start,stop,base,n,stub in ((0x0be1,0x0bf0,0xd249,6,()),(0x0cef,0x0cfe,0xd249,6,()),(0x1cab,0x1cbb,0xd249,6,()),(0x188a,0x18a7,0xd237,4,(0x235c,)),(0x253e,0x255a,0xd200,3,())):
            v=VM(c,x={0xf746+i:x for i in range(6)},d={0x3f:x,0x96:x,0xf2:x}); assert v.run(start,stop=stop,stub=stub)==('stop',stop)
            assert [a for a,_ in v.writes]==list(range(base,base+n)); counts['bounded_loops']+=1
    return {'baseline_sha256':BASE,'boundaries':{k:len(v) for k,v in rows.items()},'sfr_operands':scans,'address_candidates':addresses,'cases':counts,'total':sum(counts.values()),'scope':'offline original fragments with synthetic SFR/XDATA; conditional prior DPTR domains; no physical clock, IRQ scheduling or hardware validation'}
if __name__=='__main__':
    p=argparse.ArgumentParser(); [p.add_argument(n,type=Path) for n in ('root','backup','output')]; a=p.parse_args(); r=run(a.root,a.backup); a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n'); print('DIAG2D_PASS',r['cases'],r['total'])
