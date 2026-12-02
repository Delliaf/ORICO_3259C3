#!/usr/bin/env python3
"""DIAG.2a: offline serial clock/receive boundary audit, no hardware operations."""
import argparse, csv, hashlib, itertools, json, re, subprocess, sys, tempfile, zipfile
from pathlib import Path

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
MP={'old':'604fdddbcadfdf2fb610586a4368f555be6fcce69da09237716b05714e9d945e','new':'50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea'}
def sha(b): return hashlib.sha256(b).hexdigest()
def hx(v): return f'{v:04X}'
def main(root,backup,old,new):
    for sub in ('phase2','phase10','research/tools'): sys.path.insert(0,str(root/sub))
    from audit import load,dec,ops,pat
    from window1_codec import transform,verify_inner
    import vm_w1
    assert sha(backup.read_bytes())==ZIP
    raw=load(backup); assert len(raw)==524288 and sha(raw)==BASE
    codes={}; boundaries={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc]; enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
        d=transform(enc); assert verify_inner(d) and transform(d)==enc
        name=f'W1b{i}'; codes[name]=d[:-4]; rows={}; cursor=0
        for line in (root/f'phase13/out/bank{i}_lossless_LOCAL.jsonl').read_text().splitlines():
            r=json.loads(line); p=r['offset']; b=bytes.fromhex(r['bytes']); assert p==cursor and d[p:p+len(b)]==b; cursor+=len(b)
            if r['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p); assert n==len(b) and s==r['instruction_or_note']; rows[p]=r['kind']
        assert cursor==len(d); boundaries[name]=rows
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]; codes['W2']=w; rows={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line)
        if m and not m[2].startswith('.'):
            p=int(m[1],16); assert dec(w,p)[1]==m[2]; rows[p]='candidate-code'
    for r in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p=int(r['start'],16); end=int(r['end_exclusive'],16)
        while p<end:
            assert p not in rows; rows[p]='orphan-code'; p+=dec(w,p)[0]
        assert p==end
    boundaries['W2']=rows
    # Inspect operands, not raw byte signatures; direct and bit spaces separate.
    scans={}
    for name,c in codes.items():
        rows=boundaries[name]; direct={}; bit={}; literals={}; rx=[]
        for p in sorted(rows):
            op=c[p]; template=ops[op]; n,s,t=dec(c,p); k=p+1
            fields=pat.findall(template); ds=[]
            for field in fields:
                v=c[k]; k+=2 if field in 'wl' else 1
                if field=='d': ds.append(v)
                if field=='b' and v in (0x98,0x99,0xac,0xbc,0x8e,0x8f): bit.setdefault(hx(v),[]).append(hx(p))
            assert k==p+n
            for j,v in enumerate(ds):
                if v in (0x87,0x89,0x8b,0x8d,0x98,0x99,0xa8,0xb8):
                    if op==0x85: role='read' if j==0 else 'write'
                    elif template.startswith(('MOV d,','POP d')): role='write'
                    elif template.startswith(('INC d','DEC d','ORL d','ANL d','XRL d','DJNZ d','XCH A,d')): role='rmw'
                    else: role='read'
                    direct.setdefault(hx(v),{}).setdefault(role,[]).append(hx(p))
                    if v==0x99 and role!='write': rx.append(hx(p))
            if op==0x90:
                v=int.from_bytes(c[p+1:p+3],'big')
                if v in (0xfc03,0xe7e4,0xd265,0x7071,0x7203): literals.setdefault(hx(v),[]).append(hx(p))
        scans[name]={'boundaries':len(rows),'direct':direct,'bit':bit,'literal_dptr':literals,'sbuf_read_candidates':rx}
    assert all(not x['sbuf_read_candidates'] for x in scans.values())
    assert 0x93af not in boundaries['W1b0'] and dec(codes['W1b0'],0x93ae)[1]=='LCALL 0xA999'
    assert dec(w,0x23)[2]==0xdf52 and w[0xdf52]==0x32
    # Local VM from Phase10; two missing direct logical opcodes added explicitly.
    src=Path(vm_w1.__file__).read_bytes(); assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    anchor='            elif op==0x54:self.a &= b()'; s=src.decode(); assert s.count(anchor)==1
    ns={}; exec(compile(s.replace(anchor,anchor+'\n            elif op==0x53:a=b();self.put(a,self.get(a)&b())\n            elif op==0x43:a=b();self.put(a,self.get(a)|b())'),'<local-vm>','exec'),ns); VM=ns['VM']
    counts={'w1_init':0,'w2_init':0,'w2_switch':0,'mfg_init':0}
    for name,fc,tm,ie in itertools.product(('W1b0','W1b1'),range(256),range(16),(0,128)):
        v=VM(codes[name],x={0xfc03:fc},d={0x89:0xf0|tm,0xa8:ie,0x8b:0xab}); e=0xa7ca if name=='W1b0' else 0x269a
        assert v.run(e)[0]=='ret'; assert (v.get(0x89),v.get(0x8d),v.get(0x98),v.get(0x87),v.bit(0x8e),v.get(0xa8),v.get(0x8b))==(0x20|tm,0xea if name=='W1b0' and fc!=0x60 else 0xec,0x50,0x80,1,ie,0xab)
        assert v.reads==([0xfc03] if name=='W1b0' else []) and not v.writes; counts['w1_init']+=1
    for ie in range(256):
        v=VM(w,d={0xa8:ie,0x88:255,0x98:255,0x8b:255,0xe8:255}); assert v.run(0xa963,stop=0xa985)==('stop',0xa985)
        assert tuple(v.get(a) for a in (0x89,0x8d,0x8b,0x98,0x87,0xa8,0xe8))==(0x21,0xf2,0,0x52,0x80,4,2) and v.bit(0x8e)==1; counts['w2_init']+=1
    for flag,x,prior in itertools.product((0,1),range(256),(0,0xf2,0xf9,255)):
        v=VM(w,x={0:x,0x7203:0x55,0x7071:0xaa},d={0x98:0x52,0x8d:prior},bits={0:flag}); assert v.run(0xbb21,stop=0xbb40)==('stop',0xbb40)
        assert (v.get(0x8d),v.x[0x7071],v.get(0x99),v.get(0x98))==((0xf2,0,0x33,0x50) if flag else (0xf9,2,0x32,0x50))
        expected=([(0x7203,0x80)] if not flag and not x&2 else [])+[(0x7071,0 if flag else 2)]; assert v.writes==expected; counts['w2_switch']+=1
    mfg={}
    with tempfile.TemporaryDirectory() as td:
        for label,path in (('old',old),('new',new)):
            assert sha(path.read_bytes())==MP[label]
            with zipfile.ZipFile(path) as z:
                assert z.testzip() is None; exe=Path(td)/'mptool.exe'; exe.write_bytes(z.read(next(n for n in z.namelist() if n.lower().endswith('.exe'))))
            b=exe.read_bytes(); s=subprocess.check_output(['objdump','-p',str(exe)],text=True); h=subprocess.check_output(['objdump','-h',str(exe)],text=True)
            base=int(re.search(r'^ImageBase\s+([0-9a-f]+)',s,re.M)[1],16); sections=[(int(m[2],16),int(m[3],16),int(m[4],16)) for m in re.finditer(r'^\s*\d+\s+(\S+)\s+([0-9a-f]{8})\s+([0-9a-f]{8})\s+[0-9a-f]{8}\s+([0-9a-f]{8})',h,re.M)]
            found={}
            for m in re.finditer(r'Entry: name:[^\n]*\]: (JMS56[^,]+MFG),.*?Leaf: Addr: 0x([0-9a-f]+), Size: 0x([0-9a-f]+)',s,re.S):
                name,rva,size=m.groups(); va=base+int(rva,16); size=int(size,16); off=next(o+va-v for l,v,o in sections if v<=va and va+size<=v+l); c=b[off:off+size]; assert size==65536
                rom0='ROM0' in name; entry=0x30db if rom0 else 0x3398; end=0x30fc if rom0 else 0x33ba
                for ie in (0,255):
                    v=VM(c,d={0xa8:ie,0x88:255,0x98:255,0x8b:255,0xe8:255}); assert v.run(entry,stop=end)==('stop',end)
                    assert tuple(v.get(a) for a in (0x89,0x8d,0x8b,0x98,0x87,0xa8,0xe8))==(0x21,0xf2,0,0x52,0x80,0,0 if rom0 else 2) and v.bit(0x8e)==1; counts['mfg_init']+=1
                found[name]={'sha256':sha(c),'init_resource_offset':hx(entry),'stop':hx(end),'sfr_e8':0 if rom0 else 2,'th1':242}
            assert len(found)==6; mfg[label]=found
    assert mfg['old']==mfg['new']
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scans':scans,'mfg':mfg['old'],'scope':'verified instruction boundaries, synthetic CPU fragments; no hardware clock, RX absence outside coverage, pin mapping, or physical ROM proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser(); [p.add_argument(n,type=Path) for n in ('root','backup','old','new','output')]; a=p.parse_args(); r=main(a.root,a.backup,a.old,a.new); a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n'); print(json.dumps({k:v for k,v in r.items() if k not in ('scans','mfg')},sort_keys=True))
