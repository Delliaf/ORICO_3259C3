#!/usr/bin/env python3
"""Offline UART RX operand audit and original pad-fragment replay."""
import argparse, csv, hashlib, json, re, subprocess, sys, tempfile, zipfile
from pathlib import Path

def sha(b): return hashlib.sha256(b).hexdigest()
def hx(p): return f'{p:04X}'
def main(root, backup, mp):
    for sub in ('phase2','phase10','research/tools'): sys.path.insert(0,str(root/sub))
    from audit import load, dec, ops, pat
    from window1_codec import transform, verify_inner
    from vm_w1 import VM
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup); assert len(raw)==524288 and sha(raw)=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
    assert sha(mp.read_bytes())=='50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea'
    codes={}; owners={}; starts={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc]; enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]; d=transform(enc); assert verify_inner(d) and transform(d)==enc
        name=f'W1b{i}'; codes[name]=d[:-4]; own={}; st={}; end=0
        for line in (root/f'phase13/out/bank{i}_lossless_LOCAL.jsonl').read_text().splitlines():
            r=json.loads(line); p=r['offset']; b=bytes.fromhex(r['bytes']); assert p==end and d[p:p+len(b)]==b; end+=len(b)
            if r['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p); assert n==len(b) and s==r['instruction_or_note']; st[p]=n
                for q in range(p,p+n): own[q]=p
        assert end==len(d); owners[name]=own; starts[name]=st
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]; codes['W2']=w; st={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line)
        if m and not m[2].startswith('.'):
            p=int(m[1],16); n,s,t=dec(w,p); assert s==m[2]; st[p]=n
    for r in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p=int(r['start'],16); end=int(r['end_exclusive'],16)
        while p<end:
            assert p not in st; n=dec(w,p)[0]; st[p]=n; p+=n
        assert p==end
    own={}
    for p,n in st.items():
        for q in range(p,p+n): assert q not in own; own[q]=p
    owners['W2']=own; starts['W2']=st
    with tempfile.TemporaryDirectory() as td, zipfile.ZipFile(mp) as z:
        assert z.testzip() is None; exe=Path(td)/'mp.exe'; exe.write_bytes(z.read(next(n for n in z.namelist() if n.lower().endswith('.exe')))); b=exe.read_bytes()
        s=subprocess.check_output(['objdump','-p',str(exe)],text=True); h=subprocess.check_output(['objdump','-h',str(exe)],text=True)
        base=int(re.search(r'^ImageBase\s+([0-9a-f]+)',s,re.M)[1],16); ss=[(int(m[2],16),int(m[3],16),int(m[4],16)) for m in re.finditer(r'^\s*\d+\s+(\S+)\s+([0-9a-f]{8})\s+([0-9a-f]{8})\s+[0-9a-f]{8}\s+([0-9a-f]{8})',h,re.M)]
        for m in re.finditer(r'Entry: name:[^\n]*\]: (JMS56[^,]+MFG),.*?Leaf: Addr: 0x([0-9a-f]+), Size: 0x([0-9a-f]+)',s,re.S):
            name,r,z=m.groups(); v=base+int(r,16); z=int(z,16); o=next(o+v-a for l,a,o in ss if a<=v and v+z<=a+l); codes[name]=b[o:o+z]; assert z==65536
    assert len(codes)==9
    # Decode operands at EVERY byte offset, including data and instruction interiors.
    # This is intentionally a superset, not a control-flow or reachability claim.
    def operands(c,p):
        op=c[p]; t=ops[op]; fs=pat.findall(t); k=p+1; ds=[]; bs=[]
        if k+sum(2 if f in 'wl' else 1 for f in fs)>len(c): return [],[]
        for f in fs:
            v=c[k]; k+=2 if f in 'wl' else 1
            if f=='d': ds.append(v)
            if f=='b': bs.append(v)
        reads=[v for j,v in enumerate(ds) if (op==0x85 and j==0) or (op!=0x85 and not t.startswith(('MOV d,','POP d')))]
        return reads,bs
    # Exhaustive synthetic encoding check against an independently enumerated direct-read opcode set.
    rxops={0x05,0x15,0x25,0x35,0x42,0x43,0x45,0x52,0x53,0x55,0x62,0x63,0x65,0x85,0x95,0xa6,0xa7,*range(0xa8,0xb0),0xb5,0xc0,0xc5,0xd5,0xe5}
    for op in range(256):
        for v in range(256):
            assert (0x99 in operands(bytes((op,v,0)),0)[0])==(op in rxops and v==0x99)
    results={}; counts={}
    for name,c in sorted(codes.items()):
        d={'bytes':len(c),'sha256':sha(c),'rx99':[],'ri98':[],'serial_irq_bits':[]}
        for p in range(len(c)):
            rd,bits=operands(c,p)
            for k,hit in [('rx99',0x99 in rd),('ri98',0x98 in bits),('serial_irq_bits',0xac in bits or 0xbc in bits)]:
                if not hit: continue
                q=owners.get(name,{}).get(p); d[k].append({'offset':hx(p),'owner':hx(q) if q is not None else None,'classification':'interior' if q is not None and q!=p else 'boundary' if q==p else 'unclassified'})
        assert all(x['classification']=='interior' for k in ('rx99','ri98','serial_irq_bits') for x in d[k])
        if name.startswith('JMS'): assert not any(d[k] for k in ('rx99','ri98','serial_irq_bits'))
        results[name]=d
    # Existing Phase10 VM, independent expected ordered pad writes, all possible prior byte values.
    assert sha((root/'phase10/vm_w1.py').read_bytes())=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    for name,pad,clear,caller,init in [('W1b0',15,0xad93,0xa6a2,0xa7ca),('W1b1',14,0x279d,0x2282,0x269a)]:
        c=codes[name]; assert dec(c,caller)[2]==init and dec(c,caller+3)[2]==6
        for x in range(256):
            v=VM(c,x={0xfb00:x,0xfa00+pad:255-x}); assert v.run(6)==('ret',0x12); assert v.writes==[(0xfb00,pad),(0xfa00+pad,0x1a)]
            v=VM(c,x={0xfa00+pad:x}); assert v.run(clear)[0]=='ret'; assert v.writes==[(0xfa00+pad,0)]
        counts[name]={'pad_init':256,'pad_clear':256,'clear_callers':[hx(p) for p in starts[name] if dec(c,p)[2]==clear and dec(c,p)[1].startswith(('LCALL','LJMP','ACALL','AJMP'))]}
    return {'images':results,'pad_cases':counts,'synthetic_operand_cases':65536,'raw_offsets':sum(len(c) for c in codes.values()),'scope':'raw operand superset plus verified target instruction boundaries; original bounded pad fragments; no physical UART or Mask ROM proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser(); [p.add_argument(n,type=Path) for n in ('root','backup','mp','output')]; a=p.parse_args(); r=main(a.root,a.backup,a.mp); a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n'); print('DIAG2C_PASS',r['raw_offsets'],r['synthetic_operand_cases'],sum(v['pad_init']+v['pad_clear'] for v in r['pad_cases'].values()))
