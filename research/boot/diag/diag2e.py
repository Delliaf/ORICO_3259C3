#!/usr/bin/env python3
"""Offline UART clock-mode and donor audit, no hardware operations."""
import argparse, hashlib, itertools, json, re, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
DONORS={
 'c1ff88d14b756b8b3458df53d18b9c5b79463dfd86501c541ecda0e33b3eb387':'JMS561b 8.0.3.7',
 '3a4dd8d038cfe8615df7c7bfddc8b4a3e706ddfe26ebc4db1ce717bba345bf74':'JMS561b 8.1.3.6',
 '6734b9287492288edd045f91ec665cb7f67f4b1a66ae42fca60b54a7d3e7bbe8':'Hardkernel 158.1.0.1',
 '97affd2ee62d2277ecab1202a1dc73a94648d70e5fd5b031624fc76d3e546bc5':'Hardkernel 158.1.0.2',
 '4c12e2043a64ff13371b89c63699219937e84807694bb49f46521ff833e28879':'Hardkernel 158.1.0.3',
 '0d57dc43fca86f74ed335a4279c3d6a34cb780a842fb6fc44dd8945d2c653faf':'Hardkernel 158.1.0.4',
 'ce18ae66b995625a03e9f4da4e7a7d95dec3969930c913a7dc574ca73600446c':'CE702 107.1.0.3',
 '680b7c3664b2542aa0b05a0fdd7b6298896707ac185874d71c5dbd6cab2ad3ba':'CE702 107.1.0.4'}
def sha(b): return hashlib.sha256(b).hexdigest()
def hx(p): return f'{p:04X}'
def hits(c,pat): return [m.start() for m in re.finditer(re.escape(pat),c)]
def usb_descriptor(c,p):
    n=int.from_bytes(c[p+2:p+4],'little'); assert c[p:p+2]==b'\x09\x02'; q=p; eps=[]; companions=0; protocols=[]
    while q<p+n:
        l,t=c[q:q+2]; assert l>=2 and q+l<=p+n
        if t==5:
            assert l==7 and c[q+3]&3==2; eps.append(int.from_bytes(c[q+4:q+6],'little')&0x7ff)
        elif t==0x30: assert l==6; companions+=1
        elif t==4: assert l==9; protocols.append(c[q+7])
        q+=l
    assert q==p+n and eps and len(set(eps))==1
    return {'length':n,'max_packet':eps[0],'endpoints':len(eps),'ss_companions':companions,'protocols':protocols}
def run(root,backup,donordir):
    for sub in ('phase2','phase10','research/tools'): sys.path.insert(0,str(root/sub))
    from audit import load,dec
    from window1_codec import transform,verify_inner
    import vm_w1
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup); assert len(raw)==524288 and sha(raw)==BASE
    def w1(b,o):
        e=b[o:o+0xeffc]; e=e[:(len(e.rstrip(b'\0'))+3)&~3]; d=transform(e); assert verify_inner(d) and transform(d)==e; return d[:-4]
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]
    c0,c1=(w1(raw,o) for o in (0x1000,0x21000))
    src=Path(vm_w1.__file__).read_bytes(); assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    anchor='            elif op==0x54:self.a &= b()'; s=src.decode(); assert s.count(anchor)==1
    ns={}; exec(compile(s.replace(anchor,anchor+'\n            elif op==0x53:a=b();self.put(a,self.get(a)&b())\n            elif op==0x43:a=b();self.put(a,self.get(a)|b())'),'<local-vm>','exec'),ns); VM=ns['VM']
    counts={'descriptor_selection':0,'stock_mode_joint':0,'donor_w1_init':0,'donor_w2_init':0,'donor_w2_switch':0}
    desc={hx(p):usb_descriptor(w,p) for p in (0x5712,0x7d8f,0x578b,0x7dbb,0x7ddb)}
    assert [desc[hx(p)]['max_packet'] for p in (0x5712,0x7d8f,0x578b,0x7dbb,0x7ddb)]==[1024,1024,512,512,64]
    for flag,x,y in itertools.product((0,1),range(256),range(256)):
        v=VM(w,x={0:x,0x4c77:y},bits={0:flag}); assert v.run(0xc4)[0]=='ret'
        p=(0x7d8f if y&16 else 0x5712) if flag else ((0x7dbb if y&16 else 0x578b) if x&2 else 0x7ddb)
        assert (v.get(0x39),v.get(0x3a)*256+v.get(0x3b))==(255,p)
        assert v.writes==[(0x341a,0),(0x341b,desc[hx(p)]['length'])]; counts['descriptor_selection']+=1
    # Same mode fixture, execute UART branch and descriptor branch independently; no temporal scheduling proof.
    for flag,x,y in itertools.product((0,1),range(256),(0,16)):
        v=VM(w,x={0:x,0x4c77:y},d={0x98:0x52},bits={0:flag}); assert v.run(0xbb21,stop=0xbb40)==('stop',0xbb40)
        assert (v.get(0x8d),v.x[0x7071],v.get(0x99))==((0xf2,0,0x33) if flag else (0xf9,2,0x32)); assert v.run(0xc4)[0]=='ret'
        p=v.get(0x3a)*256+v.get(0x3b); assert desc[hx(p)]['max_packet']==(1024 if flag else (512 if x&2 else 64)); counts['stock_mode_joint']+=1
    assert hits(w,b'\x90\x70\x71')==[0xdd2f,0xddce] # all raw offsets, not arbitrary computed DPTR writes
    # Exact W1 initialization body; donor code matches byte-for-byte when present.
    w1_pat=re.compile(re.escape(c0[0xa7ca:0xa7e9]))
    # Match the entire W2 mode branch except relocated LCALL operands.
    mode=re.compile(rb'\x30\x00\x07\x12(..)\x7f\x33\x80\x12\x90\x00\x00\xe0\x20\xe1\x06\x90\x72\x03\x74\x80\xf0\x12(..)\x7f\x32\x12(..)',re.S)
    results={}
    for path in sorted(donordir.rglob('*')):
        if path.suffix.lower()!='.bin':continue
        b=path.read_bytes(); h=sha(b); assert h in DONORS and len(b)==262144
        if h in results:continue
        a,d=(w1(b,o) for o in (0x1000,0x21000)); assert a==d
        q=b[0x10000:0x20000]; assert q==b[0x30000:0x40000]
        init=hits(q,w[0xa963:0xa985]); lo=hits(q,w[0xdd2c:0xdd36]); hi=hits(q,w[0xddcb:0xddd4]); tx=hits(q,w[0xdcd9:0xdce4]); assert len(init)==len(lo)==len(hi)==1 and tx
        matches=[m for m in mode.finditer(q) if int.from_bytes(m[1],'big')==hi[0] and int.from_bytes(m[2],'big')==lo[0] and (int.from_bytes(m[3],'big') in tx or q[int.from_bytes(m[3],'big')]==0x22)]; assert len(matches)==1
        entry=matches[0].start(); tx_entry=int.from_bytes(matches[0][3],'big'); tx_active=tx_entry in tx; wi=[m.start() for m in w1_pat.finditer(a)]
        assert len(wi)==(0 if DONORS[h]=='CE702 107.1.0.4' else 1)
        for p in wi:
            for fc in range(256):
                v=VM(a,x={0xfc03:fc},d={0x89:0xab,0x8b:0x77}); assert v.run(p)[0]=='ret'; assert (v.get(0x89),v.get(0x8d),v.get(0x8b),v.get(0x98),v.get(0x87),v.bit(0x8e))==(0x2b,0xec if fc==0x60 else 0xea,0x77,0x50,0x80,1); counts['donor_w1_init']+=1
        for ie in range(256):
            v=VM(q,d={0xa8:ie,0x98:255}); assert v.run(init[0],stop=init[0]+34)==('stop',init[0]+34); assert (v.get(0x89),v.get(0x8d),v.get(0x8b),v.get(0x98),v.get(0x87),v.get(0xe8))==(0x21,0xf2,0,0x52,0x80,2); counts['donor_w2_init']+=1
        for flag,x in itertools.product((0,1),range(256)):
            v=VM(q,x={0:x},d={0x98:0x52,0x99:0xA5},bits={0:flag}); assert v.run(entry,stop=matches[0].end())==('stop',matches[0].end()); assert (v.get(0x8d),v.x[0x7071],v.get(0x99))==((0xf2,0,0x33 if tx_active else 0xA5) if flag else (0xf9,2,0x32 if tx_active else 0xA5)); assert v.writes==([(0x7203,0x80)] if not flag and not x&2 else [])+[(0x7071,0 if flag else 2)]; counts['donor_w2_switch']+=1
        results[h]={'name':DONORS[h],'w1_init':[hx(p) for p in wi],'w2_init':hx(init[0]),'w2_f9':hx(lo[0]),'w2_f2':hx(hi[0]),'mode_branch':hx(entry),'tx':hx(tx_entry),'mode_tx_active':tx_active,'other_matching_tx_helpers':[hx(p) for p in tx if p!=tx_entry],'w2_literal_7071':[hx(p) for p in hits(q,b'\x90\x70\x71')]}
    assert set(results)==set(DONORS)
    return {'baseline_sha256':BASE,'descriptors':desc,'cases':counts,'total':sum(counts.values()),'donors':results,'clock_model':{'condition':'standard 8051 SMOD=1 Timer1 mode2; effective timer increment clock unknown','reload_ticks':{'EA':22,'EC':20,'F2':14,'F9':7},'required_tick_hz':{str(baud):{hx(th)[2:]:16*(256-th)*baud for th in (0xea,0xec,0xf2,0xf9)} for baud in (9600,19200,38400,57600,115200,230400,460800)},'same_baud_ratio_F2_to_F9':2},'scope':'offline fragments and exact donor signatures; physical baud unknown'}
if __name__=='__main__':
    p=argparse.ArgumentParser(); [p.add_argument(n,type=Path) for n in ('root','backup','donordir','output')]; a=p.parse_args(); r=run(a.root,a.backup,a.donordir); a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print('DIAG2E_PASS',r['cases'],r['total'])
