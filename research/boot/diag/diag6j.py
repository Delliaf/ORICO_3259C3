#!/usr/bin/env python3
"""Offline XDATA evidence map; local address provenance is not a live whitelist."""
import argparse,collections,csv,hashlib,json,re,sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def hx(v):return f'{v:04X}'
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load,dec,ops,pat
    from window1_codec import transform,verify_inner
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    codes={};rows={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];d=transform(enc);assert verify_inner(d) and transform(d)==enc
        name=f'W1b{i}';codes[name]=d[:-4];rr={};cursor=0
        for line in (root/f'phase13/out/bank{i}_lossless_LOCAL.jsonl').read_text().splitlines():
            j=json.loads(line);p=j['offset'];b=bytes.fromhex(j['bytes']);assert p==cursor and d[p:p+len(b)]==b;cursor+=len(b)
            if j['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p);assert n==len(b) and s==j['instruction_or_note'];rr[p]=(n,s,t)
        assert cursor==len(d);rows[name]=rr
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65];codes['W2']=w;rr={}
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
    rows['W2']=rr;assert [len(rows[k]) for k in ('W1b0','W1b1','W2')]==[20911,4270,29363]
    # W1: prior conditional abstract domains; preserve view identity and uncertainty.
    dp=root/'phase16/out/flow/all_movx_LOCAL.csv';assert sha(dp.read_bytes())=='2a0e39cd67cfc09ae2671556e8cc9292741280bdcb7c9108ccbd22c5e06a9c1e'
    with dp.open() as f:domains=list(csv.DictReader(f))
    assert len(domains)==4318
    sites={};index=collections.defaultdict(list);uncertain={};totals={}
    def add(name,p,role,ad,proof,anchor=None):
        rec={'site':hx(p),'role':role,'address':hx(ad) if ad is not None else None,'proof':proof}
        if anchor is not None:rec['anchor']=hx(anchor)
        assert (name,p) not in sites;sites[name,p]=rec
        if ad is not None:index[name,ad].append(rec)
    for i in range(2):
        name=f'W1b{i}';c=codes[name];ds={int(j['site'],16):j for j in domains if int(j['bank'])==i};assert set(ds)=={p for p in rows[name] if c[p] in (0xe0,0xf0)}
        uncertain[name]=[]
        for p,j in sorted(ds.items()):
            lo,hi=int(j['dpl_bitmap'],16),int(j['dph_bitmap'],16);assert lo and hi
            role='read' if c[p]==0xe0 else 'write';single=lo.bit_count()==hi.bit_count()==1
            assert single==(j['domain']=='singleton')
            ad=(hi.bit_length()-1)*256+lo.bit_length()-1 if single else None
            add(name,p,role,ad,'prior-conditional-'+j['domain'])
            if not single:uncertain[name].append((p,role,lo,hi,j['domain']))
    # W2: recover local DPTR anchors; abandon on every known entry, call, branch,
    # gap, direct DPTR/DPS operand, or possible indirect jump. No global proof.
    entries={t for _,_,t in rr.values() if t is not None}
    for file,col in (('phase16/out/w2_switches.csv','target'),('phase15/out/w2_new_roots.csv','target')):
        with (root/file).open() as f:entries.update(int(j[col],16) for j in csv.DictReader(f))
    # W2 immediate callback candidates from earlier audit grammar, including 5C pair.
    for p in rr:
        if w[p]==0x75 and p+3 in rr and w[p+1] in (0x54,0x58,0x5c,0x60,0x64,0x68,0x6c) and w[p+3]==0x75 and w[p+4]==w[p+1]+1:entries.add(w[p+2]*256+w[p+5])
    prev=None;ad=None;anchor=None
    for p,(n,s,t) in sorted(rr.items()):
        if prev!=p or p in entries:ad=anchor=None
        op=w[p];template=ops[op];k=p+1;direct=[]
        for f in pat.findall(template):
            if f=='d':direct.append(w[k])
            k+=2 if f in 'wl' else 1
        assert k==p+n
        if op==0x90:ad=int.from_bytes(w[p+1:p+3],'big');anchor=p
        elif op==0xa3 and ad is not None:ad=(ad+1)&65535
        elif any(a in (0x82,0x83,0x84,0x85,0x86) for a in direct):ad=anchor=None
        if op in (0xe0,0xf0,0xe2,0xe3,0xf2,0xf3):
            a=ad if op in (0xe0,0xf0) else None
            add('W2',p,'read' if op<0xf0 else 'write',a,'local-linear-anchor' if a is not None else 'unresolved',anchor if a is not None else None)
        if t is not None or template in ('RET','RETI','JMP @A+DPTR','RESERVED'):ad=anchor=None
        prev=p+n
    assert {p for name,p in sites if name=='W2'}=={p for p in rr if w[p] in (0xe0,0xf0,0xe2,0xe3,0xf2,0xf3)}
    # Each recovered anchor is checked independently by rewalking its instruction interval.
    checks=0
    for (name,p),r in sites.items():
        if r['proof']!='local-linear-anchor':continue
        q=int(r['anchor'],16);assert w[q]==0x90;ad=int.from_bytes(w[q+1:q+3],'big');q+=3
        while q<p:
            n,s,t=rr[q];assert t is None and q not in entries and not s.startswith(('RET','JMP','RESERVED'))
            if w[q]==0xa3:ad=(ad+1)&65535
            q+=n
        assert q==p and hx(ad)==r['address'];checks+=1
    # Distinguish an internal CODE-copy primitive from a host-selectable reader.
    code_calls=[hx(p) for p,(n,s,t) in sorted(rr.items()) if t==0xab1c]
    assert code_calls==['0082','0452','1F59','213B','228E','23DA','28EA','3B2C','69DD','69F3','6A06','6A1F','6A38','83F5','9D85','DAF6']
    assert not any(0x0c69<=int(p,16)<0x0f94 for p in code_calls)
    from vm_w1 import VM
    assert sha((root/'phase10/vm_w1.py').read_bytes())=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    copy_cases=0
    for source in (0x0200,0x2000,0x5800,0xbd00):
        for n in range(256):
            count=n or 256;dest=0xc000
            expected=list(enumerate(w[source:source+count],dest))
            for ea in (0,128):
                # Set XDATA at the same numeric source to the complement of CODE.
                x={source+i:w[source+i]^255 for i in range(count)}
                for bank in range(4):
                    d={0xd0:bank*8,0xa8:ea,0x99:0x5a,0x86:1,bank*8+3:n,bank*8+4:dest>>8,bank*8+5:dest&255,bank*8+6:source>>8,bank*8+7:source&255}
                    v=VM(w,x=x,d=d);assert v.run(0xab1c)[0]=='ret'
                    assert v.writes==expected and not v.reads and v.get(0xa8)==ea and v.get(0x99)==0x5a and v.get(0x86)==0 and not v.stack
                    assert all(v.x[a]==b for a,b in x.items());copy_cases+=1
    # Small semantic registry grounded in earlier bounded replay, not inferred from ranges.
    fields=[('W1b0',0xe7e4,1,'UART gate','DIAG2D'),('W1b1',0xd265,1,'UART gate','DIAG2D'),('W1b0',0xe787,1,'management busy','Phase22A3'),('W1b0',0xe798,2,'management pending flags','Phase22A3'),('W1b0',0xe79d,1,'management buffer selector','Phase22A3'),('W1b0',0xe788,10,'management event bytes','Phase22A4'),('W2',0x3508,1,'service state counter','DIAG6E'),('W2',0x341c,2,'response length BE16','DIAG6B'),('W2',0x34f8,8,'saved operation context','DIAG6E'),('W2',0x34ac,4,'configured VID/PID','DIAG6F'),('W2',0x34e0,20,'configured serial (private)','DIAG6G'),('W2',0x4c6d,5,'standby flag and timer BE32','DIAG6F'),('W2',0x3fa9,4,'provisioning report flags','DIAG6G'),('W2',0x4c00,8,'rotation report words','DIAG6G'),('W2',0x3f10,4,'block limit exponent candidates','DIAG6H'),('W2',0x3fad,1,'queue cursor','DIAG6E'),('W2',0x3faf,32,'queue slot table','DIAG6D/6E'),('W2',0x35d0,32,'command staging (private)','DIAG6D'),('W2',0x3a00,256,'response staging (private)','DIAG6B'),('W2',0x4ff9,1,'configuration byte, meaning unknown','DIAG6I'),('W2',0x7026,1,'transport busy/trigger','DIAG6C'),('W2',0x50e2,1,'drain predicate','DIAG6D'),('W2',0x714c,1,'SPI-like busy/trigger','DIAG6I'),('W2',0x705f,1,'generated identifier source','DIAG6G'),('W2',0x7058,2,'fixed opaque pair','DIAG6E')]
    registry=[]
    for name,start,n,label,evidence in fields:
        refs=[r for a in range(start,start+n) for r in index[name,a]]
        possible=collections.Counter()
        for p,role,lo,hi,kind in uncertain.get(name,[]):
            if any((lo>>(a&255)&1) and (hi>>(a>>8)&1) for a in range(start,start+n)):possible[role+'_'+kind]+=1
        registry.append({'view':name,'start':hx(start),'length':n,'label':label,'evidence':evidence,'anchored_reads':sum(r['role']=='read' for r in refs),'anchored_writes':sum(r['role']=='write' for r in refs),'possible_w1_sites':dict(possible),'physical_read_safe':False,'live_allowed':False})
    for name in rows:
        rs=[r for (v,p),r in sites.items() if v==name];a={int(r['address'],16) for r in rs if r['address'] is not None}
        totals[name]={'sites':len(rs),'proof_counts':dict(collections.Counter(r['proof'] for r in rs)),'distinct_anchored_addresses':len(a),'anchored_reads':sum(r['address'] is not None and r['role']=='read' for r in rs),'anchored_writes':sum(r['address'] is not None and r['role']=='write' for r in rs)}
    full={'baseline_sha256':BASE,'boundaries':{k:len(v) for k,v in rows.items()},'totals':totals,'w2_anchor_rechecks':checks,'code_copy':{'helper':'AB1C','direct_transfer_sites':code_calls,'synthetic_cases':copy_cases,'host_selectable_code_read':'not established'},'fields':registry,'sites':{name:[r for (v,p),r in sorted(sites.items()) if v==name] for name in rows},'scope':'conditional local code references only; unknown aliases, callbacks, IRQ, MMIO semantics and unobserved addresses; no device access','live_whitelist':[]}
    return full
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in r.items() if k not in ('sites','fields')},sort_keys=True))
