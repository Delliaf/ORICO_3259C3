#!/usr/bin/env python3
"""Offline UART catalog from verified original and recovered instruction boundaries."""
import argparse, csv, hashlib, json, re, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
ROOTS={'W1b0':{0x8cfb:'format',0x9aa1:'format',0x9cea:'string',0xa5f7:'hex',0xa8d1:'hex',0xa952:'char'},'W1b1':{0x1a8f:'format',0x209e:'format',0x2114:'string',0x24bb:'hex',0x25ad:'hex',0x262d:'char'},'W2':{0xd6ef:'string-line',0xd8b3:'string',0xdcd9:'char',0xdce4:'char',0xdcef:'char',0xddae:'newline',0xce80:'hex'}}
def sha(b): return hashlib.sha256(b).hexdigest()
def hx(v): return f'{v:04X}'
def catalog(root,backup):
    for sub in ('phase2','research/tools'): sys.path.insert(0,str(root/sub))
    from audit import load,dec
    from window1_codec import transform,verify_inner
    assert sha(backup.read_bytes())==ZIP
    raw=load(backup); assert len(raw)==524288 and sha(raw)==BASE
    views={}; rows={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc]; enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
        d=transform(enc); assert verify_inner(d) and transform(d)==enc
        name=f'W1b{i}'; views[name]=d[:-4]; rows[name]={}; cursor=0
        for line in (root/f'phase13/out/bank{i}_lossless_LOCAL.jsonl').read_text().splitlines():
            r=json.loads(line); p=r['offset']; b=bytes.fromhex(r['bytes']); assert p==cursor and d[p:p+len(b)]==b; cursor+=len(b)
            if r['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p); assert n==len(b) and s==r['instruction_or_note']; rows[name][p]=(n,s,t,r['kind'])
        assert cursor==len(d)
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]; views['W2']=w; rows['W2']={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line)
        if m and not m[2].startswith('.'):
            p=int(m[1],16); n,s,t=dec(w,p); assert s==m[2]; rows['W2'][p]=(n,s,t,'candidate-code')
    with (root/'phase16/out/w2_orphans.csv').open() as f:
        for r in csv.DictReader(f):
            p=int(r['start'],16); end=int(r['end_exclusive'],16)
            while p<end:
                assert p not in rows['W2']; n,s,t=dec(w,p); rows['W2'][p]=(n,s,t,'orphan-code'); p+=n
            assert p==end
    out=[]; counts={}
    for name,c in views.items():
        rr=rows[name]; incoming={}
        for p,(n,s,t,k) in rr.items():
            if t is not None: incoming.setdefault(t,[]).append(p)
        stats={}
        for entry,kind in ROOTS[name].items():
            assert entry in rr; items=[]
            for p,(n,s,t,k) in sorted(rr.items()):
                if t!=entry or s.split()[0] not in ('LCALL','ACALL','LJMP','AJMP','SJMP'): continue
                item={'view':name,'site':hx(p),'entry':hx(entry),'kind':kind,'boundary':k,'transfer':s.split()[0]}
                # Adjacent literal pair only. No known incoming branch to the middle or call.
                if kind.startswith('string') and p>=4 and p-4 in rr and p-2 in rr and c[p-4]==0x7e and c[p-2]==0x7f and not incoming.get(p-2) and not incoming.get(p):
                    ptr=c[p-3]*256+c[p-1]; end=c.find(b'\0',ptr,min(ptr+200,len(c)))
                    if end>ptr and all(b in (9,10,13) or 32<=b<127 for b in c[ptr:end]):
                        item.update(pointer=hx(ptr),text=c[ptr:end].decode('ascii'))
                items.append(item)
            out.extend(items); stats[hx(entry)]={'transfers':len(items),'literal':sum('text' in x for x in items)}
        counts[name]={'boundaries':len(rr),'roots':stats}
    return {'baseline_sha256':BASE,'counts':counts,'sites':out,'scope':'static direct transfers and adjacent literal pointers; not runtime reachability; local only'}
def normalize(b):
    # Collapse opposite newline pairs, not repeated same bytes; retain original offsets.
    out=bytearray(); offsets=[]; i=0
    while i<len(b):
        offsets.append(i); x=b[i]; out.append(10 if x in (10,13) else x); i+=1
        if x in (10,13) and i<len(b) and b[i] in (10,13) and b[i]!=x: i+=1
    offsets.append(len(b)); return bytes(out),offsets
def decode(cat,raw,min_length=5):
    data,offsets=normalize(raw); patterns={}
    for s in cat['sites']:
        if 'text' not in s: continue
        key=normalize(s['text'].encode('ascii'))[0]
        if len(key.strip())<min_length: continue
        patterns.setdefault(key,[]).append({k:s[k] for k in ('view','site','entry','pointer')})
    result=[]
    for key,sites in patterns.items():
        p=data.find(key)
        while p>=0:
            result.append({'start':offsets[p],'end':offsets[p+len(key)],'text':key.decode('ascii'),'candidates':sites}); p=data.find(key,p+1)
    return sorted(result,key=lambda x:(x['start'],x['end'],x['text']))
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='mode',required=True)
    c=sub.add_parser('catalog'); [c.add_argument(n,type=Path) for n in ('root','backup','output')]
    d=sub.add_parser('decode'); [d.add_argument(n,type=Path) for n in ('catalog','capture','output')]; d.add_argument('--min-length',type=int,default=5)
    a=p.parse_args()
    if a.mode=='catalog': r=catalog(a.root,a.backup)
    else:
        if a.min_length<1: p.error('min length must be positive')
        r={'capture_sha256':sha(a.capture.read_bytes()),'matches':decode(json.loads(a.catalog.read_text()),a.capture.read_bytes(),a.min_length),'scope':'literal matches only; unknown bytes not discarded from original capture; no unique caller or event proof'}
    a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
if __name__=='__main__': main()
