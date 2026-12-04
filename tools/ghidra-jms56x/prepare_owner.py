#!/usr/bin/env python3
"""Reproduce exact archived classification on the authorized private host."""
import argparse,csv,hashlib,importlib.util,json,os,sys
from pathlib import Path
R=Path(__file__).resolve().parent
def need(ok,msg):
    if not ok: raise ValueError(msg)
def blob(b): return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def sha(b): return hashlib.sha256(b).hexdigest()
def unpack():
    for name in ('sources-a.json','sources-b.json'):
        for p,row in json.loads((R/name).read_text()).items():
            f=R/p
            need(f.resolve().is_relative_to(R),'path')
            b=row['source'].encode()
            need(blob(b)==row['blob'],'source mismatch '+p)
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(b)
    need(blob((R/'window1_codec.py').read_bytes())=='f5f717166b9a1a2274a2be2b2350a8f9a3942ca6','codec mismatch')
def main():
    os.umask(0o077)
    unpack()
    for p in ('phase13','phase12','phase10','phase5/completion','phase5','phase4','phase3','phase2'):sys.path.insert(0,str(R/p))
    from window1_codec import transform, verify_inner, load_image, BANKS, BASELINE
    from graph_closure import discover
    from window1_closure import make_partition, ORPHANS
    from w1_flow import decoder
    from register_compare import w2_nodes
    from classified_decompiler import prepare, VIEWS, BACKUP
    import audit
    backup=R/'binaries_only.zip'
    need(sha(backup.read_bytes())==BACKUP,'backup')
    raw=load_image(backup);need(sha(raw)==BASELINE and len(raw)==524288,'SPI identity')
    expected={
      'w1b0':('bb54202ffb06ecb1fa2894a6f87aa61a8ad015d065b6363f13f5c2afe86e45ea','61ffa4343265920f121d542562b6e0e87b973dd01fc3757d1c50eef4605d9e0d'),
      'w1b1':('543255a07e140ac121a5cf19ca3c25dbc582fecec903d5e46b8c92630db5ef4f','05a4f09509654bc1fa0ef7e5f5a9c86ac8da13a3e8db54baa9f8880f42cbf4f8'),
      'w2':('a22faace882ce7252d38f930ae071e893a0d2811530fdd799845ca45dc3fb3d9','636c46189782d7f4ec0a57c90ad4f84897f15afce3aeb620f7397e4b186300fa')}
    out=R/'original-plan';out.mkdir(mode=0o700,exist_ok=False)
    def verified(v,c,starts,roots):
        need((len(c),sha(c),len(starts))==VIEWS[v],'view identity')
        a=sha(''.join(f'I\t{p}\t{n}\t{k}\n' for p,(n,k) in sorted(starts.items())).encode())
        b=sha(''.join(f'{r}\n' for r in sorted(roots)).encode())
        need((a,b)==expected[v],'classification or roots mismatch '+v+' '+a+' '+b)
        result=prepare(out/v,v,c,starts,roots)
        print(v,'EXACT_CLASSIFICATION_PASS',json.dumps(result,sort_keys=True),flush=True)
    d=decoder(str(R/'phase2/audit.py'))
    for i,(base,size) in enumerate(BANKS):
        decoded=transform(raw[base:base+size]);need(verify_inner(decoded),'inner checksum')
        c=decoded[:-4]; n,*_=discover(c,d,i)
        records,_,_=make_partition(c,n,d,i)
        starts={p:(sz,k) for p,sz,k,_,_ in records if k in ('candidate-code','orphan-code','isolated-ret')}
        verified('w1b'+str(i),c,starts,set(ORPHANS[i]))
    c=raw[0x10000:0x1df65];need(c==raw[0x30000:0x3df65],'W2 copies')
    n=w2_nodes(c,R/'phase2/audit.py');need(len(n)==28562,'prior W2 count')
    prior=set(n);seeds=set(n)
    for site in (0x8013,0x954d):
        p=site-18;need(c[p:p+3]==bytes.fromhex('b40c00') and c[p+3]==0x50,'table predecessor')
        need(c[p+5:site+1]==b'\x90'+(site+1).to_bytes(2,'big')+bytes.fromhex('75f003a4c58325f0c58373'),'table prefix')
        for j in range(12):
            t=site+1+3*j;need(c[t]==2,'table entry');seeds.add(t)
    while True:
        n,e,conf,own=audit.trace(c,sorted(seeds),len(c));need(not conf and prior<=set(n),'W2 CFG')
        add=set()
        for p in sorted(n):
            q=c[p:p+6]
            if len(q)==6 and q[0]==q[3]==0x75 and q[1] in (0x54,0x58,0x5c,0x60,0x68,0x6c) and q[4]==q[1]+1 and p+3 in n:
                t=q[2]*256+q[5]
                if t not in n and 0<t<len(c):add.add(t)
        if not add:break
        seeds.update(add)
    need(len(n)==28953,'W2 main count')
    starts={p:(r[0],'candidate-code') for p,r in n.items()};roots=set()
    for r in csv.DictReader((R/'phase16/out/w2_orphans.csv').read_text().splitlines()):
        p=int(r['start'],16);end=int(r['end_exclusive'],16);roots.add(p);count=0
        while p<end:
            sz,ins,_=audit.dec(c,p);need(p not in starts and ins not in ('DB','RESERVED'),'orphan boundary')
            starts[p]=(sz,'orphan-code');p+=sz;count+=1
        need(p==end and count==int(r['instructions']),'orphan extent')
    verified('w2',c,starts,roots)
    print('ALL_ORIGINAL_CLASSIFICATIONS_EXACT',flush=True)
if __name__=='__main__':main()
