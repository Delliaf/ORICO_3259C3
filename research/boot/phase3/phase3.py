#!/usr/bin/env python3
"""Offline W01 phase3: callback-node evidence, conservative graph extension and exact aligned sequence comparison.
Requires phase2 w1_flow.py, vendor_compare.py, original audit.py and owner-local inputs. No device I/O, no patches.
"""
import argparse, csv, hashlib, json, zipfile
from collections import defaultdict, Counter
from pathlib import Path
from w1_flow import analyze, decoder, trace, propagate, UNKNOWN
from vendor_compare import checked, load_image, BASELINE, DLL, MP, MFG, OLD_MFG, mfg
from window1_codec import transform, verify_inner

def hx(x):return f'{x:04X}'
def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(fields);w.writerows(rows)

def paired_xram(c,nodes):
    for p in sorted(nodes):
        x=c[p:p+10]
        if len(x)==10 and x[0]==0x90 and x[3]==0x74 and x[5:7]==b'\xf0\xa3' and x[7]==0x74 and x[9]==0xf0 and all(p+i in nodes for i in (3,5,6,7,9)):
            yield p,int.from_bytes(x[1:3],'big'),x[4]*256+x[8]

def immediate_registrations(c,nodes,edges,bank):
    hi,lo,fn=(0x4c,0x4d,0x97d7) if bank==0 else (0x14,0x15,0x1f59)
    for p,t,k in sorted(edges):
        if k!='call' or t!=fn or p<6:continue
        x=c[p-6:p]
        if x[0]==x[3]==0x75 and x[1]==hi and x[4]==lo and p-6 in nodes and p-3 in nodes:
            yield p,x[2]*256+x[5]

def dispatch_pairs(c,nodes):
    for p in sorted(nodes):
        b=c[p:p+8]
        if len(b)==8 and b[0]==0x85 and b[2:4]==b'\x82\x85' and b[5:]==b'\x83\xe4\x73' and all(p+i in nodes for i in (3,6,7)):
            yield p+7,b[4],b[1]

def immediate_pairs(c,nodes,hi,lo):
    for p in sorted(nodes):
        b=c[p:p+6]
        if len(b)!=6 or b[0]!=0x75 or b[3]!=0x75 or p+3 not in nodes:continue
        if (b[1],b[4])==(hi,lo):yield p,b[2]*256+b[5]
        elif (b[1],b[4])==(lo,hi):yield p,b[5]*256+b[2]

def expand(c,dec,bank):
    direct,nodes,edges,stops,_,seeds,extra=analyze(c,dec,bank)
    before=set(nodes);oldedges=set(edges);proof=set();roots={};candidate=set()
    # Known structure: sentinel self-linked in reset, dynamic array base established by multiply-by-six helpers.
    sentinel,dispatcher=(0xe7d9,0x93eb) if bank==0 else (0xd25b,0x1e37)
    dynamic={0xec8c,0xec92,0xec98,0xec9e} if bank==0 else {0xd211,0xd217,0xd21d}
    # Dynamic slots are candidate only; helper yields base + 6*index, range not proven here.
    while True:
        registrations=defaultdict(list)
        for p,a in immediate_registrations(c,nodes,edges,bank):registrations[a].append(p)
        pending={}
        for p,a,t in paired_xram(c,nodes):
            if not 0<t<len(c):continue
            if a==sentinel:reason='sentinel';sites=[None]
            elif a in registrations:reason='explicit-list-registration';sites=registrations[a]
            elif a in dynamic:reason='indexed-list-slot-candidate';sites=[None]
            else:continue
            for s in sites:proof.add((p,a,t,s,reason))
            candidate.add((dispatcher,t,'list-callback-candidate'))
            if t not in nodes and t not in roots:pending[t]=reason
        for p,hi,lo in dispatch_pairs(c,nodes):
            # IRAM and SFR separated; SFR slot context unresolved and never claimed as exact edge.
            for writer,t in immediate_pairs(c,nodes,hi,lo):
                if not 0<t<len(c):continue
                kind='direct-iram-pair-candidate' if hi<0x80 and lo<0x80 else 'sfr-pair-unresolved-context'
                proof.add((writer,(hi<<8)|lo,t,p,kind));candidate.add((p,t,kind))
                if t not in nodes and t not in roots and kind=='direct-iram-pair-candidate':pending[t]=kind
        if not pending:break
        roots.update(pending);nodes,e,s=trace(c,dec,pending,nodes,bank);edges|=e;stops|=s
    return nodes,edges,stops,before,oldedges,proof,candidate,roots,seeds,extra

def aligned_matches(c,d,n,m,k=16):
    idx=defaultdict(list)
    for p in m:
        if p+k<=len(d):idx[d[p:p+k]].append(p)
    out=set()
    for p in sorted(n):
        for q in idx.get(c[p:p+k],[]):
            if not any(c[p:p+k]):continue
            x,y=p,q
            while x in n and y in m and n[x][0]==m[y][0] and c[x:x+n[x][0]]==d[y:y+m[y][0]]:
                x+=n[x][0];y+=m[y][0]
            if x-p>=k:out.add((p,q,x-p))
    res=[]
    for p,q,l in sorted(out,key=lambda a:(-a[2],a[0],a[1])):
        if not any(x<=p and y<=q and p-x==q-y and p+l<=x+z for x,y,z in res):res.append((p,q,l))
    return res

def main():
    ap=argparse.ArgumentParser();ap.add_argument('audit');ap.add_argument('baseline');ap.add_argument('vendor_zip');ap.add_argument('mptool');ap.add_argument('out',type=Path);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    dec=decoder(a.audit);base=checked(load_image(a.baseline),BASELINE)
    with zipfile.ZipFile(a.vendor_zip) as z:dll=checked(z.read(next(n for n in z.namelist() if n.endswith('/JMFWUpdateDll.dll'))),DLL)
    mp=checked(Path(a.mptool).read_bytes(),MP)
    cs={};ns={};summ=[]
    for bank in (0,1):
        off=bank*0x20000+0x1000;raw=base[off:off+0xeffc];end=(len(raw.rstrip(b'\0'))+3)&~3;decoded=transform(raw[:end]);assert verify_inner(decoded);c=decoded[:-4];name=f'w1b{bank}';cs[name]=c
        n,e,s,before,olde,proof,cand,roots,seeds,extra=expand(c,dec,bank);ns[name]=n
        states=propagate(n,{x for x in e if x[2]!='indirect-candidate'},[*seeds,*extra,*roots])
        csvout(a.out/f'{name}_evidence.csv',['writer_offset','slot_or_pair','target_offset','registration_or_dispatch_offset','kind'],((hx(p),hx(slot),hx(t),'' if q is None else hx(q),k) for p,slot,t,q,k in sorted(proof,key=lambda z:(z[0],z[1],z[2],-1 if z[3] is None else z[3],z[4]))))
        csvout(a.out/f'{name}_edges.csv',['source','target','kind','target_decoded'],((hx(p),hx(t),k,t in n) for p,t,k in sorted(e|cand)))
        csvout(a.out/f'{name}_roots.csv',['entry','reason','decoded'],((hx(p),r,p in n) for p,r in sorted(roots.items())))
        csvout(a.out/f'{name}_mmio.csv',['offset','access','address','A','new_node'],((hx(p),ins,'?' if l is None or h is None else hx(h*256+l),'?' if v is None else hx(v),p not in before) for p,(_,ins,_) in sorted(n.items()) if ins.startswith('MOVX') for l,h,v in [states.get(p,UNKNOWN)]))
        (a.out/f'{name}_new_local.asm').write_text('\n'.join(f'{p:04X} {c[p:p+n[p][0]].hex(" "):<9} {n[p][1]}' for p in sorted(set(n)-before))+'\n')
        # Local low-level IR, not recompilable C. Flow targets are kept in edges.csv.
        lines=['// Candidate low-level IR; offsets assume origin 0. No hardware semantics inferred.']
        for p,(length,ins,t) in sorted(n.items()):
            l,h,v=states.get(p,UNKNOWN);addr='DPTR' if l is None or h is None else '0x'+hx(h*256+l);op=ins.split()[0]
            stmt='INSN("'+ins+'");'
            if ins=='MOVX A,@DPTR':stmt=f'A = XRAM[{addr}];'
            elif ins=='MOVX @DPTR,A':stmt=f'XRAM[{addr}] = '+('A' if v is None else '0x'+f'{v:02X}')+';'
            elif op in ('LCALL','ACALL'):stmt=f'call_{t:04X}();'
            elif op in ('LJMP','AJMP','SJMP'):stmt=f'goto L_{t:04X};'
            elif op=='JMP':stmt='goto_indirect(A + DPTR);'
            elif op in ('RET','RETI'):stmt='return;' if op=='RET' else 'return_from_interrupt();'
            elif t is not None:stmt=f'if (COND("{ins}")) goto L_{t:04X};'
            lines.append(f'L_{p:04X}: {stmt} // '+('phase2' if p in before else 'phase3 candidate'))
        (a.out/f'{name}_pseudo_local.c').write_text('\n'.join(lines)+'\n')
        summ.append(dict(bank=bank,previous_nodes=len(before),nodes=len(n),new_nodes=len(set(n)-before),bytes=sum(x[0] for x in n.values()),payload_bytes=len(c),new_direct_edges=len(e-olde),new_roots=len(roots),roots_decoded=sum(p in n for p in roots),explicit_registration_evidence=sum(x[-1]=='explicit-list-registration' for x in proof),list_candidate_edges=sum(x[-1]=='list-callback-candidate' for x in cand),new_inline_switch_edges=sum(x[-1]=='inline-switch' for x in e-olde),indirect_sites=sum(v[1]=='JMP @A+DPTR' for v in n.values()),iram_candidates=sum(x[-1]=='direct-iram-pair-candidate' for x in cand),sfr_context_candidates=sum(x[-1]=='sfr-pair-unresolved-context' for x in cand)))
    cs['w2']=base[0x10000:0x10000+0xdf65]
    for name,b in [('mfg4020',checked(mp[0x1cc250:0x1cc250+65536],OLD_MFG)),('mfg4021',checked(dll[0xf94f0:0xf94f0+65536],MFG))]:
        mfg(b,dec);cs[name]=b[0x200:-16]
    for name in ('w2','mfg4020','mfg4021'):
        c=cs[name];seeds=[p for p in (0,3,11,19,27,35,43,51,59,67) if c[p]==2];ns[name]=trace(c,dec,seeds)[0]
    pairs=[('mfg4020','mfg4021'),('w2','mfg4020'),('w2','mfg4021'),('w1b0','mfg4021'),('w1b1','mfg4021'),('w1b0','w1b1'),('w2','w1b0')];rows=[];matches_summary=[]
    for x,y in pairs:
        r=aligned_matches(cs[x],cs[y],ns[x],ns[y]);rows.extend((x,y,hx(p),hx(q),l,hashlib.sha256(cs[x][p:p+l]).hexdigest()) for p,q,l in r);matches_summary.append(dict(a=x,b=y,segments=len(r),longest=max((l for p,q,l in r),default=0),sum_bytes_not_unique=sum(l for p,q,l in r)))
    csvout(a.out/'exact_matches.csv',['a','b','a_offset','b_offset','length','sha256'],rows)
    result=dict(baseline=BASELINE,banks=summ,comparison=matches_summary,comparison_nodes={k:len(v) for k,v in ns.items()});(a.out/'summary.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
