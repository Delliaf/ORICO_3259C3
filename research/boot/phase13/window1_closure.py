#!/usr/bin/env python3
"""Lossless owner-local Window 1 analysis. Read-only; no flashing or device I/O.
Candidate CFG and orphan disassembly are deliberately separate. All binary-bearing
IR/listings are generated locally, not committed. This is not a C reimplementation.
"""
import argparse, csv, hashlib, itertools, json, re, sys
from pathlib import Path
from collections import Counter, defaultdict
from graph_closure import discover, classified_gaps
from phase3 import dispatch_pairs, immediate_pairs, paired_xram, immediate_registrations
from w1_flow import decoder
from phase3_checks import get_banks
from register_compare import local_xdata
from window1_codec import transform, verify_inner, inner_checksum, load_image, BASELINE, BANKS
from vm_w1 import VM
from phase3_checks import VM as JumpVM
from assemble_w1 import Assembler


def hx(x): return f'{x:04X}'
def sha(x): return hashlib.sha256(x).hexdigest()
def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(fields);w.writerows(rows)

def check(ok,msg):
    if not ok: raise AssertionError(msg)

# Entry boundaries manually reviewed from phase12 gap listings. Standalone RET
# bytes deliberately separated from preceding JMP wrappers. No runtime entry claim.
ORPHANS={0:{0x8cfb:'diagnostic_hex32',0x93ed:'diagnostic_clock_snapshot',0xaa38:'pwr_hst_off_listen',0xac3c:'context2_dispatch',0xad5d:'event_mask_or',0xad75:'event_flag_or',0xad93:'pad_clear'},
         1:{0x1a8f:'diagnostic_hex32',0x1b5a:'pad_snapshot_reconfigure',0x1d5b:'diagnostic_clock_snapshot',0x209e:'diagnostic_hex16',0x22e1:'pad_restore',0x23b7:'context_scan',0x2577:'secondary_context_setup',0x265b:'indexed_context_pad',0x26dd:'sfr_fc84_init',0x2729:'pad_poll',0x279d:'pad_clear'}}

# Standard 8051 direct operand syntax as emitted by audit.py. Exclude bit operands
# (addressing is different) and immediate constants/branch targets.
DIRECT=re.compile(r'^0x([0-9A-F]{2})$')
BIT_OPS={'JB','JNB','JBC','SETB','CLR','CPL','MOV','ANL','ORL'}
def sfr_refs(ins):
    op,_,s=ins.partition(' ');args=s.split(',') if s else []
    if op in ('JB','JNB','JBC'):
        args=args[:1];mode=['bit-read/write' if op=='JBC' else 'bit-read']
    elif op in ('SETB','CLR','CPL') and args and DIRECT.match(args[0]):
        mode=['bit-rmw' if op=='CPL' else 'bit-write']
    elif op=='MOV' and 'C' in args:
        mode=['bit-write','ignore'] if args[-1]=='C' else ['ignore','bit-read']
    elif op in ('ANL','ORL') and args and args[0]=='C':
        args=[a.lstrip('/') for a in args];mode=['ignore','bit-read']
    elif op in ('MOV','MOVX','MOVC'):
        mode=['write','read']
    elif op in ('PUSH','CJNE','ADD','ADDC','SUBB'):
        mode=['read']*len(args)
    elif op=='POP':mode=['write']
    elif op in ('XCH','XCHD'):mode=['rmw']*len(args)
    elif op in ('ANL','ORL','XRL','INC','DEC','DJNZ'):
        mode=['rmw']+['read']*(len(args)-1)
    else:return
    for a,m in zip(args,mode):
        x=DIRECT.match(a)
        if not x or m=='ignore':continue
        val=int(x.group(1),16)
        if val>=128:yield (val&0xf8 if m.startswith('bit-') else val),m,(val if m.startswith('bit-') else None)

def make_partition(c,n,dec,bank):
    gaps=classified_gaps(c,n,bank,dec);records=[];orph={};entries=[]
    for p,(size,ins,t) in n.items(): records.append((p,size,'candidate-code',ins,t))
    for _,a,z,_,kind,note in gaps:
        p,q=int(a,16),int(z,16)
        if kind!='orphan-code-shaped':records.append((p,q-p,kind,note,None));continue
        while p<q:
            size,ins,t=dec(c,p);check(p+size<=q and size>0,('orphan bounds',bank,p))
            k='orphan-code' if p in ORPHANS[bank] or any(x<=p for x in ORPHANS[bank] if int(a,16)<=x<q) else 'isolated-ret'
            if k=='isolated-ret':check(ins=='RET',('isolated non-ret',bank,p))
            orph[p]=(size,ins,t);records.append((p,size,k,ins,t));p+=size
    records.sort();p=0
    for a,size,kind,ins,t in records:
        check(a==p,('partition',bank,a,p));p+=size
    check(p==len(c),'full partition');return records,orph,gaps

def indirect_map(c,n,orph,bank,edges):
    out=[];pairs={p:(h,l) for p,h,l in dispatch_pairs(c,n|orph)}
    for p,(size,ins,t) in sorted((n|orph).items()):
        if ins!='JMP @A+DPTR':continue
        if p in pairs:
            h,l=pairs[p];ts=sorted({t for _,t in immediate_pairs(c,n|orph,h,l)})
            out.append((bank,hx(p),'candidate' if p in n else 'orphan',f'direct {h:02X}:{l:02X}',len(ts),';'.join(map(hx,ts)), 'literal candidate set only; runtime context and dynamic stores not proven'))
        elif bank==0 and p==0x7ccb:
            ts=sorted({t for q,t,k in edges if k=='inline-constant-return'})
            out.append((bank,hx(p),'candidate','inline constant return',len(ts),';'.join(map(hx,ts)),'stack-derived return for known callsites'))
        elif bank==0 and p==0x7d00:
            ts=sorted({t for q,t,k in edges if k=='inline-switch'})
            out.append((bank,hx(p),'candidate','inline switch',len(ts),';'.join(map(hx,ts)),'known inline switch tables; phase12 tests'))
        elif p==(0x93eb if bank==0 else 0x1e37):
            sentinel=0xe7d9 if bank==0 else 0xd25b
            dynamic={0xec8c,0xec92,0xec98,0xec9e} if bank==0 else {0xd211,0xd217,0xd21d}
            slots={sentinel}|dynamic|{a for q,a in immediate_registrations(c,n,edges,bank)}
            ts=sorted({t for q,a,t in paired_xram(c,n) if a in slots and t in n})
            out.append((bank,hx(p),'candidate','XDATA linked list',len(ts),';'.join(map(hx,ts)),'literal registered callbacks; list contents dynamic'))
        else:out.append((bank,hx(p),'candidate' if p in n else 'orphan','unresolved',0,'','no finite target proof'))
    return out

class SerialVM(VM):
    """Explicit synthetic always-ready serial transmitter; not real timing or IRQs."""
    def __init__(self,*args,**kwargs):
        self.tx=[];super().__init__(*args,**kwargs)
    def put(self,a,v):
        super().put(a,v)
        if a==0x99:
            self.tx.append(v&255);super().put(0x98,self.get(0x98)|2)


def fragment_tests(B):
    counts=Counter()
    # Both local hex32 orphans actually emit identical formatted UART bytes.
    for bank,start,gate,ret in [(0,0x8cfb,0xe7e4,0x8d63),(1,0x1a8f,0xd265,0x1af7)]:
        for val,ready,ea in itertools.product(range(256),(0,1,255),(0,1)):
            data=[val,(val+0x17)&255,val^0x55,255-val]
            v=SerialVM(B[bank],{gate:ready},{**{4+i:x for i,x in enumerate(data)},0xa8:ea<<7})
            check(v.run(start)==('ret',ret),('hex32 return',bank,val));check(v.tx==list(''.join(f'{x:02X}' for x in data).encode()) if not ready else not v.tx,'hex32 serial')
            check(v.get(0xa8)==ea<<7,'EA restored');check(not v.writes,'no xdata writes');counts['hex32_serial']+=1
    for val,gate,ea in itertools.product(range(256),(0,1,255),(0,1)):
        v=SerialVM(B[1],{0xd265:gate},{6:val,7:val^0xa5,0xa8:ea<<7})
        check(v.run(0x209e)==('ret',0x20da),'hex16 return');check(v.tx==list(f'{val:02X}{val^0xa5:02X}'.encode()) if not gate else not v.tx,'hex16 serial');check(v.get(0xa8)==ea<<7,'hex16 EA');counts['hex16_serial']+=1
    # Orphan clock diagnostic, stub only text logger + formatted byte printer.
    for bank,start,logger,fmt,ret in [(0,0x93ed,0x9cea,0xa5f7,0x9437),(1,0x1d5b,0x2114,0x24bb,0x1da5)]:
        for seed in range(256):
            x={0xfce0+i:(seed+i*17)&255 for i in range(7)};v=VM(B[bank],x)
            check(v.run(start,stub=(logger,fmt))==('ret',ret),'clock snapshot return')
            check(v.writes==[(0xfce7,1),(0xfce7,0)],'clock gate writes');check([r for _,t,r in v.calls if t==fmt]==[x[a] for a in range(0xfce6,0xfcdf,-1)],'clock snapshot values');counts['clock_snapshot']+=1
    pads=[0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10]
    for seed in range(256):
        x={p:(seed+i*37)&255 for i,p in enumerate(pads)};v=VM(B[1],x|{0xfb20:0})
        check(v.run(0x1b5a)==('ret',0x1bb9),'snapshot return');want=[(0xfcd0+i,x[p]) for i,p in enumerate(pads)]+[(0xfb12,0x12),(0xfb02,2),(0xfb0f,10),(0xfb0d,11),(0xfb10,16),(0xfa02,27),(0xfa0a,12),(0xfa0b,12),(0xfa10,3)]
        check(v.writes==want,'snapshot writes');v.writes=[];check(v.run(0x22e1)==('ret',0x230e),'restore return');check(v.writes==[(0xfb20,0)]+[(p,x[p]) for p in (0xfa0a,0xfa0b,0xfa10,0xfa02,0xfa12)],'restore writes');counts['bank1_pad_snapshot_restore']+=1
    for x,mask in itertools.product(range(256),range(256)):
        v=VM(B[0],{0xe78a:x},{0xa6:mask});check(v.run(0xad5d)==('ret',0xad64),'mask return');check(v.writes==[(0xe78a,x|mask)],'mask result');counts['event_mask_or']+=1
    for x in range(256):
        v=VM(B[0],{0xe791:x});check(v.run(0xad75)==('ret',0xad7c),'flag return');check(v.writes==[(0xe791,x|64)],'flag writes');counts['event_flag_or']+=1
        for bank,p,a,z in [(0,0xad93,0xfa0f,0xad98),(1,0x279d,0xfa0e,0x27a2)]:
            v=VM(B[bank],{a:x});check(v.run(p)==('ret',z),'pad clear return');check(v.writes==[(a,0)],'pad clear writes');counts['pad_clear']+=1
        v=VM(B[1],{0xf7dc:x,0xf787:x^0xa5});check(v.run(0x265b)==('ret',0x266f),'context pad return');check((v.get(0x9c),v.get(0x96),v.writes)==(x&15,x^0xa5,[(0xfa13,10)]),'context pad');counts['indexed_context_pad']+=1
        v=VM(B[1],d={0xc5:x});check(v.run(0x2577)==('ret',0x2591),'secondary setup return');check(v.get(0x9a)==1,'context select');check((v.get(0xbb),v.get(0xba),v.get(0xb1),v.get(0xb3),v.get(0xb2),v.writes)==(0x50,0xea,0x49,0x16,0x4e,[(0xf76c,0)]) if x==0 else not v.writes,'secondary setup');counts['secondary_context_setup']+=1
    v=VM(B[1]);check(v.run(0x26dd)==('ret',0x26ec),'init return');check((v.get(0xfe),v.get(0xff),v.writes)==(1,0xd0,[(0xfc84,0),(0xfc85,2)]),'init values');counts['fc84_init']+=1
    # Flat XDATA write-read model only: no claim hardware readback of FA9C follows write.
    v=VM(B[1]);check(v.run(0x2729)==('ret',0x2735),'pad poll return');check(v.writes==[(0xfa9c,5)] and v.reads==[0xfa9c],'pad poll');counts['pad_poll_flat']+=1
    for port,x,y in itertools.product(range(4),(0,1,255),(0,1,255)):
        v=VM(B[1],{0xfd56:x,0xfd57:y},{0x96:port});check(v.run(0x23b7)==('ret',0x23dd),'scan return');want=[] if x else [0x27bb if y else 0x27bc]*max(0,3-port);check([t for _,t,_ in v.calls]==want,'context scan calls');check(v.writes==[(0xfc16,0)] and v.get(0x96)==max(3,port),'context scan');counts['context_scan_flat']+=1
    # pwr hst off(lisn): log stub; the saved SFR97 is restored.
    for chip,sel in itertools.product(range(256),range(256)):
        v=VM(B[0],{0xfc03:chip},{0x97:sel});check(v.run(0xaa38,stub=(0x9cea,))==('ret',0xaa4d),'listen return');check(v.get(0x97)==sel and not v.writes,'listen restore');counts['listen_sfr_restore']+=1
    # Fourth wrapper, context 2, recovered from previously orphan-shaped gap.
    # Synthetic direct SFR inputs and flat FDA3 only; no physical selector model.
    for target,ctx in itertools.product(range(0,65536,257),(0,1,255)):
        v=JumpVM(B[0]);v.put(0xa2,target&255);v.put(0xa3,target>>8);v.x[0xfda3]=ctx
        check(v.run(0xac3c)==('jump',target),'context2 jump');check(v.get(0x96)==2 and v.get(0x97)==ctx and not v.writes,'context2 selector');counts['context2_dispatch']+=1
    return dict(counts)


def main():
    ap=argparse.ArgumentParser();ap.add_argument('baseline');ap.add_argument('audit');ap.add_argument('out',type=Path);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=load_image(a.baseline);check(sha(base)==BASELINE,'baseline SHA');B=get_banks(base);D=decoder(a.audit);assembler=Assembler(a.audit)
    summary=[];ind=[];refs=[];sr=[];orphans=[];new=[];reassembled=bytearray(base)
    for bank,c in enumerate(B):
        n,e,s,*_=discover(c,D,bank);records,o,gaps=make_partition(c,n,D,bank);alln=n|o;owners={x:p for p,(sz,_,_) in alln.items() for x in range(p,p+sz)}
        # Every direct branch/call in the orphan code must land on an aligned instruction.
        for p,(sz,ins,t) in o.items():
            if t is not None:check(t in alln,('orphan direct target',bank,p,t))
        # Full structured, lossless byte IR: local only. Read back the serialized representation
        # and reassemble without touching source bytes or creating a flashable file.
        off,length=BANKS[bank];decoded=transform(base[off:off+length]);check(decoded[:-4]==c and verify_inner(decoded),'decoded checksum')
        ir=a.out/f'bank{bank}_lossless_LOCAL.jsonl'
        with ir.open('w',encoding='utf-8') as f:
            for p,size,k,ins,t in records:f.write(json.dumps({'offset':p,'bytes':c[p:p+size].hex(),'kind':k,'instruction_or_note':ins,'target':t},sort_keys=True)+'\n')
            f.write(json.dumps({'offset':len(c),'bytes':decoded[-4:].hex(),'kind':'inner-checksum'},sort_keys=True)+'\n')
        out=bytearray()
        for line in ir.read_text().splitlines():
            row=json.loads(line);check(row['offset']==len(out),'IR offset');out.extend(bytes.fromhex(row['bytes']))
        check(bytes(out)==decoded and verify_inner(out),'lossless decode');check(transform(out)==base[off:off+length],'lossless re-encode')
        # Textual assembly has mnemonics only for decoded code, literal bytes only
        # for data. Re-encode every instruction independently of its original bytes.
        asm=a.out/f'bank{bank}_W1_LOCAL.asm'
        with asm.open('w',encoding='utf-8') as f:
            f.write('; Window 1 decoded-offset assembly; original code/data, local only\n')
            for p,size,k,ins,t in records:
                if k in ('candidate-code','orphan-code','isolated-ret'):
                    check(assembler.encode(p,ins)==c[p:p+size],('instruction roundtrip',bank,p,ins));f.write(f'{p:04X}: {ins} ; {k}\n')
                else:
                    for q in range(p,p+size,16):f.write(f'{q:04X}: .db {c[q:min(p+size,q+16)].hex()} ; {k}\n')
            f.write(f'{len(c):04X}: .db {decoded[-4:].hex()} ; inner-checksum\n')
        assembled=assembler.assemble(asm.read_text().splitlines());check(assembled==decoded and verify_inner(assembled),'mnemonic assembly roundtrip');reassembled[off:off+length]=transform(assembled)
        ind.extend(indirect_map(c,n,o,bank,e))
        for p,(size,ins,t) in sorted(alln.items()):
            for addr,mode,bit in sfr_refs(ins):sr.append((bank,hx(p),f'{addr:02X}',mode,'' if bit is None else f'{bit:02X}', 'candidate' if p in n else 'orphan'))
        fixed=defaultdict(set)
        for p,addr,op,value,anchor in local_xdata(c,alln):fixed[p].add((addr,op,value,anchor))
        for p,(sz,ins,t) in sorted(alln.items()):
            if not ins.startswith('MOVX '):continue
            for addr,op,value,anchor in sorted(fixed.get(p,()),key=str):refs.append((bank,hx(p),hx(addr),op,'' if value is None else f'{value:02X}',hx(anchor),'candidate' if p in n else 'orphan','local constant; context unknown'))
            if not fixed.get(p):refs.append((bank,hx(p),'','read' if ins.startswith('MOVX A,') else 'write','','','candidate' if p in n else 'orphan','dynamic/unresolved'))
        for p,name in ORPHANS[bank].items():
            z=next(int(r[2],16) for r in gaps if int(r[1],16)<=p<int(r[2],16));raw=c[p:z];incoming=[q for q,(_,_,t) in alln.items() if t==p and not p<=q<z];literal_pairs=[(q,h,l) for q,h,l in dispatch_pairs(c,alln) if any(t==p for _,t in immediate_pairs(c,alln,h,l))]
            orphans.append((bank,hx(p),hx(z),z-p,name,len(incoming),len(literal_pairs),sha(raw),'entry not established'))
        # report the newly surfaced, validated literal callback writers in orphan code.
        for p,h,l in dispatch_pairs(c,alln):
            for q,t in immediate_pairs(c,alln,h,l):
                if q in o or p in o:new.append((bank,hx(p),f'{h:02X}:{l:02X}',hx(q),hx(t),'orphan writer' if q in o else 'orphan dispatcher',t in alln))
        cnt=Counter();
        for p,size,k,ins,t in records:cnt[k]+=size
        summary.append({'bank':bank,'decoded_sha256':sha(decoded),'payload_bytes':len(c),'candidate_nodes':len(n),'candidate_bytes':cnt['candidate-code'],'orphan_nodes':len(o),'partition':dict(sorted(cnt.items())),'all_decoded_instruction_bytes':sum(sz for sz,_,_ in alln.values()),'unique_literal_xdata':len({z[2] for z in refs if z[0]==bank and z[2]}),'movx_sites':sum(ins.startswith('MOVX ') for _,ins,_ in alln.values()),'resolved_movx_sites':sum(bool(v) for v in fixed.values()),'sfr_registers':len({z[2] for z in sr if z[0]==bank}),'indirect_sites':sum(ins=='JMP @A+DPTR' for _,ins,_ in alln.values())})
    check(bytes(reassembled)==base,'full original image roundtrip in memory')
    counts=fragment_tests(B)
    csvout(a.out/'orphan_functions.csv',['bank','entry','end_exclusive','bytes','description','direct_incoming','literal_dispatch_candidates','sha256','status'],orphans)
    csvout(a.out/'indirect_sites.csv',['bank','site','reachability','source','literal_targets_count','literal_targets','limitations'],ind)
    csvout(a.out/'orphan_dispatch_candidates.csv',['bank','dispatch','pair','writer','target','status','decoded'],new)
    csvout(a.out/'xdata_accesses_LOCAL.csv',['bank','offset','xdata','op','value','anchor','reachability','status'],refs)
    csvout(a.out/'sfr_accesses_LOCAL.csv',['bank','offset','sfr','access','bit_address','reachability'],sr)
    # Compact aggregate only; full instruction-derived maps remain owner-local.
    agg=Counter((bank,addr,op) for bank,p,addr,op,val,anchor,reach,status in refs if addr)
    csvout(a.out/'xdata_summary.csv',['bank','xdata','op','count'],[(b,ad,op,v) for (b,ad,op),v in sorted(agg.items())])
    ags=Counter((bank,addr,mode) for bank,p,addr,mode,bit,reach in sr)
    csvout(a.out/'sfr_summary.csv',['bank','sfr','access','count'],[(b,ad,m,v) for (b,ad,m),v in sorted(ags.items())])
    result={'baseline':BASELINE,'banks':summary,'orphan_functions':len(orphans),'indirect_sites':len(ind),'fragment_cases':counts,'total_fragment_cases':sum(counts.values()),'full_image_roundtrip':True,'mnemonic_assembly_roundtrip':True,'instruction_encodings_verified':sum(b['candidate_nodes']+b['orphan_nodes'] for b in summary),'hardware_validation':False,'standalone_replacement':False}
    (a.out/'summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2));return 0
if __name__=='__main__':sys.exit(main())
