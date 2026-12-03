#!/usr/bin/env python3
"""W01 Phase20: verified input, candidate logical CODE only; no device I/O."""
import argparse, csv, hashlib, json, re, sys, tempfile, subprocess, ctypes as ct
from pathlib import Path
from collections import Counter
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def write_csv(path,head,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(head);w.writerows(rows)
def load_contexts(root,baseline):
    for d in ('phase14','phase2','research/tools'):sys.path.insert(0,str(root/d))
    import audit as a
    from window1_codec import transform,verify_inner
    raw=a.load(baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASELINE
    c=raw[0x10000:0x1df65];assert c==raw[0x30000:0x3df65]
    result=[]
    for bank,off,n in ((0,0x1000,0xae00),(1,0x21000,0x2800)):
        b=transform(raw[off:off+n]);assert verify_inner(b);nodes={}
        for l in (root/f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').read_text().splitlines():
            v=json.loads(l);p=v['offset'];data=bytes.fromhex(v['bytes']);assert data==b[p:p+len(data)]
            if v['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                x=a.dec(b,p);assert x[0]==len(data) and x[1]==v['instruction_or_note'];nodes[p]=x
        result.append((f'W1b{bank}',b[:-4],nodes))
    nodes={}
    for l in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        p=int(l[:4],16);i=l[6:]
        if i.startswith('.db '):data=bytes.fromhex(i[4:]);assert c[p:p+len(data)]==data;continue
        x=a.dec(c,p);assert x[1]==i;nodes[p]=x
    for row in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p=int(row['start'],16);end=int(row['end_exclusive'],16)
        while p<end:
            assert p not in nodes;nodes[p]=a.dec(c,p);p+=nodes[p][0]
        assert p==end
    result.append(('W2both',c,nodes));assert [len(x[2]) for x in result]==[20911,4270,29363]
    return result

def main(root,baseline,out):
    contexts=load_contexts(root,baseline);out.mkdir(parents=True,exist_ok=True)
    import audit as a
    from test_lift import CPU,R,W
    _,c,ns=contexts[-1]
    calls={t:[p for p,(_,_,dest) in sorted(ns.items()) if dest==t] for t in (0x5a62,0x5a93,0x5ab9,0x5ae6)}
    assert [len(x) for x in calls.values()]==[17,2,2,9]
    tables=[];inline=[];cases=[]
    for t in (0x5a93,0x5ab9):
        for p in calls[t]:
            es,default,end=a.switch_entries(c,p,t);assert all(q in ns for _,q in es) and default in ns
            assert all(i not in ns for i in range(p+3,end));assert len({k for k,_ in es})==len(es)
            tables.append((p,t,end,dict(es),default))
            cases.extend((f'{p:04X}',8 if t==0x5a93 else 16,f'{k:04X}',f'{q:04X}') for k,q in es)
            cases.append((f'{p:04X}',8 if t==0x5a93 else 16,'default',f'{default:04X}'))
    for p in calls[0x5a62]:
        assert p+7 in ns and not any(q in ns for q in range(p+3,p+7))
        inline.append((f'{p:04X}',f'{p+3:04X}',f'{p+7:04X}',hashlib.sha256(c[p+3:p+7]).hexdigest()))
    write_csv(out/'inline_sites.csv',['call','code_data_start','continuation','literal_sha256'],inline)
    write_csv(out/'switch_targets.csv',['call','key_bits','key','target'],cases)
    # Source pairs proved by the four contiguous instructions preceding the dispatcher.
    sources={};writers=[];others=[];alltargets=set()
    for p in calls[0x5ae6]:
        b=c[p-10:p];assert b[0]==0x85 and b[3]==0x85 and b[6]==0xaa and b[8]==0xa9
        hi,lo=b[1],b[4];tmp_hi,tmp_lo=b[2],b[5];assert (b[7],b[9])==(tmp_hi,tmp_lo) and lo==hi+1 and tmp_lo==tmp_hi+1
        sources[p]=(hi,lo,tmp_hi,tmp_lo)
    for hi,lo in sorted({v[:2] for v in sources.values()}):
        found={};covered=set()
        for p,(n,i,t) in sorted(ns.items()):
            if i.startswith(f'MOV 0x{hi:02X},#'):
                x=ns.get(p+n,(0,'',None))[1]
                if x.startswith(f'MOV 0x{lo:02X},#'):
                    dest=int(i.split('#')[1],16)*256+int(x.split('#')[1],16);assert dest in ns
                    found[p]=dest;covered.update((p,p+n));alltargets.add(dest)
                    writers.append((f'{hi:02X}:{lo:02X}',f'{p:04X}',f'{dest:04X}'))
        # Other direct byte writes are barriers; excludes implicit IRAM/stack aliases.
        for p,(n,i,t) in sorted(ns.items()):
            if p not in covered and any(re.match(rf'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) 0x{x:02X}(,|$)|XCH A,0x{x:02X}$',i) for x in (hi,lo)):
                others.append((f'{hi:02X}:{lo:02X}',f'{p:04X}',i))
    write_csv(out/'callback_sources.csv',['call','transfer','source_pair','temporary_pair'],[(f'{p:04X}',ns[p][1].split()[0],f'{x[0]:02X}:{x[1]:02X}',f'{x[2]:02X}:{x[3]:02X}') for p,x in sources.items()])
    write_csv(out/'callback_literal_pairs.csv',['source_pair','writer','candidate_target'],writers)
    write_csv(out/'callback_other_writes.csv',['source_pair','writer','instruction'],others)
    # Classify all 62 MOVC sites by local producer, not global execution proof.
    rows=[];movc_counts=Counter()
    for label,b,nodes in contexts:
        prev={p+n:p for p,(n,_,_) in nodes.items()}
        for p,(n,i,t) in sorted(nodes.items()):
            if not i.startswith('MOVC '):continue
            hist=[];q=p
            for _ in range(5):
                if q not in prev:break
                q=prev[q];hist.append((q,nodes[q][1]))
            base=None;kind='dynamic-unresolved';detail='no local constant base'
            if i=='MOVC A,@A+DPTR':
                for j,(q,s) in enumerate(hist[:2]):
                    if s.startswith('MOV DPTR,#') and (j==0 or hist[0][1]=='CLR A'):
                        base=int(s.split('#')[1],16);mask=0 if j==1 else 255
                        if j==0 and len(hist)>1:
                            m=re.fullmatch(r'ANL A,#0x([0-9A-F]{2})',hist[1][1]);mask=int(m[1],16) if m else mask
                        kind='local-literal-base';detail=f'base {base:04X}, A mask <= {mask:02X}; conditional on contiguous prefix and selector0';break
            if label=='W2both':
                if p in (0x5a7a,0x5a99,0x5a9e,0x5aa3,0x5aa7,0x5ab0,0x5abf,0x5ac4,0x5ac9,0x5acd,0x5ad6,0x5adc):kind='inline-runtime';detail='caller return address/inline data; 21 known LCALL sites'
                elif p in (0xc981,0xce92):
                    # Both direct logger bodies preserve DPTR, R6 and selector.
                    # Conditional only on normal return and no interrupt.
                    call=0xdce4 if p==0xc981 else 0xdcd9
                    q=call;body=[]
                    while True:
                        nn,ss,tt=nodes[q];body.append(ss);q+=nn
                        if ss=='RET':break
                        assert len(body)<8
                    assert body==['MOV A,0x98',f'JNB 0xE1,0x{call:04X}','ANL 0x98,#0xFD','MOV 0x99,R7','RET'],body
                    kind='local-base-across-call';detail='BDD2+low nibble R6; normal UART return preserves DPTR and R6, no IRQ; C981 orphan entry not proven'
                elif p==0xab2e:kind='dual-dptr-copy';detail='source R6:R7; selector1; phase7 hypothesis'
                elif p in (0x5a0e,0xd6f4,0xd8b8):kind='register-pair';detail='CODE pointer from R2:R1 or R6:R7'
                elif p in (0x5691,0x56a6,0x56be,0x61ad,0x61c2,0x61da):kind='computed-sense-table';detail='0x5BEB + 3*index + field, full 16-bit product; bounds unresolved'
                elif p in (0x752d,0x7541,0x7560):kind='computed-sense-table';detail='0x5BEB + ((3*index)&255) + field; high product discarded; bounds unresolved'
            if label=='W1b0' and p in (0x7ccd,0x7cec,0x7cf1,0x7cf6,0x7cfa,0x7d03):kind='inline-runtime';detail='caller-return-address inline helper (phase12/14)'
            if (label=='W1b0' and p in (0x9cfb,0x9d0a)) or (label=='W1b1' and p in (0x2125,0x2134)):kind='register-pair';detail='R6:R7 UART logger CODE pointer'
            movc_counts[kind]+=1;rows.append((label,f'{p:04X}',kind,detail))
    assert len(rows)==62
    write_csv(out/'movc_origins.csv',['context','cpu','origin_class','conditional_evidence'],rows)
    cb=(ct.c_uint8*len(c)).from_buffer_copy(c);counts=Counter();steps=0
    here=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
        new=Path(td)/'inline.so';subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(here/'jm_inline.c'),'-o',str(new)],check=True)
        m=ct.CDLL(str(new));lookup=m.jm_inline_lookup;lookup.argtypes=[ct.c_void_p,ct.c_size_t,ct.c_uint8,ct.c_uint16,ct.POINTER(ct.c_uint16)];lookup.restype=ct.c_uint8
        W4=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint16,ct.c_uint8);copy=m.jm_inline_copy4;copy.argtypes=[ct.c_void_p,ct.c_size_t,ct.c_uint16,ct.c_void_p,W4];copy.restype=ct.c_uint8
        # Reuse the CPU for exhaustive loops; no callback state for CODE-only dispatch.
        v=CPU();v.code=cb;v.code_size=len(c);trace=[]
        @R
        def rd(_,addr,p):return 1  # strict unexpected XDATA read
        @W
        def wr(_,addr,value):trace.append((addr,value));return 0
        v.xread=rd;v.xwrite=wr
        def init(pc,bank,key=0,dp=0):
            ct.memset(ct.addressof(v.iram),0,256);ct.memset(ct.addressof(v.sfr),0,128)
            v.pc=pc;v.put(0x81,0xa0);v.put(0xd0,bank*8);v.put(0xe0,key&255);v.put(0xf0,key>>8);v.put(0x82,dp&255);v.put(0x83,dp>>8);trace.clear()
        def run(stop,limit=600):
            nonlocal steps
            for _ in range(limit):
                if v.pc==stop:return
                status=dll.w2_step(ct.byref(v));steps+=1;assert status==0,(hex(v.pc),status)
            raise AssertionError(('budget',hex(v.pc),hex(stop)))
        for p,t,end,tab,default in tables:
            width=1 if t==0x5a93 else 2;buf=ct.create_string_buffer(c[p+3:end]);dest=ct.c_uint16()
            for k in range(1<<(width*8)):
                # Exhaustive keys, rotating through all register banks; not Cartesian product.
                init(p,k&3,k);expected=tab.get(k,default)
                run(0x5aad if width==1 else 0x5ad3);assert v.dp==expected and v.get(0x81)==0xa0 and v.get(0xe0)==0 and not trace
                assert dll.w2_step(ct.byref(v))==0 and v.pc==expected;steps+=1
                assert lookup(buf,end-p-3,width,k,ct.byref(dest))==0 and dest.value==expected
                counts['exhaustive_switch_key']+=1
            # Cross all banks at each actual key and default representative.
            defaultkey=next(k for k in range(1<<(width*8)) if k not in tab)
            for bank in range(4):
                for k in list(tab)+[defaultkey]:
                    init(p,bank,k);run(0x5aad if width==1 else 0x5ad3);assert v.dp==tab.get(k,default) and v.get(0x81)==0xa0
                    counts['switch_cross_bank']+=1
        for p in calls[0x5a62]:
            for bank in range(4):
                for dest in (0,0x1234,0x34ff,0xfffc,0xfffd,0xfffe,0xffff):
                    init(p,bank,dp=dest);run(p+7)
                    expect=[((dest+i)&65535,c[p+3+i]) for i in range(4)]
                    assert trace==expect and v.get(0x81)==0xa0
                    tr=[]
                    @W4
                    def write(_,a,b):tr.append((a,b));return 0
                    buf=ct.create_string_buffer(c[p+3:p+7]);assert copy(buf,4,dest,None,write)==0 and tr==trace
                    counts['inline_copy4']+=1
        for p,(hi,lo,th,tl) in sources.items():
            pair=f'{hi:02X}:{lo:02X}';targets=sorted({int(x[2],16) for x in writers if x[0]==pair})
            for target in targets:
                for bank in range(4):
                    init(p-10,bank);v.iram[hi]=target>>8;v.iram[lo]=target&255
                    run(0x5aeb);assert v.dp==target and v.iram[th]==target>>8 and v.iram[tl]==target&255 and v.get(0xe0)==0 and not trace
                    assert v.get(0x81)==0xa0+(2 if ns[p][1].startswith('LCALL') else 0)
                    assert dll.w2_step(ct.byref(v))==0 and v.pc==target;steps+=1;counts['callback_literal_candidate']+=1
        # Test all possible byte indices for each exact sense-code arithmetic
        # fragment. Entry at MOV B,#3 (or MOV A,R7 when later), not full handler.
        sense_specs=[(0x5682,0x5691,0,False),(0x5696,0x56a6,1,False),(0x56af,0x56be,2,False),
                     (0x619e,0x61ad,0,False),(0x61b2,0x61c2,1,False),(0x61cb,0x61da,2,False),
                     (0x751f,0x752d,0,True),(0x7532,0x7541,1,True),(0x7552,0x7560,2,True)]
        sense_rows=[]
        for start,stop,field,low_only in sense_specs:
            for k in range(256):
                init(start,k&3,k);v.iram[(k&3)*8+7]=k
                run(stop);full=0x5beb+3*k+field;expected=0x5beb+((3*k)&255 if low_only else 3*k)+field
                assert v.dp==expected and v.get(0xe0)==0 and not trace
                assert dll.w2_step(ct.byref(v))==0 and v.get(0xe0)==c[expected];steps+=1
                counts['sense_index_fragment']+=1
            sense_rows.append((f'{stop:04X}',field,'low_product' if low_only else 'full_product',sum(3*k!=((3*k)&255) for k in range(256)) if low_only else 0))
        write_csv(out/'sense_index.csv',['cpu_movc','field','arithmetic','indices_differing_from_full_product'],sense_rows)
        # Malformed/duplicate table and failed write tests. Output untouched on errors.
        for data,width,key,expect_rc in [(b'',1,0,3),(b'\x12',1,0,2),(b'\x12\x34',1,0,2),(b'\x12\x34\x00',1,0,3),(b'\x00\x00\x12',1,0,2),(b'\x12\x34\x00\x00\x00',1,0,2),(b'\x00\x00\x12\x34',3,0,1),(b'\x00\x00\x12\x34',1,256,1)]:
            result=ct.c_uint16(0xbeef);buf=ct.create_string_buffer(data);assert lookup(buf,len(data),width,key,ct.byref(result))==expect_rc and result.value==0xbeef;counts['negative_lookup']+=1
        data=b'\x12\x34\x01\x56\x78\x01\x00\x00\x99\x99';buf=ct.create_string_buffer(data);result=ct.c_uint16();assert lookup(buf,len(data),1,1,ct.byref(result))==0 and result.value==0x1234;counts['first_match']+=1
        for fail in range(4):
            tr=[]
            @W4
            def write(_,a,b):tr.append((a,b));return int(len(tr)==fail+1)
            assert copy(ct.create_string_buffer(b'\x01\x02\x03\x04'),4,0xfffe,None,write)==4 and len(tr)==fail+1
            counts['negative_copy']+=1
    result={'baseline':BASELINE,'contexts':{x[0]:len(x[2]) for x in contexts},'inline_calls':len(inline),'switch_tables':len(tables),'switch_entries':len(cases)-len(tables),'callback_sites':len(sources),'callback_pairs':len({v[:2] for v in sources.values()}),'literal_pair_writes':len(writers),'unique_literal_targets':len(alltargets),'other_direct_pair_writes':len(others),'movc_origin_classes':dict(movc_counts),'cases':dict(counts),'steps':steps,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'scope':'logical CODE, conditional selector0, synthetic XDATA, prior host C machine reference; no native SDCC/Ghidra/hardware execution or global target completeness'}
    (out/'summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root.resolve(),a.baseline,a.out)
