#!/usr/bin/env python3
"""Read-only W01 survey. Logical CODE origins only; no physical ROM inference."""
import argparse, csv, hashlib, importlib.util, json, re, collections
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def write_csv(path,columns,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(columns);w.writerows(rows)
def main(root,baseline,out):
    out.mkdir(parents=True,exist_ok=True)
    spec=importlib.util.spec_from_file_location('audit',root/'phase2/audit.py');a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
    raw=a.load(baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASELINE
    c=raw[0x10000:0x1df65];assert c==raw[0x30000:0x3df65]
    from sys import path;path.insert(0,str(root/'research/tools'));from window1_codec import transform,verify_inner
    banks=[]
    for bank,off,n in ((0,0x1000,0xae00),(1,0x21000,0x2800)):
        b=transform(raw[off:off+n]);assert verify_inner(b);nodes={}
        for l in (root/f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').read_text().splitlines():
            v=json.loads(l);p=v['offset'];data=bytes.fromhex(v['bytes']);assert data==b[p:p+len(data)]
            if v['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                x=a.dec(b,p);assert x[0]==len(data) and x[1]==v['instruction_or_note'];nodes[p]=(x,v['kind'])
        banks.append((f'W1b{bank}',b[:-4],nodes))
    nodes={}
    for l in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        p=int(l[:4],16);i=l[6:]
        if i.startswith('.db '):assert bytes.fromhex(i[4:])==c[p:p+len(bytes.fromhex(i[4:]))];continue
        x=a.dec(c,p);assert x[1]==i;nodes[p]=(x,'candidate-code')
    for r in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p=int(r['start'],16);end=int(r['end_exclusive'],16)
        while p<end:
            x=a.dec(c,p);assert p not in nodes;nodes[p]=(x,'orphan-code');p+=x[0]
        assert p==end
    banks.append(('W2both',c,nodes));boundary=[];stats={}
    for label,b,ns in banks:
        counts=collections.Counter();occupy={q for p,((n,_,_),_) in ns.items() for q in range(p,p+n)}
        for p,((n,i,t),kind) in sorted(ns.items()):
            if t is not None:
                dest='outside_span' if t>=len(b) else 'decoded_boundary' if t in ns else 'inside_instruction' if t in occupy else 'unclassified_data'
                counts[dest]+=1
                if dest!='decoded_boundary':boundary.append((label,f'{p:04X}',i.split()[0],f'{t:04X}',dest,kind))
            if i.startswith('JMP @A+DPTR'):counts['indirect_jump']+=1
            if i.startswith('MOVC '):counts['code_reads']+=1
        stats[label]={'span':len(b),'instructions':len(ns),**dict(counts)}
    # Use decoded operand field types to avoid confusing SFR byte 0xA0 with bit 0xA0 or immediate values.
    refs=[];calls=[];aliases=collections.Counter();r3_imm=collections.Counter();paged=[]
    for p,((n,i,t),kind) in sorted(nodes.items()):
        op=c[p];fmt=a.ops[op];fields=a.pat.findall(fmt);pos=1;oper=[]
        for f in fields:
            v=c[p+pos];pos+=2 if f in 'wl' else 1;oper.append((f,v))
        if op==0x85:oper.reverse()
        # Only direct byte fields or bit operands (not immediate/branch).
        for j,(f,v) in enumerate(oper):
            if f not in ('d','b'):continue
            if (f=='d' and v in (0x39,0xa0,0x96,0x86)) or (f=='b' and v&0xf8==0xa0):
                refs.append((f'{p:04X}',kind,f,f'{v:02X}',i))
        if re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) @R[01](,|$)',i) or re.match(r'XCHD? A,@R[01]$',i):aliases['indirect_iram_write']+=1
        if i.startswith(('PUSH ','LCALL ','ACALL ')):aliases['stack_write_site']+=1
        if i.startswith('MOV R3,#'):r3_imm[i.split('#')[1]]+=1
        if op in (0xe2,0xe3,0xf2,0xf3):paged.append((f'{p:04X}',i,kind))
        if t in (0x59f7,0x5a10):calls.append((p,t,kind,i))
    # Local proof of R3 supplier: walk backwards along unique fallthrough, permitting
    # conditional predecessors only if all incoming known paths lead to same definition.
    # Unknown indirect entries are NOT ruled out; call fallthrough is a barrier except
    # the exact known 5A10 kind=1 path, checked separately below as a conditional chain.
    pred=collections.defaultdict(list)
    for p,((n,i,t),kind) in nodes.items():
        m=i.split()[0]
        if t is not None:pred[t].append((p,'call-entry' if m in ('ACALL','LCALL') else 'branch'))
        if m not in ('RET','RETI','LJMP','AJMP','SJMP','JMP','RESERVED','DB'):
            if m=='LCALL' and t in (0x5a93,0x5ab9):
                es,default,_=a.switch_entries(c,p,t)
                for _,q in es:pred[q].append((p,'switch'))
                pred[default].append((p,'switch'))
            else:pred[p+n+(4 if m=='LCALL' and t==0x5a62 else 0)].append((p,'return' if m in ('LCALL','ACALL') else 'fallthrough'))
    # Include previously recovered indirect entry candidates as barriers rather
    # than treating the fallthrough alone as unique. No new roots are claimed.
    _, extra_edges, _, _=a.trace(c,sorted(nodes),len(c))
    for p,t,kind in extra_edges:
        if p in nodes and t in nodes and kind in ('callback-candidate','queued-callback-candidate','jump-table'):
            pred[t].append((p,kind))
    for site in (0x8013,0x954d):
        for j in range(12):
            target=site+1+3*j
            assert target in nodes and c[target]==2
            pred[target].append((site,'jump-table'))
    # All known local incoming CFG paths, with bounded traversal. Unknown
    # indirect entries/IRQ aliases are outside this projection; do not claim
    # global reachability or type values. A 5A10 call is only summarized if
    # its input has the unique kind-1 literal supplier and no other paths.
    def origins(pc,active=frozenset(),budget=128):
        if pc in active or budget==0:return {('unresolved-loop-or-budget','','')}
        incoming=pred[pc]
        if not incoming:return {('unknown-entry','','')}
        result=set()
        for p,edge in incoming:
            i=nodes[p][0][1]
            if edge=='return' and i=='LCALL 0x5A10':
                before=origins(p,active|{pc},budget-1)
                if before and all(x[0]=='literal' and x[2]=='MOV R3,#0x01' for x in before):
                    # 5A11 takes kind 1 path 5A14..5A20, no R3 or PSW.RS writes.
                    result.update(before);continue
                result.add(('call-barrier',f'{p:04X}',i));continue
            if edge not in ('fallthrough','branch'):
                result.add((edge,f'{p:04X}',i));continue
            if i.startswith('MOV R3,'):
                result.add(('literal' if '#' in i else 'direct-load',f'{p:04X}',i));continue
            # Conservatively treat every reference to an active-bank R3 alias
            # or PSW as a possible clobber; indirect IRAM stores likewise.
            if re.match(r'(INC|DEC|DJNZ) R3(,|$)|XCH A,R3$',i) or re.search(r'(?<!#)\b0x(D0|03|0B|13|1B)\b',i) or re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) @R[01](,|$)|XCHD? A,@R[01]$',i):
                result.add(('potential-clobber',f'{p:04X}',i));continue
            result.update(origins(p,active|{pc},budget-1))
        return result
    callrows=[]
    for p,t,kind,i in calls:
        o=sorted(origins(p))
        if len(o)==1:callrows.append((f'{p:04X}',f'{t:04X}',kind,*o[0]))
        else:callrows.append((f'{p:04X}',f'{t:04X}',kind,'multiple-origins',';'.join(x[1] for x in o),';'.join(x[0]+':'+x[2] for x in o)))
    direct39=[(p,i) for p,k,f,v,i in refs if f=='d' and v=='39' and (re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) 0x39(,|$)',i) or i=='XCH A,0x39')]
    assert direct39 and all(i in ('MOV 0x39,#0x01','MOV 0x39,#0xFF') for p,i in direct39)
    assert [x[0] for x in paged]==['5A07','5A30']
    # Every literal LCALL/LJMP byte signature to helper addresses, classified separately.
    rawhits=[]
    for t in (0x59f7,0x5a10,0x5a07,0x5a30):
        for op in (2,0x12):
            for m in re.finditer(re.escape(bytes([op,t>>8,t&255])),c):
                p=m.start();rawhits.append((f'{p:04X}',f'{t:04X}',f'{op:02X}',nodes[p][1] if p in nodes and nodes[p][0][2]==t else 'raw-only'))
    write_csv(out/'code_boundary.csv',['context','cpu','op','target','classification','source_kind'],boundary)
    write_csv(out/'pointer_calls.csv',['cpu','helper','source_kind','local_origin','writer','instruction'],callrows)
    write_csv(out/'pointer_refs.csv',['cpu','source_kind','operand_type','address','instruction'],refs)
    write_csv(out/'helper_signatures.csv',['cpu','target','opcode','classification'],rawhits)
    report={'baseline':BASELINE,'contexts':stats,'generic_helper_control_transfers':len(calls),'local_origins':dict(collections.Counter(r[3] for r in callrows)),'direct_iram39_writes':dict(collections.Counter(i for _,i in direct39)),'direct_A0_96_byte_operands':sum(f=='d' and v in ('A0','96') for _,_,f,v,_ in refs),'A0_A7_bit_operands':sum(f=='b' for _,_,f,v,_ in refs),'potential_alias_sites':dict(aliases),'R3_FE_literal_writes':r3_imm['0xFE'],'paged_movx':paged,'raw_helper_signatures':len(rawhits),'raw_only_signatures':sum(r[-1]=='raw-only' for r in rawhits),'helper_sha256':hashlib.sha256(c[0x59f7:0x5a32]).hexdigest(),'scope':'candidate and orphan decoded boundaries; local predecessor analysis only; indirect entries, aliases, IRQ, ROM and physical page source unknown'}
    (out/'pointer_audit.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);x=p.parse_args();main(x.root.resolve(),x.baseline,x.out)
