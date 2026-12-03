#!/usr/bin/env python3
"""Conservative normal-return stack contract for classified 8051 W1 code.
All explicit branch paths, fixed upper-IRAM stack, no IRQ or physical SFR proof.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import zipfile
from w1_callback_interleave import ARCHIVE, BACKUP, RAW, CODE, KINDS, decode, need, sha

# Direct destinations only; SFRs outside CPU register model are rejected.
CPU_SFR={0x82,0x83,0xd0,0xe0,0xf0}
DIRECT={0x05,0x15,0x42,0x43,0x52,0x53,0x62,0x63,0x75,0xc5,0xd5,0xf5}|set(range(0x86,0x90))
INDIRECT={0x06,0x07,0x16,0x17,0x76,0x77,0xa6,0xa7,0xc6,0xc7,0xd6,0xd7,0xf6,0xf7}
BIT_WRITE={0x10,0x92,0xb2,0xc2,0xd2}
COND={0x10,0x20,0x30,0x40,0x50,0x60,0x70,0xd5}|set(range(0xb4,0xc0))|set(range(0xd8,0xe0))
LIMIT=128


def dest(a):
    if a==0x81:raise ValueError('SP-write')
    if a>=0x80 and a not in CPU_SFR:raise ValueError('external-SFR-write')


def flow(pc, data):
    op=data[0];fall=pc+len(data)
    if op in (0x02,0x12):
        need(len(data)==3,'long branch length');return ('call' if op==0x12 else 'jump',int.from_bytes(data[1:],'big'))
    if op&31 in (1,17):
        need(len(data)==2,'absolute branch length');return ('call' if op&31==17 else 'jump',(fall&0xf800)|((op&0xe0)<<3)|data[1])
    if op==0x80 or op in COND:
        need(len(data)==(3 if op in (0x10,0x20,0x30,0xd5) or 0xb4<=op<=0xbf else 2),'relative branch length')
        return ('jump' if op==0x80 else 'cond',(fall+(data[-1] if data[-1]<128 else data[-1]-256))&65535)
    return ('ret',None) if op==0x22 else ('next',fall)


def analyze(rows, isolated_xdata=False):
    code={p:bytes.fromhex(r['bytes']) for p,r in rows.items()}
    targets=set()
    for pc,d in code.items():
        k,t=flow(pc,d)
        if k in ('call','jump','cond'):
            need(rows[pc].get('target')==t,'encoded target disagreement')
        if k=='call':targets.add(t)
    active=set();rejected={};accepted={}
    def body(entry):
        if entry in accepted:return accepted[entry]
        if entry in rejected:raise ValueError('callee:'+rejected[entry])
        if entry in active:raise ValueError('recursive-call')
        if len(active)>=8:raise ValueError('call-depth-budget')
        active.add(entry);seen=set();visiting=set();memo={};nested=set()
        def visit(pc,depth):
            if pc in visiting:raise ValueError('CFG-cycle')
            key=pc,depth
            if key in memo:return memo[key]
            if pc not in code:raise ValueError('unclassified-target')
            if len(seen)>=LIMIT and key not in seen:raise ValueError('body-budget')
            if not 0<=depth<=93:raise ValueError('stack-depth')
            seen.add(key);visiting.add(pc)
            d=code[pc];op=d[0];k,t=flow(pc,d);fall=pc+len(d);peak=depth;cd=0
            if op in (0x32,0x73,0xa5):raise ValueError('special-exit-or-opaque')
            if op in INDIRECT:raise ValueError('indirect-IRAM-write')
            if op in (0xf2,0xf3) or (op==0xf0 and not isolated_xdata):raise ValueError('external-store')
            if op in (0xe2,0xe3):raise ValueError('unresolved-paged-read')
            if op in DIRECT:dest(d[1])
            if op==0x85:dest(d[2])
            if op in BIT_WRITE and d[1]>=0x80 and (d[1]&0xf8) not in CPU_SFR:raise ValueError('external-bit-write')
            if op==0xc0:
                if d[1]==0x81:raise ValueError('push-SP')
                depth+=1;peak=max(peak,depth)
            if op==0xd0:
                dest(d[1]);depth-=1
                if depth<0:raise ValueError('frame-pop')
            if k=='ret':
                if depth:raise ValueError('unbalanced-RET')
            else:
                if k=='call':
                    child=body(t);nested.add(t);peak=max(peak,depth+2+child['peak']);cd=child['call_depth']+1
                    successors=[fall]
                else:successors=[t,fall] if k=='cond' else [t]
                for x in successors:
                    p,c=visit(x,depth);peak=max(peak,p);cd=max(cd,c)
            if peak>93:raise ValueError('stack-depth')
            visiting.remove(pc);memo[key]=peak,cd;return memo[key]
        try:
            peak,cd=visit(entry,0)
            result={'peak':peak,'call_depth':cd,'local_states':len(seen),'direct_callees':len(nested)}
            accepted[entry]=result;return result
        except ValueError as e:
            rejected[entry]=str(e);raise
        finally:active.remove(entry)
    for t in sorted(targets):
        try:body(t)
        except ValueError:pass
    need(set(accepted)|set(rejected)==targets and not set(accepted)&set(rejected),'target inventory')
    counts=Counter(r.split(':')[-1] for r in rejected.values());nested=[v for v in accepted.values() if v['call_depth']]
    return {'targets':len(targets),'accepted':len(accepted),'nested':len(nested),'leaf':len(accepted)-len(nested),
            'max_peak':max((v['peak'] for v in accepted.values()),default=0),'max_call_depth':max((v['call_depth'] for v in accepted.values()),default=0),
            'peak_histogram':dict(sorted(Counter(v['peak'] for v in nested).items())), 'rejected':dict(sorted(counts.items()))},accepted


def selftest():
    def row(data,t=None):return {'bytes':data,'target':t}
    # root call -> nested call -> PUSH/POP -> RET, and direct frame tampering.
    a={0:row('120010',16),3:row('22'),16:row('120020',32),19:row('22'),32:row('c0e0'),34:row('d0e0'),36:row('22'),40:row('120030',48),43:row('22'),48:row('758101'),51:row('22')}
    s,r=analyze(a);need(s['targets']==3 and s['nested']==1 and r[16]['peak']==3 and r[16]['call_depth']==1 and s['rejected']=={'SP-write':1},'synthetic nested')
    for bad in ('f6','d0e0','73','32','f0','e2','75a800'):
        a={0:row('120010',16),3:row('22'),16:row(bad),16+len(bytes.fromhex(bad)):row('22')}
        s,r=analyze(a);need(not r and s['accepted']==0,'unsafe synthetic accepted')
    a={0:row('120010',16),3:row('22'),16:row('f0'),17:row('22')}
    need(analyze(a,True)[0]['accepted']==1,'isolated XDATA fixture')
    print('NESTED_FRAME_SELFTEST_PASS 9 checks')


def audit(archive, backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        images=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];raw=images[0];need(len(images)==2 and len(raw)==524288 and sha(raw)==RAW and raw==images[1] and raw.startswith(z.read('orico_header.bin')),'baseline')
    out=[]
    with zipfile.ZipFile(archive) as z:
        for b,(base,size) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            decoded=decode(raw[base:base+size]);code=decoded[:-4]
            need(decoded==z.read(f'local_only/decoded_bank{b}.bin') and sha(code)==CODE[b],'decoded identity')
            starts={};pos=0
            for row in map(json.loads,z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()):
                data=bytes.fromhex(row['bytes']);need(row['offset']==pos and data==decoded[pos:pos+len(data)],'classification')
                if row['kind'] in KINDS:starts[pos]=row
                pos+=len(data)
            need(pos==len(decoded),'coverage')
            tiers={}
            for name,isolated in (('strict',False),('isolated-xdata',True)):
                summary,entries=analyze(starts,isolated)
                tiers[name]={'summary':summary,'contract_sha256':sha(json.dumps(entries,sort_keys=True).encode())}
            out.append({'bank':b,'tiers':tiers})
    return {'banks':out,'scope':'conditional normal-return stack frame only; SP=A2 with intact frame; no IRQ, actual reachability, register ABI or physical SFR semantics'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path,nargs='?');p.add_argument('backup',type=Path,nargs='?');p.add_argument('--selftest',action='store_true');a=p.parse_args()
    if a.selftest:selftest()
    else:print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
