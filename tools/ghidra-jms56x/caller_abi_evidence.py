#!/usr/bin/env python3
"""Original call/continuation ABI evidence, not automatically assigned prototypes.

Join exact classified machine calls and explicit first-consumer operands with
bounded Ghidra raw-P-code normal-return models. Preserve bank/DPS/frame scope.
Generated per-site values and addresses stay private.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

PINS={
'w1b0':('1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac','094e5800ee37a342da119d5da91d6a9dac27c8b7bb0b54aa42dc0270b25b7726','841d1598fb398c1db14981f8db0a49c6dd5bca75168e95893896f9050f18a8b2'),
'w1b1':('dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac','0bc37642c8b11eab9edfc6ae54cf96468c06df51be7dec6c621576d25db2954a','d3e3781297658acfdc5079f8fc541f1fa2a651208094fc2e78aef0adb0cc1d80'),
'w2':('2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54','26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b','372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8')}
DEPS={'pcode_flow.py':'b513671a554fbc1f7ba65fb2bbb15a33335f42a4','leaf_returns.py':'6f1001db57305ce0c4ee7994f9c42498959b794c','context_flow.py':'7f0d9fc9aedf0b56f20e672283e77bd6a19c419e','abi_contracts.py':'35080d0c6fd169f86af55ba84123fbf976ea9ccc','w2_function_plan.py':'b50ca97078ad0a8d8e9b013917fbbc69c24c882d','w1_function_plan.py':'55328ad546345bc47cac8b51b2d385c1053f2e02','w1_flow_plan.py':'ff989599af7b1976defec0121d02dbebc1128e96'}

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()

def consumer(op):
    # Explicit read operands only; do not infer arguments or include implicit
    # parity bookkeeping. Rn is relative to the actual returned register bank.
    if op in (0x40,0x50):return 'CY'
    if op in (0x60,0x70,0xb4,0xb5,0xf5,0xf0,0xf2,0xf3,0xf6,0xf7) or 0xf8<=op<=0xff:return 'ACC'
    if 0xb8<=op<=0xbf or 0xe8<=op<=0xef or 0x88<=op<=0x8f:return 'R'+str(op&7)
    return None

def selftest():
    need([consumer(x) for x in (0x40,0x50,0x60,0xb4,0xbf,0xe8,0x8f,0xf9,0x12,0x22,0x75,0x93)]==['CY','CY','ACC','ACC','R7','R0','R7','ACC',None,None,None,None],'consumer decoder')
    print('CALLER_ABI_CONSUMER_SELFTEST_PASS')

def load_dependencies(bundle,root):
    rows=json.loads(bundle.read_text());need(set(rows)==set(DEPS),'dependency inventory')
    for n,h in DEPS.items():
        b=rows[n]['source'].encode();need(rows[n]['blob']==h and blob(b)==h,'dependency pin '+n)
        (root/n).write_bytes(b)
    sys.path.insert(0,str(root))

def analyze(view,d,out,p,Leaves,inventory):
    code=(d/'code.bin').read_bytes();raw=(d/'export/pcode.tsv').read_bytes();edge=(d/'export/raw-edges.tsv').read_bytes()
    need((sha(code),sha(raw),sha(edge))==PINS[view],'original export identity')
    need(Counter(edge.splitlines())==Counter((d/'raw-edges.tsv').read_bytes().splitlines()),'independent raw CFG')
    with tempfile.TemporaryDirectory() as td:
        graph=Path(td)/'graph.tsv';graph.write_bytes(raw+b''.join(b'E\t'+l+b'\n' for l in edge.splitlines()))
        g=p.load(graph,code)
    spaces,regs,_,ops,edges,issues=g;model=Leaves(code,g)
    stats=Counter();stats['direct_leaf_targets']=len(model.bodies)
    rows=[];proposals=set();constants=set()
    for pc,es in sorted(edges.items()):
        call=[t for t,k in es if k=='call'];fall=[t for t,k in es if k=='barrier']
        if not call:continue
        stats['direct_call_sites']+=1
        if len(call)!=1 or len(fall)!=1 or fall[0] not in ops:stats['unclassified_continuation']+=1;continue
        t,ret=call[0],fall[0];op=code[pc];size=3 if op==0x12 else 2 if op&31==17 else 0
        need(size and ret==pc+size,'raw call continuation')
        locname=consumer(code[ret])
        if not locname:continue
        stats['explicit_consumer_sites']+=1
        if t not in model.bodies:stats['consumer_target_not_bounded_leaf']+=1;continue
        stats['bounded_consumer_sites']+=1
        good=0;written=0;values=[];carry_preserved=0;statuses=Counter()
        for bank in range(4):
            for dps in ((0,1) if view=='w2' else (None,)):
                stats['attempted_contexts']+=1;s={}
                p.write(s,regs['PSW'],(bank*8,24));p.write(s,regs['SP'],p.val(1,0xa2))
                if dps is not None:p.write(s,regs['JM_DPSEL'],p.val(1,dps))
                p.write(s,('INTMEM',0xa1,1),p.val(1,ret));p.write(s,('INTMEM',0xa2,1),p.val(1,ret>>8))
                result=model.transfer(t,s,0xa0,ret)
                if result is None:statuses['frame_or_effect']+=1;continue
                if locname.startswith('R'):
                    psw=p.read(result,regs['PSW'],code)
                    if psw[1]&24!=24 or psw[0]&24!=bank*8:statuses['returned_bank_not_entry']+=1;continue
                    loc=('INTMEM',bank*8+int(locname[1]),1)
                else:loc=regs['PSW' if locname=='CY' else locname]
                tracked={(loc[0],loc[1]+i) for i in range(loc[2])}
                try:reads,writes,defs=inventory(model,t,s,tracked)
                except ValueError:statuses['inventory_refused']+=1;continue
                good+=1;stats['qualified_contexts']+=1
                val,mask=p.read(result,loc,code);bitmask=128 if locname=='CY' else p.mask(loc[2])
                values.append(val&bitmask if mask&bitmask==bitmask else None)
                if tracked<=defs:written+=1
                if locname=='CY':
                    preserved=True
                    for bit in (0,128):
                        initial=s.copy();p.write(initial,loc,(bank*8|bit,24|128))
                        rr=model.transfer(t,initial,0xa0,ret)
                        if rr is None:preserved=False;break
                        x,k=p.read(rr,loc,code)
                        if not k&128 or x&128!=bit:preserved=False;break
                    carry_preserved+=int(preserved)
        expected=8 if view=='w2' else 4
        allgood=good==expected
        constant=allgood and len(set(values))==1 and values[0] is not None
        # PSW may be written for parity even when CY is unchanged; do not
        # treat a byte-level must-write as a CY result.
        candidate=allgood and written==expected and (locname!='CY' or constant)
        if allgood:stats['all_context_sites']+=1
        if allgood and written==expected:stats['all_context_definite_storage_write_sites']+=1
        if allgood and locname=='CY' and carry_preserved==expected:stats['all_context_carry_preserved_sites']+=1
        if candidate:stats['candidate_storage_sites']+=1;proposals.add((t,locname))
        if candidate and constant:stats['constant_candidate_sites']+=1;constants.add((t,locname,values[0]))
        rows.append((f'{pc:04X}',f'{t:04X}',f'{ret:04X}',locname,expected,good,written,int(constant),values[0] if constant else '',carry_preserved,int(candidate),json.dumps(dict(statuses),sort_keys=True)))
    stats['distinct_target_storage_candidates']=len(proposals)
    stats['distinct_target_storage_constant_values']=len(constants)
    with (out/(view+'.tsv')).open('x',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(('call','target','continuation','observed_operand','expected_contexts','qualified_contexts','must_written','constant','constant_value','carry_preserved_contexts','candidate_only','refusals'));w.writerows(rows)
    return dict(sorted(stats.items()))

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--selftest',action='store_true');a.add_argument('--root',type=Path);a.add_argument('--bundle',type=Path);a.add_argument('--out',type=Path);o=a.parse_args()
    if o.selftest:selftest();return
    need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private inputs forbidden in Actions');need(o.root and o.bundle and o.out,'private inputs required')
    os.umask(0o077);o.out.mkdir(mode=0o700,exist_ok=False)
    with tempfile.TemporaryDirectory() as td:
        load_dependencies(o.bundle,Path(td))
        import pcode_flow as p
        from leaf_returns import Leaves
        from abi_contracts import inventory
        result={v:analyze(v,o.root/v,o.out,p,Leaves,inventory) for v in PINS}
    (o.out/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
