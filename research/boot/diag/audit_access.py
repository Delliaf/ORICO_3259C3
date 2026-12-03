#!/usr/bin/env python3
"""Offline verified instruction inventory; no device commands or image output."""
import argparse, collections, csv, hashlib, json, re, subprocess, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
DLL='1d63cc6b5495799f19e579b69f690df4864258fda38e6bc1c73ddbe5fe6daccc'

def run(root,flash,dll):
    for sub in ('phase2','phase13','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import dec,ops,pat,switch_entries
    from assemble_w1 import Assembler
    from window1_codec import transform,verify_inner,BANKS
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    assert hashlib.sha256(dll.read_bytes()).hexdigest()==DLL
    enc=Assembler(root/'phase2/audit.py')
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    result={'baseline_sha256':BASE,'dll_sha256':DLL,'views':{}}
    for name,c,p in [(f'w1b{i}',transform(raw[o:o+n]),root/f'phase13/out/bank{i}_W1_LOCAL.asm') for i,(o,n) in enumerate(BANKS)]+[('w2',w,root/'phase15/out/w2_LOCAL.asm')]:
        if name.startswith('w1'):assert verify_inner(c)
        lines=p.read_text().splitlines();assert enc.assemble(lines)==c
        base={};occupied=set()
        for line in lines:
            line=line.split(';',1)[0].strip()
            if not line:continue
            a,i=line.split(':',1);a=int(a,16);i=i.strip()
            if i.startswith('.db '):continue
            n,t,_=dec(c,a);assert t==i and not occupied.intersection(range(a,a+n));base[a]=n;occupied.update(range(a,a+n))
        orphan={}
        if name=='w2':
            for row in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
                a,b=int(row['start'],16),int(row['end_exclusive'],16)
                while a<b:
                    n,t,_=dec(c,a);assert enc.encode(a,t)==c[a:a+n] and not occupied.intersection(range(a,a+n));orphan[a]=n;occupied.update(range(a,a+n));a+=n
                assert a==b
        allins=base|orphan
        counts=collections.Counter();sites=collections.defaultdict(list);direct=collections.Counter();projections=[]
        for a,n in sorted(allins.items()):
            op=c[a];ins=ops[op];fields=pat.findall(ins);k=a+1
            for f in fields:
                val=c[k];k+=2 if f in 'wl' else 1
                if f in ('d','b'):
                    direct['sfr' if val>=128 else 'iram']+=1
            kind={0xe0:'movx_dptr_read',0xf0:'movx_dptr_write',0xe2:'movx_paged_read',0xe3:'movx_paged_read',0xf2:'movx_paged_write',0xf3:'movx_paged_write',0x93:'movc_dptr',0x83:'movc_pc',0x73:'computed_jump'}.get(op)
            if kind is None and '@R' in ins:kind='iram_indirect'
            if kind:
                counts[kind]+=1;sites[kind].append(f'{a:04X}')
            # Exact contiguous CPU byte -> ACC -> XDATA store, fixed DPTR only.
            if op==0x90 and a+n in allins and a+n+allins[a+n] in allins:
                b=a+n;d=b+allins[b]
                if c[b] in (0xe5,0xe6,0xe7) and c[d]==0xf0:
                    projections.append({'entry':f'{a:04X}','store':f'{d:04X}','source':f'direct:{c[b+1]:02X}' if c[b]==0xe5 else f'indirect:R{c[b]-0xe6}','destination':f'{int.from_bytes(c[a+1:a+3],"big"):04X}','boundary':'orphan' if any(x in orphan for x in (a,b,d)) else 'base'})
            if op in (0xe5,0xe6,0xe7) and a+n in allins and c[a+n]==0x90:
                b=a+n;d=b+3
                if d in allins and c[d]==0xf0:
                    projections.append({'entry':f'{a:04X}','store':f'{d:04X}','source':f'direct:{c[a+1]:02X}' if op==0xe5 else f'indirect:R{op-0xe6}','destination':f'{int.from_bytes(c[b+1:b+3],"big"):04X}','boundary':'orphan' if any(x in orphan for x in (a,b,d)) else 'base'})
        result['views'][name]={'assembly_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':len(c),'base_instructions':len(base),'orphan_instructions':len(orphan),'classified_instruction_bytes':len(occupied),'remaining_bytes':len(c)-len(occupied),'access_counts':dict(counts),'direct_operand_counts':dict(direct),'fixed_projection_count':len(projections),'fixed_projections':projections,'rare_sites':{k:sites[k] for k in ('movx_paged_read','movx_paged_write','movc_pc','computed_jump') if k in sites}}
    entries,default,end=switch_entries(w,0x48ee,0x5a93);assert end==0x4949
    result['scsi_dispatch']={'entries':len(entries),'default':f'{default:04X}','routes':{f'{k:02X}':f'{v:04X}' for k,v in entries}}
    out=subprocess.check_output(['objdump','-p',str(dll)],text=True);names=re.findall(r'^\s*\[\s*\d+\] \+base\[\s*\d+\]\s+[0-9a-f]+ (JM_\w+)\s*$',out,re.M)
    assert len(names)==169 and len(set(names))==169
    result['host_exports']={'count':len(names),'explicit_get_register':[n for n in names if 'Register' in n],'cpu_debug_named':[n for n in names if re.search(r'IRAM|SFR|ROM|Debug|Trace|UART|CPU|JTAG',n)],'scope':'export names only, not negative proof about internal helpers'}
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(k,type=Path) for k in ('root','flash','dll')];a=p.parse_args();print(json.dumps(run(a.root,a.flash,a.dll),sort_keys=True,indent=2))
