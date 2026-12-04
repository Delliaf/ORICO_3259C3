#!/usr/bin/env python3
"""Owner-local classified W1/W2 decompilation; unknown flow is never a function claim."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
BACKUP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
RAW='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VIEWS={'w1b0':(44540,'1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac',20911),'w1b1':(10236,'dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac',4270),'w2':(0xdf65,'2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54',29363)}
SPECIAL={'w1b0':{0x7cb5,0x7ce6},'w1b1':set(),'w2':{0x5a62,0x5a93,0x5ab9,0x5ae6}}
KINDS={'candidate-code','orphan-code','isolated-ret'}
COND={0x10,0x20,0x30,0x40,0x50,0x60,0x70,0xd5}|set(range(0xb4,0xc0))|set(range(0xd8,0xe0))

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(data): return hashlib.sha256(data).hexdigest()

def flow(pc,d):
    op=d[0];f=(pc+len(d))&65535
    if op in (0x22,0x32,0x73,0xa5): return [],{0x22:'ret',0x32:'reti',0x73:'computed',0xa5:'opaque'}[op]
    if op in (2,18): t=int.from_bytes(d[1:],'big');k='call' if op==18 else 'branch'
    elif op&31 in (1,17): t=(f&0xf800)|((op&0xe0)<<3)|d[1];k='call' if op&31==17 else 'branch'
    elif op==0x80 or op in COND: t=(f+int.from_bytes(d[-1:],'big',signed=True))&65535;k='branch'
    else: return [(f,'fall')],'next'
    return [(t,k)]+([(f,'barrier' if k=='call' else 'fall')] if k=='call' or op in COND else []),'call' if k=='call' else 'branch'

def inventory(code,starts,orphan_roots,special):
    occupied=set();edges={};exits={};entries=set(orphan_roots)
    for pc,(n,kind) in sorted(starts.items()):
        need(kind in KINDS and 0<=pc<len(code) and 1<=n<=3 and pc+n<=len(code),'instruction range')
        span=set(range(pc,pc+n));need(not span&occupied,'overlapping classified instructions');occupied|=span
        es,end=flow(pc,code[pc:pc+n]);edges[pc]=es;exits[pc]=end
        entries.update(t for t,k in es if k=='call')
    bodies={};refused={}
    for root in sorted(entries):
        try:
            need(root in starts,'entry-not-classified');need(root not in special,'special-entry')
            todo=[root];body=set();rets=set();pred=defaultdict(set)
            while todo:
                pc=todo.pop()
                if pc in body:continue
                need(pc in starts,'unclassified-successor');body.add(pc);need(len(body)<=4096,'body-budget')
                end=exits[pc];es=edges[pc]
                if end=='ret':rets.add(pc);continue
                need(end not in ('reti','computed','opaque'),'nonordinary-exit')
                for t,k in es:
                    if k=='call':need(t in starts and t not in special,'special-or-unknown-call');continue
                    pred[t].add(pc);todo.append(t)
            need(bool(rets),'no-ret')
            reachable=set(rets);todo=list(rets)
            while todo:
                for p in pred[todo.pop()]:
                    if p not in reachable:reachable.add(p);todo.append(p)
            need(reachable==body,'no-ret-path');bodies[root]=body
        except ValueError as e:refused[root]=str(e)
    owners=Counter(pc for body in bodies.values() for pc in body)
    summary={'classified_instructions':len(starts),'classified_bytes':len(occupied),'unclassified_bytes':len(code)-len(occupied),'candidate_entries':len(entries),'c_candidates':len(bodies),'c_candidate_memberships':sum(map(len,bodies.values())),'c_candidate_unique_instructions':len(owners),'shared_instructions':sum(n>1 for n in owners.values()),'outside_c_candidate_regions':len(starts)-len(owners),'refused_entries':dict(sorted(Counter(refused.values()).items())),'computed_sites':sum(x=='computed' for x in exits.values()),'nonclassified_raw_edges':sum(t not in starts for es in edges.values() for t,k in es)}
    return edges,exits,bodies,refused,summary

def owner_inputs(archive,backup):
    need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private inputs forbidden in Actions')
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline identity')
    with zipfile.ZipFile(archive) as z:
        codec={'__name__':'verified_archive_codec'}
        exec(compile(z.read('research/tools/window1_codec.py'),'verified_archive_codec','exec'),codec)
        for b,(base,size) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            dec=codec['transform'](raw[0][base:base+size]);need(codec['verify_inner'](dec),'inner checksum');code=dec[:-4];need(dec==z.read(f'local_only/decoded_bank{b}.bin'),'decoded identity')
            starts={};pos=0
            for row in map(json.loads,z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()):
                data=bytes.fromhex(row['bytes']);n=len(data);need(row['offset']==pos and data==dec[pos:pos+n],'lossless mismatch')
                if row['kind'] in KINDS:starts[pos]=(n,row['kind'])
                pos+=n
            need(pos==len(dec),'lossless extent')
            roots={int(r['entry'],16) for r in csv.DictReader(z.read('phase13/out/orphan_functions.csv').decode().splitlines()) if int(r['bank'])==b}
            yield f'w1b{b}',code,starts,roots
        code=raw[0][0x10000:0x1df65];need(code==raw[0][0x30000:0x3df65],'W2 copies')
        starts={};roots=set()
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'decoder.py';p.write_bytes(z.read('phase2/audit.py'));spec=importlib.util.spec_from_file_location('owner_local_decoder',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
            for line in z.read('phase15/out/w2_LOCAL.asm').decode().splitlines():
                if line[4:6]!=': ' or line[6:].startswith('.'):continue
                pc=int(line[:4],16);n,s,t=m.dec(code,pc);need(s==line[6:] and pc not in starts,'W2 decode');starts[pc]=(n,'candidate-code')
            need(len(starts)==28953,'W2 main count')
            for row in csv.DictReader(z.read('phase16/out/w2_orphans.csv').decode().splitlines()):
                pc=int(row['start'],16);end=int(row['end_exclusive'],16);roots.add(pc);count=0
                while pc<end:
                    n,s,t=m.dec(code,pc);need(s not in ('DB','RESERVED') and pc not in starts,'orphan decode');starts[pc]=(n,'orphan-code');pc+=n;count+=1
                need(pc==end and count==int(row['instructions']),'orphan extent')
        yield 'w2',code,starts,roots

def fixture(view):
    # Synthetic ordinary calls, overlapping tails, an opaque computed exit,
    # an IRQ return, an unknown continuation and deliberate data gaps.
    code=bytearray(128);starts={}
    for pc,s in [(0,'120020'),(3,'120028'),(6,'120030'),(9,'120040'),(12,'22'),(32,'7401'),(34,'8006'),(40,'7402'),(42,'22'),(48,'900055'),(51,'73'),(64,'32'),(80,'7403'),(82,'22'),(96,'12007f'),(99,'22')]:
        d=bytes.fromhex(s);code[pc:pc+len(d)]=d;starts[pc]=(len(d),'orphan-code' if pc in (80,82,96,99) else 'candidate-code')
    # SJMP at 34 goes to 42, hence 32 and 40 share RET at 42.
    return view,bytes(code),starts,{80,96}

def prepare(out,view,code,starts,roots,synthetic=False):
    if not synthetic:need((len(code),sha(code),len(starts))==VIEWS[view],'original view identity')
    edges,exits,bodies,refused,summary=inventory(code,starts,roots,SPECIAL[view] if not synthetic else set())
    out.mkdir(mode=0o700,parents=False,exist_ok=False);(out/'code.bin').write_bytes(code)
    plan=[f'H\t{view}\t{len(code)}\t{sha(code)}\t'+('synthetic' if synthetic else 'original')]
    for pc,(n,k) in sorted(starts.items()):plan.append(f'I\t{pc}\t{n}\t{k}')
    for root,body in sorted(bodies.items()):plan.append(f'F\t{root}\t'+','.join(map(str,sorted(body))))
    (out/'plan.tsv').write_text('\n'.join(plan)+'\n')
    with (out/'raw-edges.tsv').open('w') as f:
        for pc,es in sorted(edges.items()):
            for t,k in es:f.write(f'{pc}\t{t}\t{k}\n')
    (out/'refused.json').write_text(json.dumps({f'{p:04X}':v for p,v in sorted(refused.items())},indent=2)+'\n')
    (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    return summary

def execute(out,view,ghidra,timeout):
    project=out/'projects';project.mkdir();script=Path(__file__).resolve().parent
    cmd=[str(ghidra.resolve()/'support/analyzeHeadless'),str(project),'classified','-import',str(out/'code.bin'),'-loader','BinaryLoader','-processor',f'8051:BE:16:JMS56x-{"W2" if view=="w2" else "W1"}-alu-experimental','-cspec','default','-noanalysis','-max-cpu','1','-scriptPath',str(script),'-postScript','ClassifiedDecompile.java',str(out/'plan.tsv'),sha((out/'plan.tsv').read_bytes()),str(out/'export'),'-deleteProject']
    with (out/'ghidra.log').open('w') as f:subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,check=True,timeout=timeout,env=dict(os.environ,GHIDRA_HEADLESS_MAXMEM='768M'))
    log=(out/'ghidra.log').read_text(errors='replace');need('CLASSIFIED_DECOMPILE_PASS' in log and 'REPORT: Import succeeded' in log and 'ERROR ' not in log,'Ghidra export failed; see private log')
    expected=Counter((out/'raw-edges.tsv').read_text().splitlines());actual=Counter((out/'export/raw-edges.tsv').read_text().splitlines());need(expected==actual,'raw CFG mismatch')
    summary=json.loads((out/'summary.json').read_text());manifest=list(csv.DictReader((out/'export/functions.tsv').read_text().splitlines(),delimiter='\t'))
    need(len(manifest)==summary['c_candidates'] and len({r['entry'] for r in manifest})==len(manifest),'candidate export inventory')
    plan=[x.split('\t') for x in (out/'plan.tsv').read_text().splitlines()]
    expected_starts=Counter(tuple(x) for x in plan if x[0]=='I')
    pcode=[x.split('\t') for x in (out/'export/pcode.tsv').read_text().splitlines()]
    actual_starts=Counter(tuple(x) for x in pcode if x[0]=='I');need(actual_starts==expected_starts,'P-code instruction inventory')
    bodies={int(x[1]):set(map(int,x[2].split(','))) for x in plan if x[0]=='F'};seen=set();files=set();covered=set()
    for r in manifest:
        pc=int(r['entry']);need(pc in bodies and pc not in seen and int(r['instructions'])==len(bodies[pc]),'C body inventory');seen.add(pc)
        need(r['status'] in ('completed','failed'),'C status')
        if r['status']=='completed':
            name=f'{pc:04X}.c';c=(out/'export/c'/name).read_text();need(c.strip() and len(c.encode('utf-16-le'))//2==int(r['c_chars']),'C output size');files.add(name);covered.update(bodies[pc])
        else:need(r['c_chars']=='0','failed output size')
    need(seen==set(bodies) and files=={p.name for p in (out/'export/c').iterdir()},'C file inventory')
    summary['c_completed']=len(files);summary['c_failed']=len(manifest)-len(files);summary['c_completed_unique_instructions']=len(covered);summary['ghidra_pcode_instructions']=sum(actual_starts.values());summary['raw_cfg_verified']=True
    (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');return summary

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--archive',type=Path);p.add_argument('--backup',type=Path);p.add_argument('--synthetic',action='store_true');p.add_argument('--ghidra',type=Path);p.add_argument('--view',choices=list(VIEWS));p.add_argument('--out',type=Path,required=True);p.add_argument('--timeout',type=int,default=900);a=p.parse_args()
    need(1<=a.timeout<=3600,'timeout');need((a.synthetic and not a.archive and not a.backup) or (not a.synthetic and a.archive and a.backup),'select synthetic or exact owner inputs');os.umask(0o077);a.out=a.out.resolve();a.out.mkdir(mode=0o700,exist_ok=False)
    inputs=(fixture(v) for v in VIEWS) if a.synthetic else owner_inputs(a.archive,a.backup);results={}
    for view,code,starts,roots in inputs:
        if a.view and view!=a.view:continue
        out=a.out/view;results[view]=prepare(out,view,code,starts,roots,a.synthetic)
        if a.ghidra:results[view]=execute(out,view,a.ghidra,a.timeout)
    (a.out/'summary.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n');print(json.dumps(results,sort_keys=True))
if __name__=='__main__':main()
