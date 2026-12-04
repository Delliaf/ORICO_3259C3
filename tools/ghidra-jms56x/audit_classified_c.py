#!/usr/bin/env python3
"""Audit original C quality without changing Ghidra semantics or publishing code."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import os
from pathlib import Path
import re

PINS={
'w1b0':'880c3e2045443c8d94537a5c66b1f83a0c5c0d26d08272470709f1af696e6a77',
'w1b1':'72cbcf0954ccd3b82be22913fae18349d11d907fc4233a977b42dea9a6bfadfd',
'w2':'03cc186714d914af774cca112be97227bf72d895a4d742ffbd09bfb8d2c028be'}
PIC=re.compile(r'Possible PIC construction at (?:[A-Za-z0-9_]+:)?(?:0x)?([0-9a-fA-F]+): Changing call to branch')
def need(ok,msg):
    if not ok: raise ValueError(msg)
def audit(view,root):
    d=root/view
    need(hashlib.sha256((d/'plan.tsv').read_bytes()).hexdigest()==PINS[view],'plan identity')
    bodies={};edges=defaultdict(list)
    for line in (d/'plan.tsv').read_text().splitlines():
        f=line.split('\t')
        if f[0]=='F':bodies[int(f[1])]=set(map(int,f[2].split(',')))
    for line in (d/'raw-edges.tsv').read_text().splitlines():
        a,b,k=line.split('\t');edges[int(a)].append((int(b),k))
    need(Counter((d/'raw-edges.tsv').read_text().splitlines())==Counter((d/'export/raw-edges.tsv').read_text().splitlines()),'CFG mismatch')
    counts=Counter();sites=set();internal_sites=set();rows=[]
    files=sorted((d/'export/c').glob('*.c'))
    need({int(f.stem,16) for f in files}==set(bodies),'C inventory')
    for f in files:
        entry=int(f.stem,16);body=bodies[entry];c=f.read_text()
        internal={p for p in body if any(k=='call' and t in body for t,k in edges[p])}
        warnings=[l for l in c.splitlines() if 'WARNING:' in l]
        pic=[]
        for l in warnings:
            if 'Possible PIC construction at ' not in l:continue
            m=PIC.search(l);need(m is not None,'unrecognized PIC warning')
            pc=int(m[1],16);targets=[t for t,k in edges[pc] if k=='call'];fall=[t for t,k in edges[pc] if k=='barrier']
            need(len(targets)==len(fall)==1 and pc in internal and targets[0]!=fall[0] and targets[0] in bodies,'PIC warning outside expected structural scope')
            pic.append(pc);sites.add(pc)
        internal_sites.update(internal)
        undefined=bool(re.search(r'\bundefined[0-9]*\b',c))
        opaque=bool(re.search(r'\b(?:halt_baddata|unaff_\w*|extraout_\w*)\b',c))
        counts['regions']+=1;counts['warning_regions']+=bool(warnings);counts['warning_records']+=len(warnings);counts['pic_warning_regions']+=bool(pic);counts['pic_warning_records']+=len(pic)
        counts['internal_call_regions']+=bool(internal);counts['internal_call_memberships']+=len(internal);counts['internal_without_pic_warning_memberships']+=len(internal-set(pic))
        counts['undefined_type_regions']+=undefined;counts['opaque_marker_regions']+=opaque
        counts['unreachable_block_warning_records']+=sum('Removing unreachable block' in l for l in warnings)
        flags=[]
        if internal:flags.append('internal-call-unqualified')
        if warnings:flags.append('ghidra-warning')
        if undefined:flags.append('unknown-type')
        if opaque:flags.append('opaque-marker')
        rows.append((f'{entry:04X}',len(body),len(internal),len(pic),len(warnings),int(undefined),int(opaque),';'.join(flags) or 'structural-only'))
    counts['unique_pic_sites']=len(sites);counts['unique_internal_call_sites']=len(internal_sites)
    # Private, original-derived region inventory. Never publish this TSV.
    with (d/'quality.tsv').open('x',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(('entry','instructions','internal_calls','pic_warnings','warnings','unknown_type','opaque_marker','qualification'));w.writerows(rows)
    return dict(sorted(counts.items()))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('private_plan_root',type=Path);a=p.parse_args()
    need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private inputs forbidden in Actions');os.umask(0o077)
    result={v:audit(v,a.private_plan_root) for v in PINS}
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
