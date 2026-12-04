#!/usr/bin/env python3
"""Owner-local context-qualified inline dispatch overlay, distinct from raw CFG/C.
Only previously evidenced helpers; unknown dynamic/physical flow stays unresolved.
"""
import argparse
from collections import Counter, defaultdict
import csv
import json
import os
from pathlib import Path
import zipfile
from classified_decompiler import ARCHIVE, BACKUP, SPECIAL, VIEWS, flow, owner_inputs, need, sha


def check_span(code, starts, pc, helper, end, targets):
    start = pc + 3
    need(pc in starts and starts[pc][0] == 3 and code[pc:start] == bytes((0x12, helper >> 8, helper & 255)), 'inline call identity')
    need(start < end <= len(code), 'inline extent')
    need(all(p+n <= start or p >= end for p,(n,_) in starts.items()), 'inline overlaps instruction')
    need(all(t in starts for t in targets), 'nonclassified semantic target')


def table(code, start, width):
    need(width in (1, 2), 'key width')
    pos = start
    cases = []
    keys = set()
    while True:
        need(0 <= pos <= len(code)-2, 'missing terminator')
        target = int.from_bytes(code[pos:pos+2], 'big'); pos += 2
        if target == 0:
            need(pos+2 <= len(code), 'missing default')
            cases.append(('default', int.from_bytes(code[pos:pos+2], 'big')))
            return pos+2, cases
        need(pos+width <= len(code), 'truncated key')
        key = int.from_bytes(code[pos:pos+width], 'big'); pos += width
        need(key not in keys, 'duplicate key'); keys.add(key)
        cases.append((key, target))
        need(len(keys) <= (1 << (8*width)), 'key count')


def overlay(view, code, starts, archive):
    helpers = SPECIAL[view]
    es = {pc:flow(pc, code[pc:pc+n])[0] for pc,(n,_) in starts.items()}
    groups = defaultdict(list)
    width = {}
    if view == 'w1b0':
        for r in csv.DictReader(archive.read('phase12/out/switch_cases.csv').decode().splitlines()):
            pc = int(r['call'],16); groups[pc].append(r); width[pc]=1
    elif view == 'w2':
        for r in csv.DictReader(archive.read('phase16/out/w2_switches.csv').decode().splitlines()):
            pc = int(r['call'],16); groups[pc].append(r); w=int(r['key_width']); need(width.get(pc,w)==w,'mixed width');width[pc]=w
    copy_helper = {'w1b0':0x7cb5, 'w2':0x5a62}.get(view)
    switch_helpers = {'w1b0':{1:0x7ce6},'w2':{1:0x5a93,2:0x5ab9}}.get(view,{})
    copies = {pc for pc,edges in es.items() if any(t==copy_helper and k=='call' for t,k in edges)}
    records={}
    for pc in sorted(copies):
        end=pc+7;check_span(code,starts,pc,copy_helper,end,[end]);records[pc]={'kind':'inline-copy','helper':copy_helper,'data_start':pc+3,'data_end':end,'continuations':[{'key':None,'target':end}]}
    if view=='w1b0':
        gaps={(int(r['start'],16),int(r['end_exclusive'],16)) for r in csv.DictReader(archive.read('phase12/out/gap_map.csv').decode().splitlines()) if r['bank']=='0' and r['classification']=='inline-constant-data'}
        need(gaps=={(pc+3,pc+7) for pc in copies},'W1 copy gap inventory')
    for pc,rows in sorted(groups.items()):
        w=width[pc];helper=switch_helpers[w];end,actual=table(code,pc+3,w)
        expected=[('default' if r['key']=='default' else int(r['key'],16),int(r['target'],16)) for r in rows]
        need(actual==expected,'switch record disagreement')
        if view=='w1b0':need(all(int(r['table_start'],16)==pc+3 and int(r['table_end'],16)==end for r in rows),'W1 switch range')
        else:need(all(int(r['table'],16)==pc+3 for r in rows),'W2 switch range')
        check_span(code,starts,pc,helper,end,[t for _,t in actual]);records[pc]={'kind':'inline-switch','helper':helper,'data_start':pc+3,'data_end':end,'key_bytes':w,'continuations':[{'key':k,'target':t} for k,t in actual]}
    known_helpers=set(switch_helpers.values())|({copy_helper} if copy_helper else set())
    need({pc for pc,edges in es.items() if any(k=='call' and t in known_helpers for t,k in edges)}==set(records),'uncovered inline helper caller')
    last=0
    for a,b in sorted((r['data_start'],r['data_end']) for r in records.values()):need(last<=a<b,'overlapping inline tables');last=b
    opaque=[]
    for pc,edges in es.items():
        if pc in records:continue
        if any(t in helpers for t,k in edges if k in ('call','branch')):opaque.append(pc)
    # The raw edge graph is never modified. The overlay supplies only post-helper
    # continuations under the historical logical-frame and W2 DPS0 conditions.
    return records,opaque


def conditional_regions(code, starts, roots, special, records):
    edges={};exits={};entries=set(roots)
    for pc,(n,_) in starts.items():
        es,end=flow(pc,code[pc:pc+n]);entries.update(t for t,k in es if k=='call');exits[pc]=end
        edges[pc]=[(r['target'],'inline-continuation') for r in records[pc]['continuations']] if pc in records else es
    accepted={};refused={}
    for root in sorted(entries):
        try:
            need(root in starts and root not in special,'unqualified-entry');todo=[root];body=set();pred=defaultdict(set);ret=set();uses=set()
            while todo:
                p=todo.pop()
                if p in body:continue
                need(p in starts,'unclassified-successor');body.add(p);need(len(body)<=4096,'body-budget')
                if p in records:uses.add(p)
                if exits[p]=='ret':ret.add(p);continue
                need(exits[p] not in ('reti','computed','opaque'),'nonordinary-exit')
                for t,k in edges[p]:
                    if k=='call':need(t in starts and t not in special,'opaque-call');continue
                    pred[t].add(p);todo.append(t)
            need(ret,'no-ret');reachable=set(ret);todo=list(ret)
            while todo:
                for p in pred[todo.pop()]:
                    if p not in reachable:reachable.add(p);todo.append(p)
            need(reachable==body,'no-ret-path')
            if uses:accepted[root]=(body,uses)
        except ValueError as exc:refused[root]=str(exc)
    return accepted,refused


def selftest():
    # A two-case table and default, plus five malformed cases.
    data=bytes.fromhex('00101100202200000030')
    need(table(data,0,1)==(10,[(17,16),(34,32),('default',48)]),'byte table')
    need(table(bytes.fromhex('0010123400000030'),0,2)==(8,[(4660,16),('default',48)]),'word table')
    for b,w in [(b'\x00',1),(b'\x00\x00',1),(b'\x00\x01',1),(bytes.fromhex('00101100201100000030'),1),(data,3)]:
        try:table(b,0,w)
        except ValueError:pass
        else:raise ValueError('invalid table accepted')
    print('SEMANTIC_FLOW_SELFTEST_PASS 7 checks')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--selftest',action='store_true');p.add_argument('--archive',type=Path);p.add_argument('--backup',type=Path);p.add_argument('--out',type=Path);a=p.parse_args()
    if a.selftest:selftest();return
    need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private inputs forbidden in Actions');need(a.archive and a.backup and a.out,'exact owner-local inputs and output required')
    need(sha(a.archive.read_bytes())==ARCHIVE and sha(a.backup.read_bytes())==BACKUP,'archive identity');os.umask(0o077);a.out.mkdir(mode=0o700,exist_ok=False)
    results={}
    with zipfile.ZipFile(a.archive) as z:
        for view,code,starts,roots in owner_inputs(a.archive,a.backup):
            need((len(code),sha(code),len(starts))==VIEWS[view],'view identity');records,opaque=overlay(view,code,starts,z);regions,refused=conditional_regions(code,starts,roots,SPECIAL[view],records)
            stats={'classified_instructions':len(starts),'inline_copy_sites':sum(r['kind']=='inline-copy' for r in records.values()),'inline_switch_sites':sum(r['kind']=='inline-switch' for r in records.values()),'switch_records':sum(len(r['continuations']) for r in records.values() if r['kind']=='inline-switch'),'inline_data_bytes':sum(r['data_end']-r['data_start'] for r in records.values()),'conditional_edges':sum(len(r['continuations']) for r in records.values()),'opaque_special_transfers':len(opaque),'conditional_regions':len(regions),'conditional_memberships':sum(len(body) for body,_ in regions.values()),'conditional_unique_instructions':len(set().union(*(body for body,_ in regions.values()))),'refusals':dict(sorted(Counter(refused.values()).items()))}
            results[view]=stats
            # Owner-local semantic graph and exact data extent, not a C compilation plan.
            (a.out/(view+'.json')).write_text(json.dumps({'scope':'conditional inline continuations only; W2 DPS0 and valid frames; raw CFG unchanged; no normal-return proof for ordinary callees', 'records':records,'opaque_special_transfers':opaque,'conditional_regions':{p:{'members':sorted(b),'inline_sites':sorted(u)} for p,(b,u) in regions.items()}},sort_keys=True,indent=2)+'\n')
    need(sum(r['inline_copy_sites'] for r in results.values())==22 and sum(r['inline_switch_sites'] for r in results.values())==10 and sum(r['switch_records'] for r in results.values())==188,'inline inventory')
    (a.out/'summary.json').write_text(json.dumps(results,sort_keys=True,indent=2)+'\n');print(json.dumps(results,sort_keys=True))
if __name__=='__main__':main()
