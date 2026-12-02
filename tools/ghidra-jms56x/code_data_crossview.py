#!/usr/bin/env python3
"""Owner-local CODE-as-data cross-view evidence and schema-2 manifest audit.

A literal prefix or bounded local loop is not a global reachability proof.
No code bytes, strings, firmware image or generated listing are exported.
"""
import argparse
import csv
import hashlib
import io
import json
import re
import types
import zipfile
from collections import defaultdict
from pathlib import Path

BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
BACKUP = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
ARCHIVE = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
CODE_SHA = {'W1b0':'1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac',
            'W1b1':'dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac',
            'W2both':'2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'}
MOVC = {'W1b0': {0x2c40,0x333b,0x3401,0x585c,0x5c3e,0x6eeb,0x6f2f,0x7ccd,0x7cec,0x7cf1,0x7cf6,0x7cfa,0x7d03,0x9cfb,0x9d0a,0xad18},
        'W1b1': {0x2125,0x2134,0x2748}}
LOGGER = {'W1b0': [(0x9cea,0x9d22,0x9cfb,0x9d0a)],
          'W1b1': [(0x2114,0x214c,0x2125,0x2134)],
          'W2both': [(0xd6ef,0xd701,0xd6f4,None),(0xd8b3,0xd8c3,0xd8b8,None)]}
WRAPPERS = {'W1b0': {0x393a,0x3d15,0x6656,0x8564}, 'W1b1': {0x0369,0x037a}, 'W2both': set()}
DIRECT = {'LCALL','ACALL','LJMP','AJMP'}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def spans(values):
    out = []
    for p in sorted(values):
        if out and out[-1][1] == p:
            out[-1][1] += 1
        else:
            out.append([p,p+1])
    return out


def members(archive, backup):
    a = archive.read_bytes(); b = backup.read_bytes()
    need(sha(a)==ARCHIVE and sha(b)==BACKUP, 'archive/backup identity')
    z = zipfile.ZipFile(io.BytesIO(a)); spi = zipfile.ZipFile(io.BytesIO(b))
    dumps = [spi.read(n) for n in spi.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    need(len(dumps)==2 and dumps[0]==dumps[1] and sha(dumps[0])==BASELINE, 'raw SPI identity')
    raw = dumps[0]; header = spi.read('orico_header.bin')
    need(len(raw)==524288 and len(header)==512 and raw.startswith(header), 'raw/header shape')
    def module(name,path):
        m=types.ModuleType(name); m.__file__=path
        # Execute only exact source from the verified owner-local archive.
        exec(compile(z.read(path),path,'exec'),m.__dict__)
        return m
    codec=module('pinned_codec','consolidated/remote_snapshot/window1_codec.py')
    decoder=module('pinned_decoder','phase2/audit.py')
    views={}; graphs={}
    for bank,off,size in ((0,0x1000,0xae00),(1,0x21000,0x2800)):
        label=f'W1b{bank}'; decoded=codec.transform(raw[off:off+size])
        need(codec.verify_inner(decoded) and decoded==z.read(f'local_only/decoded_bank{bank}.bin'),'W1 decoded identity')
        views[label]=decoded[:-4]
        graphs[label]=listing(decoded,z.read(f'phase13/out/bank{bank}_W1_LOCAL.asm'),decoder.dec,len(decoded)-4)
    code=raw[0x10000:0x1df65]; need(code==raw[0x30000:0x3df65], 'W2 view mismatch')
    views['W2both']=code
    graph=listing(code,z.read('phase15/out/w2_LOCAL.asm'),decoder.dec,len(code))
    for row in csv.DictReader(z.read('phase16/out/w2_orphans.csv').decode().splitlines()):
        a,b=(int(row[k],16) for k in ('start','end_exclusive')); p=a; n=0
        while p<b:
            size,text,target=decoder.dec(code,p); need(p not in graph and p+size<=b,'orphan extent')
            graph[p]=(size,text,target); p+=size; n+=1
        need(p==b and n==int(row['instructions']),'orphan instruction count')
    graphs['W2both']=graph
    for label,code in views.items():
        need(sha(code)==CODE_SHA[label], 'CODE identity '+label)
        occupied=set()
        for p,(n,_,_) in sorted(graphs[label].items()):
            cells=set(range(p,p+n)); need(not occupied&cells and p+n<=len(code),'overlap/outside '+label); occupied|=cells
    return views,graphs


def listing(code,data,decode,limit):
    graph={}; seen=set()
    for line in data.decode().splitlines():
        line=line.split(';',1)[0].strip()
        if not line: continue
        match=re.fullmatch(r'([0-9A-F]{4}): (.+)',line); need(match is not None,'listing row')
        p=int(match[1],16); text=match[2]
        if text.startswith('.db '):
            payload=bytes.fromhex(text[4:]); n=len(payload); need(code[p:p+n]==payload,'data row mismatch')
        else:
            n,decoded,target=decode(code,p); need(decoded==text and p+n<=limit,'instruction row mismatch')
            graph[p]=(n,text,target)
        cells=set(range(p,p+n)); need(n>0 and not seen&cells,'overlapping listing'); seen|=cells
    return graph


def raw_direct(code,target):
    out=set()
    for p,op in enumerate(code):
        if op in (0x02,0x12) and p+3<=len(code):
            t=int.from_bytes(code[p+1:p+3],'big')
        elif op&0x1f==1 and p+2<=len(code):
            t=((p+2)&0xf800)|((op&0xe0)<<3)|code[p+1]
        else: continue
        if t==target: out.add(p)
    return out


def incoming(graph,target):
    return {p for p,(_,text,t) in graph.items() if t==target and text.split()[0] in DIRECT}


def literal_prefix(code,graph,pc):
    # Adjacent MOV R6,#hi; MOV R7,#lo, with both recovered boundaries.
    if pc<4 or pc-4 not in graph or pc-2 not in graph: return None
    if graph[pc-4][0]!=2 or graph[pc-2][0]!=2 or code[pc-4]!=0x7e or code[pc-2]!=0x7f: return None
    return code[pc-3]*256+code[pc-1]


def string_span(code,source):
    if not 0<=source<len(code): return None
    end=code.find(b'\0',source)
    return None if end<0 else (source,end+1)


def logger_report(label,code,graph,entry,end,first,second):
    direct=incoming(graph,entry); candidates=[]; unknown=[]; wrappers=[]
    for p in sorted(direct):
        source=literal_prefix(code,graph,p)
        if source is not None: candidates.append((p,None,source)); continue
        if p in WRAPPERS[label] and graph[p][1].startswith('LCALL '):
            callers=incoming(graph,p); wrappers.append({'entry':p,'known_direct_callers':sorted(callers),
                'unclassified_raw_matches':sorted(raw_direct(code,p)-callers),'global_entry_proof':False})
            for caller in sorted(callers):
                source=literal_prefix(code,graph,caller)
                if source is None: unknown.append(caller)
                else: candidates.append((caller,p,source))
            if not callers: unknown.append(p)
        else: unknown.append(p)
    union=set(); repeated=set(); rows=[]
    for pc,wrapper,source in candidates:
        bounds=string_span(code,source)
        if bounds is None: unknown.append(pc); continue
        a,b=bounds; union.update(range(a,b)); repeated.update(range(a,b-1))
        rows.append({'call':pc,'via_wrapper':wrapper,'source':a,'end_exclusive':b})
    interior=[(p,t) for p,(_,_,t) in graph.items() if t is not None and entry<t<end and not entry<=p<end]
    return {'entry':entry,'first_movc':first,'second_movc':second,'direct_edges':len(direct),'literal_contexts':rows,
            'unresolved_direct_contexts':sorted(set(unknown)),'wrappers':wrappers,
            'unclassified_raw_matches':sorted(raw_direct(code,entry)-direct),'external_direct_interior_edges':interior,
            'conditional_first_ranges':spans(union),'conditional_second_ranges':spans(repeated) if second is not None else [],
            'conditions':'contiguous literal prefix, normal UART progress, no IRQ or stack alias, W2 DPS0, same logical CODE mapping',
            'global_domain':[[0,65536]],'global_entry_proof':False}


def w1_literals(code,graph,sites):
    rows={}
    for p in sorted(sites):
        # MOV DPTR,#word immediately before MOVC, or followed by CLR A.
        if p-4 in graph and code[p-4]==0x90 and code[p-1]==0xe4 and p-1 in graph:
            base=int.from_bytes(code[p-3:p-1],'big'); mask=0
        elif p-3 in graph and code[p-3]==0x90:
            base=int.from_bytes(code[p-2:p],'big')
            mask=code[p-4] if p-5 in graph and code[p-5]==0x54 else 255
        else: raise ValueError('unrecognized W1 local DPTR prefix')
        rows[p]={'ranges':spans({(base+i)&65535 for i in range(256) if not i&~mask}),
                 'condition':'contiguous literal prefix, no intervening asynchronous modification'}
    return rows


def w1_inline(code,graph):
    copy=set(); switch=set(); records=[]
    for p in sorted(incoming(graph,0x7cb5)):
        need(code[p]==0x12 and p+7<=len(code) and p+7 in graph,'W1 inline copy')
        need(not any(i in graph for i in range(p+3,p+7)),'inline data marked instruction')
        copy.update(range(p+3,p+7)); records.append([p,p+3,p+7])
    for p in sorted(incoming(graph,0x7ce6)):
        need(code[p]==0x12,'W1 switch call'); a=p+3; q=a; keys=set()
        for _ in range(257):
            need(q+4<=len(code),'unterminated W1 switch')
            target=int.from_bytes(code[q:q+2],'big')
            if target==0:
                need(int.from_bytes(code[q+2:q+4],'big') in graph,'W1 default target'); q+=4; break
            key=code[q+2]; need(key not in keys and target in graph,'W1 switch key/target'); keys.add(key); q+=3
        else: raise ValueError('W1 switch record limit')
        need(not any(i in graph for i in range(a,q)), 'W1 switch bytes marked instruction')
        switch.update(range(a,q)); records.append([p,a,q])
    need(len(records)==11 and not copy&switch,'W1 inline inventory')
    return copy,switch,records


def report(views,graphs):
    output={}; domains={}
    for label,code in views.items():
        graph=graphs[label]; movc={p for p in graph if code[p] in (0x83,0x93)}
        if label in MOVC: need(movc==MOVC[label],'W1 MOVC inventory mismatch')
        else: need(len(movc)==43,'W2 MOVC inventory mismatch')
        loggers=[logger_report(label,code,graph,*spec) for spec in LOGGER[label]]
        rows={}
        for row in loggers:
            rows[row['first_movc']]={'ranges':row['conditional_first_ranges'],'condition':'known literal logger callers only'}
            if row['second_movc'] is not None:
                rows[row['second_movc']]={'ranges':row['conditional_second_ranges'],'condition':'known literal logger callers, nonzero reread'}
        inline=[]
        if label=='W1b0':
            copy,switch,inline=w1_inline(code,graph)
            rows[0x7ccd]={'ranges':spans(copy),'condition':'known return-address copy callers only'}
            for pc in (0x7cec,0x7cf1,0x7cf6,0x7cfa,0x7d03):
                rows[pc]={'ranges':spans(switch),'condition':'conservative known switch table extent, not exact per-field reads'}
        if label.startswith('W1'):
            rows.update(w1_literals(code,graph,movc-set(rows)))
        domains[label]=rows
        output[label]={'instruction_boundaries':len(graph),'movc_sites':sorted(movc),'logger_reports':loggers,
                       'inline_records':inline,'conditional_domains':{f'{p:04X}':v for p,v in sorted(rows.items())},
                       'sites_without_new_conditional_domain':sorted(movc-set(rows)),
                       'all_path_unknown':True,'physical_mapping_verified':False}
    return {'baseline_sha256':BASELINE,'archive_sha256':ARCHIVE,'views':output,'w2_identical_logical_views':True,
            'prior_catalog_included':False,'release_approved':False},domains


def merge_catalog(result, domains, evidence):
    """Merge only finite conditional sets from the existing hash-gated W2 catalog."""
    import code_data_audit as prior
    tables=prior.read_evidence(evidence)
    old=prior.catalog_domains(tables)
    rows=domains['W2both']; view=result['views']['W2both']
    need(set(old)==set(view['movc_sites']), 'catalog/decoded MOVC mismatch')
    for pc,(kind,bits,condition) in old.items():
        if bits==prior.FULL: continue
        need(pc not in rows,'unexpected overlapping domain sources')
        rows[pc]={'ranges':[[a,b] for a,b in prior.ranges(bits)],'condition':condition}
    view['conditional_domains']={f'{p:04X}':v for p,v in sorted(rows.items())}
    view['sites_without_new_conditional_domain']=sorted(set(old)-set(rows))
    result['prior_catalog_included']=True
    result['prior_catalog_pins']=prior.catalog_report(old,tables)['pins']


def audit_manifest(manifest,views,domains):
    need(manifest.get('schema')==2 and manifest.get('baseline_sha256')==BASELINE,'manifest identity/schema')
    edits=manifest.get('edits'); need(isinstance(edits,list) and edits,'empty/malformed edits')
    reserved=defaultdict(set); changed=defaultdict(set)
    for e in edits:
        window=e['window']; bank=e['bank']; need(window in ('W1','W2'),'unknown window')
        need(type(bank) is int and bank in (0,1) or bank=='both','unknown bank')
        labels=[f'{window}b{b}' for b in ((0,1) if bank=='both' else (bank,))]
        p=int(e['offset'],16) if isinstance(e['offset'],str) else e['offset']
        old=bytes.fromhex(e['expected']); new=bytes.fromhex(e['replacement'])
        need(type(p) is int and p>=0 and len(old)==len(new)>0,'invalid edit extent')
        for label in labels:
            view=views['W2both' if window=='W2' else label]
            need(p+len(old)<=len(view) and view[p:p+len(old)]==old,'edit precondition')
            ext=set(range(p,p+len(old))); need(not reserved[label]&ext,'overlapping edits')
            reserved[label]|=ext; changed[label]|={p+i for i,(a,b) in enumerate(zip(old,new)) if a!=b}
    results={}
    for label,ext in sorted(reserved.items()):
        scope='W2both' if label.startswith('W2') else label
        hits={}
        for pc,row in domains[scope].items():
            reads={a for start,end in row['ranges'] for a in range(start,end)}
            r=reads&ext; c=reads&changed[label]
            if r: hits[f'{pc:04X}']={'reserved':spans(r),'changed':spans(c)}
        results[label]={'reserved_bytes':len(ext),'changed_bytes':len(changed[label]),'conditional_intersections':hits,
                        'conditional_sites_covered':len(domains[scope]),
                        'cross_window_mapping_unknown':True,
                        'global_unknown_may_read_all_changed':bool(changed[label]),'global_reachability_proven':False}
    return {'manifest_id':manifest.get('id'),'views':results,'coverage':'conditional domains supplied only; no exclusion of any global read','release_approved':False}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('archive',type=Path); p.add_argument('backup',type=Path)
    p.add_argument('output',type=Path); p.add_argument('--manifest',type=Path,action='append',default=[])
    p.add_argument('--catalog-evidence',type=Path,help='directory of five hash-pinned prior W2 CSVs'); a=p.parse_args()
    views,graphs=members(a.archive,a.backup); result,domains=report(views,graphs)
    if a.catalog_evidence: merge_catalog(result,domains,a.catalog_evidence)
    result['manifests']=[{'sha256':sha(f.read_bytes()),**audit_manifest(json.loads(f.read_text()),views,domains)} for f in a.manifest]
    with a.output.open('x') as f: json.dump(result,f,indent=2,sort_keys=True); f.write('\n')
    print('CODE_DATA_CROSSVIEW_PASS',[(k,v['instruction_boundaries'],len(v['movc_sites'])) for k,v in result['views'].items()])


if __name__=='__main__': main()
