#!/usr/bin/env python3
"""Build/check the private finite constant-return consumer replay evidence."""
import argparse,csv,hashlib,json,os
from pathlib import Path
from collections import Counter
def need(b,s):
    if not b:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
PINS={'w1b0':('1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac',9),'w2':('2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54',4)}
NATIVE={'cpu.c':'9d415598e8aec1af21f6a8b890dcf1ed4c6e3820','cpu.h':'b6ef4ddde296a36a0ecaf445ec343754b61c198b','w1_cpu.h':'6531553378c6b952ba20e4a86b016140fcd49eb8'}
def prepare(root,out):
    need(blob((root/'caller-abi-evidence/summary.json').read_bytes())=='50e4b1cd1009f4c4cb27bfc05665fefdcc8a3bba','evidence summary identity')
    out.mkdir(mode=0o700,exist_ok=False);native=out/'native';native.mkdir()
    bundle=json.loads((root/'caller-native-bundle.json').read_text());need(set(bundle)==set(NATIVE),'native bundle')
    for n,h in NATIVE.items():
        b=bundle[n]['source'].encode();need(bundle[n]['blob']==h and blob(b)==h,'native pin '+n);(native/n).write_bytes(b)
    for v,(digest,count) in PINS.items():
        code=(root/'original-plan'/v/'code.bin').read_bytes();need(sha(code)==digest,'CODE identity')
        rows=[r for r in csv.DictReader((root/'caller-abi-evidence'/(v+'.tsv')).open(),delimiter='\t') if r['candidate_only']==r['constant']=='1']
        need(len(rows)==count,'constant site inventory')
        plan=[f'H\t{v}\t{digest}\t{count}']
        for r in rows:plan.append('\t'.join([str(int(r[k],16)) for k in ('call','target','continuation')]+[r['observed_operand'],r['constant_value']]))
        p=out/(v+'.tsv');p.write_text('\n'.join(plan)+'\n');print(v,'plan_sha256',sha(p.read_bytes()))
def compare(out):
    result={}
    for v,(_,count) in PINS.items():
        def read(n):
            return list(csv.DictReader((out/(v+n)).open(),delimiter='\t'))
        g=read('-ghidra.tsv');n=read('-native.tsv');total=count*4*(2 if v=='w2' else 1)*4*2
        need(len(g)==len(n)==total,'case count')
        passed=Counter();excluded=Counter();steps=0
        for a,b in zip(g,n):
            key=('call','bank','dps','seed','carry');need(all(a[k]==b[k] for k in key) and a['status']=='pass','case key')
            if b['status']=='strict_sfr_excluded':excluded[b['call']]+=1;continue
            need(b['status']=='pass' and a==b,'cross-engine mismatch')
            passed[b['call']]+=1;steps+=int(b['steps'])
        result[v]={'sites':count,'ghidra_pass':total,'native_pass':sum(passed.values()),'native_excluded':sum(excluded.values()),'native_completed_sites':len(passed),'exact_cross_engine_rows':sum(passed.values()),'exact_cross_engine_steps':steps,'plan_sha256':sha((out/(v+'.tsv')).read_bytes()),'ghidra_sha256':sha((out/(v+'-ghidra.tsv')).read_bytes()),'native_sha256':sha((out/(v+'-native.tsv')).read_bytes())}
    (out/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('mode',choices=('prepare','compare'));a.add_argument('root',type=Path);a.add_argument('out',type=Path);o=a.parse_args()
    need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private inputs forbidden in Actions');os.umask(0o077)
    if o.mode=='prepare':prepare(o.root,o.out)
    else:compare(o.out)
if __name__=='__main__':main()
