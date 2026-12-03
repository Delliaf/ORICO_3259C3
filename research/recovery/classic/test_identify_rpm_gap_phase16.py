#!/usr/bin/env python3
"""Bounded original W2 staged IDENTIFY parser RPM provenance gap.
No physical IDENTIFY fetch, no packed firmware or new firmware candidate.
"""
import argparse, hashlib, itertools, json, pathlib, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
W01='e7605462ce355e5038b5c2c521b64942fba7634e'
def sha(b):return hashlib.sha256(b).hexdigest()
def main(baseline,phase16):
 assert sha(baseline.read_bytes())==ZIP and sha(phase16.read_bytes())==PHASE16
 with tempfile.TemporaryDirectory(prefix='w05-rpm-') as td:
  root=pathlib.Path(td)
  with zipfile.ZipFile(phase16) as z:
   for f in ('phase10/vm_w1.py','phase2/audit.py'):
    b=z.read(f)
    if f.endswith('vm_w1.py'):assert sha(b)==VM_SHA
    p=root/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
  sys.path[:0]=[str(root/'phase2'),str(root/'phase10')]
  from audit import load
  from vm_w1 import VM
  raw=load(baseline);assert sha(raw)==BASE and len(raw)==524288
  code=[raw[o:o+0xdf65] for o in (0x10000,0x30000)];assert code[0]==code[1]
  n=0;groups=0;trim_sets=0;reads=0;writes=0;legacy=0;extended=0
  for c in code:
   for rb,ctx,trim,cap in itertools.product(range(4),range(2),range(2),range(2)):
    # XDATA3600 staged ATA words; explicit synthetic fields. Real capacity
    # pattern from DIAG is used only as a byte fixture, not a hardware fetch.
    fields={0x3513:ctx,0x36af:0x40 if cap else 0,0x36ad:4,0x36b0:0,0x36b1:0,0x36d5:0x40,0x3752:trim}
    fields.update({0x36c8+i:b for i,b in enumerate(bytes.fromhex('b0bec0d10100'))})
    fields.update({0x3678+i:b for i,b in enumerate(bytes.fromhex('78563412'))})
    fields.update({0x4c00+i:0 for i in range(8)})
    ref=None
    for rpm in (0,1,5400,7200,0xffff):
     x=dict(fields);x[0x37b2]=rpm&255;x[0x37b3]=rpm>>8
     v=VM(c,x,{0xd0:rb*8,0x47:14});assert v.run(0x1992,stop=0x1baf)==('stop',0x1baf)
     assert v.x[0x3fa9+ctx]==trim and 0x3752 in v.reads
     assert not ({0x37b2,0x37b3}&set(v.reads))
     assert all(v.x[a]==x[a] for a in range(0x4c00,0x4c08)) and not any(0x4c00<=a<=0x4c07 for a,_ in v.writes)
     sig=(v.reads,v.writes,v.d,v.c,v.bits)
     if ref is None:ref=sig
     else:assert sig==ref
     n+=1;trim_sets+=trim;reads+=len(v.reads);writes+=len(v.writes);legacy+=not cap;extended+=cap
    groups+=1
  return {'baseline_sha256':BASE,'phase16_sha256':PHASE16,'w01_pin':W01,'cases':n,'five_word217_value_groups':groups,'legacy_capacity_cases':legacy,'extended_capacity_cases':extended,'trim_set_cases':trim_sets,'ordered_read_count':reads,'ordered_write_count':writes,'word217_reads':0,'rpm_cache_writes':0,'scope':'1992..1BAF only, before publish call','hardware_validated':False,'packed_candidate_replayed':False,'native_abi15_replayed':False}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=pathlib.Path);p.add_argument('phase16',type=pathlib.Path);a=p.parse_args();print(json.dumps(main(a.baseline,a.phase16),sort_keys=True,indent=2))
