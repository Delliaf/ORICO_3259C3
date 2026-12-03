#!/usr/bin/env python3
"""Offline W05 DIAG evidence constraints; Phase16 original-opcode VM only.
Selected constants transcribed from the pinned sanitized DIAG records; not
atomic hardware state, reset defaults, or an installed candidate execution.
"""
import argparse, collections, hashlib, itertools, json, pathlib, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
DIAG_REF='e7605462ce355e5038b5c2c521b64942fba7634e'
# 0.1.9 and 0.2.1 were separate sessions. Do not combine into a reset image.
OBS019={'34F8':'0e00000000000000','3488':'00'*15,'3FA9':'01000000','4C00':'00'*8,'4C6D':'0100001770','4B10':'03000002000000000000000000000000','3FE0':'4023','41F3':'1100410041004100'}
OBS021={'7CFF':'17','7058':'54','7059':'00','7026':'00','50E2':'00','714C':'00'}
EDITS=((0x20ad,'6008','8008'),(0x20b7,'e540','e543'),(0x6a99,'201a03','026b37'),(0x3e45,'5401','5400'))
def sha(b):return hashlib.sha256(b).hexdigest()
def expand(d):return {int(a,16)+i:v for a,s in d.items() for i,v in enumerate(bytes.fromhex(s))}
def main(baseline,phase16):
 assert sha(baseline.read_bytes())==ZIP and sha(phase16.read_bytes())==PHASE16
 with tempfile.TemporaryDirectory(prefix='w05-diag-') as td:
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
  counts=collections.Counter();observed=expand(OBS019);mmio=expand(OBS021)
  for c in code:
   p=bytearray(c)
   for a,old,new in EDITS:
    assert p[a:a+len(bytes.fromhex(old))]==bytes.fromhex(old);p[a:a+len(bytes.fromhex(new))]=bytes.fromhex(new)
   for rb in range(4):
    # Actual mode decode from sampled XDATA. UART call explicitly stubbed.
    v=VM(c,{0x34f8:observed[0x34f8]},{0xd0:rb*8,0x47:0});assert v.run(0xaea8,stub=(0xdcd9,))[0]=='ret' and v.get(0x47)==14
    counts['mode_decode_local']+=1
    # 7CFF was sampled in a later session: the override requires low2=2.
    # Use arbitrary 34A0/3450 alternatives; no combined hardware snapshot claim.
    for typ,n in itertools.product((0,3),(1,2)):
     v=VM(c,{0x7cff:mmio[0x7cff],0x34a0:typ,0x3450:n},{0xd0:rb*8,0x47:0})
     assert v.run(0xbc88,stub=(0xdcd9,))[0]=='ret' and v.get(0x47)==0 and v.reads==[0x7cff]
     counts['observed_link_override_not_taken']+=1
    # Direct entry to B1 body: mode and logical/physical index explicitly supplied.
    # Sampled RPM=0 in both entries and first TRIM byte=1. High response byte
    # seeded zero to reproduce the reported B1 value, not taken from a dump.
    for lun,swap in itertools.product(range(2),repeat=2):
     ctx=lun^swap; x={a:observed[a] for a in range(0x4c00,0x4c04)}
     x.update({a:observed[a] for a in range(0x3fa9,0x3fab)});x.update({0x3a04:0,0x3a05:0})
     result=[]
     for firmware in (c,p):
      v=VM(firmware,x,{0xd0:rb*8,0x47:14,0x40:lun,0x43:ctx});assert v.run(0x2096,stop=0x20fa)==('stop',0x20fa)
      assert v.x[0x3a03]==0x3c;result.append(v.x[0x3a04]*256+v.x[0x3a05]);assert all(0x3a03<=a<=0x3a05 for a,_ in v.writes)
     assert result==[1 if lun==0 else 0,0]
     counts['b1_pairs']+=1;counts['b1_stock_one_to_unknown']+=lun==0;counts['b1_candidate_unknown']+=1
    # Power current page prefix with observed flag, synthetic destination.
    # Do not infer the raw timer's unit; leave timer bytes unchanged.
    x={a:observed[a] for a in range(0x4c6d,0x4c72)};x.update({0x3525:0x3a,0x3526:0x20})
    for firmware,flag in ((c,1),(p,0)):
     v=VM(firmware,x,{0xd0:rb*8});assert v.run(0x3e41,stop=0x3e7b)==('stop',0x3e7b)
     assert v.x[0x3a23]==flag and all(v.x[a]==x[a] for a in range(0x4c6d,0x4c72))
     assert v.r(6)==0x4c and v.r(7)==0x6e and v.writes==[(0x3a23,flag)]
    counts['power_current_flag_pairs']+=1
    # Actual captured status header reproduced while stale sense fields persist.
    # Unreported sense bytes are not asserted; use only the selected fields.
    for ctx in (0,1,14):
     x={0x35d1:0,0x35d2:2,0x3488+ctx:0,0x4b20:0x70,0x4b22:5,0x4b27:10,0x4b2c:0x24,0x4b2d:0}
     v=VM(c,x,{0xd0:rb*8,0x40:ctx,0x42:0});assert v.run(0xa001)[0]=='ret'
     assert bytes(v.x[a] for a in range(0x4b10,0x4b20)).hex()==OBS019['4B10']
     assert all(v.x[a]==x[a] for a in x if a>=0x4b20);counts['stale_sense_header_cases']+=1
    # CFDA: two observed zero gates are not sufficient; 6387 was not sampled.
    for active in (0,1):
     v=VM(c,{0x7026:mmio[0x7026],0x714c:mmio[0x714c],0x6387:active},{0xd0:rb*8});assert v.run(0xcfda)[0]=='ret' and v.c==active
     assert v.reads==([0x7026,0x6387] if active else [0x7026,0x6387,0x714c]);counts['cfda_cases']+=1;counts['cfda_blocked_unknown_6387']+=active
    # B974 with observed 50E2=0: readiness and 78E0 are independent unknowns.
    for ready,active in itertools.product((0,1),repeat=2):
     v=VM(c,{0x50e5:ready,0x50e2:mmio[0x50e2],0x78e0:active},{0xd0:rb*8,0x5c:0xb9,0x5d:0x74},{0:1,2:0})
     assert v.run(0xb974)[0]=='ret'
     assert (v.get(0x5c),v.get(0x5d))==((0x55,0x1c) if ready else (0xb9,0x74))
     assert (0x50e2 in v.reads)==bool(ready) and 0x502f not in v.reads
     counts['b974_cases']+=1;counts['b974_observed_zero_returns']+=ready
  # Descriptor state is byte +0; DIAG periodic observation was byte +1.
  base=0x3fe3;stride=8;ptr=int(OBS019['3FE0'],16);assert (ptr-base)%stride==0
  assert (ptr-base)//stride==8 and (0x40e4-(base+1))//stride==32
  return {'diag_ref':DIAG_REF,'baseline_sha256':BASE,'phase16_sha256':PHASE16,'counts':dict(counts),'descriptor_pointer_candidate_index':8,'exception_status_byte_index':32,'exception_inside_first_32':False,'packed_candidate_replayed':False,'native_abi15_replayed':False,'hardware_validated':False,'new_firmware_edits':0}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=pathlib.Path);p.add_argument('phase16',type=pathlib.Path);a=p.parse_args();print(json.dumps(main(a.baseline,a.phase16),sort_keys=True,indent=2))
