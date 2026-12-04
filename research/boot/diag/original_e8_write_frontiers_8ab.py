"""DIAG.8ab original W2 SFR E8 complete pinned *exact literal* inventory and
strict native writes at 25 actual DC55 callsites and 3 other direct roots.

In flat ABI15 hardware SFR E8 is intentionally unknown. Atomic no-side-
effect SFR E8 traps are expected, NOT attempts to execute through unknown
controller behavior. A963 original IE clearing before A968 is retired.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

CALLERS=(0x3cdc,0x45d6,0x4623,0x56c3,0x61df,0x687e,0x6f22,0x6f81,0x76b5,0x76ee,0x7feb,0x8366,0x8d31,0x9d11,0x9fca,0xa282,0xab9f,0xb0c8,0xb329,0xc63d,0xd4af,0xd4c3,0xd6ac,0xd863,0xdf21)
READS={0xd4ac:0x6e,0xd4c0:0x6f}
WRITES_DIRECT={0xd71e:0x6e,0xd72f:0x6f}
WRITES_IMMEDIATE={0x0031:0x03,0xa968:0x02,0xd4df:0x02,0xdc55:0x02}

def all_at(code,needle):
 out=[];p=0
 while True:
  p=code.find(needle,p)
  if p<0:return tuple(out)
  out.append(p);p+=1

def inventory(im):
 a=im.code(0,2);b=im.code(1,2);assert a==b
 assert all_at(a,bytes.fromhex('75 e8'))==tuple(WRITES_IMMEDIATE)
 assert all_at(a,bytes.fromhex('85 e8'))==tuple(READS)
 assert all_at(a,bytes.fromhex('85 6e e8'))==(0xd71e,)
 assert all_at(a,bytes.fromhex('85 6f e8'))==(0xd72f,)
 assert all(a[p:p+3]==bytes((0x75,0xe8,v)) for p,v in WRITES_IMMEDIATE.items())
 assert all(a[p:p+3]==bytes((0x85,0xe8,v)) for p,v in READS.items())
 assert all(a[p:p+3]==bytes((0x85,v,0xe8)) for p,v in WRITES_DIRECT.items())
 assert all_at(a,bytes.fromhex('12 dc 55'))==CALLERS
 assert a[0xa963:0xa96b]==bytes.fromhex('e4 f5 a8 c2 af 75 e8 02')
 assert a[0xdc55:0xdc5e]==bytes.fromhex('75 e8 02 00 c2 a8 00 c2 af')
 return dict(
  direct_read_stored_to_iram={f'{p:04x}':f'{r:02x}' for p,r in READS.items()},
  direct_write_from_iram={f'{p:04x}':f'{r:02x}' for p,r in WRITES_DIRECT.items()},
  literal_write_immediate={f'{p:04x}':f'{v:02x}' for p,v in WRITES_IMMEDIATE.items()},
  direct_LCALL_DC55=[f'{p:04x}' for p in CALLERS],
  literal_instruction_scope='exact opcode byte-pattern scan including anchor checks; not decoded alias-complete dynamic SFR register references')
def one(im,view,rb,source,IE,seed):
 code=im.code(view,2)
 if source in CALLERS:
  entry=source;expected=0xdc55;value=2
  assert code[source:source+3]==bytes.fromhex('12 dc 55')
 elif source==0xa963:
  entry=source;expected=0xa968;value=2
 elif source in (0x0031,0xd4df,0xdc55):
  entry=source;expected=source;value=3 if source==0x0031 else 2
 else:raise AssertionError(('unpermitted original source',source))
 assert code[expected:expected+3]==bytes((0x75,0xe8,value))
 with CpuSession(CodeMap.image_view(im,view,2),entry,ie_map=()) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x21]=seed
  r[1]=0x6f;r[0x28]=IE;r[0x50]=rb<<3
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  visits=[];fault=None;atomic=False
  for _ in range(7):
   before=c.snapshot();op=c.step()
   if op['reason']=='unmodeled-sfr':
    fault=op;atomic=c.snapshot()==before;break
   assert op['reason']=='ok',('unexpected original SFR op',source,op)
   visits.append(op['pc'])
  else:raise AssertionError(('E8 missing strict frontier',source,hex(c.pc)))
  assert (fault['reason'],fault['pc'],fault['address'],fault['write'])==('unmodeled-sfr',expected,0xe8,True),fault
  assert atomic and c.pc==expected
  assert c.state()['sfr'][0x68]==0
  assert c.state()['sfr'][1]==(0x71 if source in CALLERS else 0x6f)
  assert len(visits)==(1 if source in CALLERS else 3 if source==0xa963 else 0),visits
  if source==0xa963:
   assert visits==[0xa963,0xa964,0xa966],visits
   assert c.state()['sfr'][0x28]==0
  else:assert c.state()['sfr'][0x28]==IE
  if '--wrong-E8-write-completes-oracle' in sys.argv[2:]:
   assert c.pc==expected+3,'unknown E8 instruction was not retired'
  if '--wrong-boot-IE-oracle' in sys.argv[2:] and source==0xa963:
   assert c.state()['sfr'][0x28]==IE,'wrong original A963 preserves IE before hardware E8'
  if '--wrong-DC55-source-oracle' in sys.argv[2:] and source in CALLERS:
   assert c.pc==source+3,'wrong original DC55 nested call returned'
  if '--wrong-immediate-value-oracle' in sys.argv[2:] and source==0x0031:
   assert value==2,'wrong original 0031 E8 literal 02 not 03'
  return dict(view=view,rb=rb,source=f'{source:04x}',original_E8_write_pc=f'{expected:04x}',
   original_requested_E8_literal=f'{value:02x}',seeded_IE=f'{IE:02x}',IRAM21_seed=f'{seed:02x}',
   original_native_steps=len(visits),atomic_unknown_SFR_E8_write=True,
   IE_at_frontier=f'{c.state()["sfr"][0x28]:02x}',
   original_callback_returned=False,hardware_validated=False)
def compare(im):
 inv=inventory(im)
 sources=(*CALLERS,0xa963,0x0031,0xd4df,0xdc55)
 rows=[one(im,v,rb,source,IE,seed) for v,rb,source,IE,seed in
   itertools.product((0,1),range(4),sources,(0,1,0x80,0x81),(0,0x0f))]
 assert len(rows)==len(sources)*2*4*4*2
 half=len(rows)//2
 assert rows[:half]==[{**r,'view':0} for r in rows[half:]]
 assert sum(r['atomic_unknown_SFR_E8_write'] for r in rows)==len(rows)
 return dict(baseline=BASELINE,cases=len(rows),
    exact_original_SFR_E8_literal_inventory=inv,
    total_original_native_steps_before_trap=sum(r['original_native_steps'] for r in rows),
    distinct_test_roots=len(sources),
    original_atomic_strict_E8_write_barriers=len(rows),
    original_0031_literal_is_03=True,original_DC55_literal_is_02=True,
    rows=rows,hardware_validated=False,
    scope='original direct W2 LCALL DC55 and standalone immediate write E8 from source A963,0031,D4DF,DC55, exact literal inventory; all strict unknown hardware E8 stops with no side effect')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-E8-write-completes-oracle',action='store_true')
 p.add_argument('--wrong-boot-IE-oracle',action='store_true')
 p.add_argument('--wrong-DC55-source-oracle',action='store_true')
 p.add_argument('--wrong-immediate-value-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
