"""Original immutable W2 two *distinct* D724 LCALL callers and SFR E8 frontier.

D713 and D724 are separate functions. D724 bit0B=0 native RET is
bounded, bit0B=1 reaches strict unmodeled-sfr E8 PC D72F; CPU state
unchanged on fault. Explicit IRAM/IE start, NOT hardware characterization.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

CALLERS=(0x677f,0x6801)
def one(im,view,rb,call,bit0b,bit09,bit0a,source):
 code=im.code(view,2)
 assert code[call:call+3]==bytes.fromhex('12 d7 24')
 assert code[0xd724:0xd729]==bytes.fromhex('30 0b 0d a2 0a')
 assert code[0xd72f:0xd735]==bytes.fromhex('85 6f e8 c2 0b 22')
 with CpuSession(CodeMap.image_view(im,view,2),call,ie_map=(),startup_latches='w2-reconnect') as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x21]=(i[0x21]&~0x0e)|(bit0b<<3)|(bit09<<1)|(bit0a<<2)
  i[0x6f]=source
  r[1]=0x6f;r[0x50]=rb<<3;r[0x28]=0x84
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  visits=[];fault=None;atomic=False;completed=False
  for _ in range(24):
   if c.pc==call+3:
    completed=True;break
   before=c.snapshot();op=c.step()
   if op['reason']=='unmodeled-sfr':
    fault=op;atomic=c.snapshot()==before;break
   assert op['reason']=='ok',('unexpected original native trap',op)
   visits.append(op['pc'])
  else:raise AssertionError(('D724 call bounded completion',hex(c.pc),call,bit0b))
  st=c.state();r=st['sfr'];i=st['iram']
  assert visits[:2]==[call,0xd724]
  assert not any(x in visits for x in (0xd713,0xd71e))
  if bit0b:
   assert not completed and fault and atomic
   assert (fault['pc'],fault['address'],fault['write'])==(0xd72f,0xe8,True)
   assert c.pc==0xd72f and r[1]==0x71 and i[0x21]&8
   assert r[0x28]==(0x04|bit0a|(bit09<<7))
   assert r[0x68]==0
   assert 0xd732 not in visits
  else:
   assert completed and fault is None
   assert c.pc==call+3 and r[1]==0x6f and r[0x28]==0x84
   assert i[0x21]&8==0 and 0xd72f not in visits
  if '--wrong-D724-is-D713-oracle' in sys.argv[2:] and bit0b:
   assert 0xd71e in visits,'wrong D724 trap occurs in D713'
  if '--wrong-no-branch-oracle' in sys.argv[2:] and bit0b==0:
   assert fault is not None,'wrong bit0B=0 reaches E8'
  if '--wrong-trap-side-effect-oracle' in sys.argv[2:] and bit0b:
   assert r[0x68]==source,'wrong E8 SFR effect occurs despite strict trap'
  return dict(view=view,register_bank=rb,original_direct_LCALL_PC=f'{call:04x}',
   bit0b=bit0b,bit09=bit09,bit0a=bit0a,IRAM6F=f'{source:02x}',
   native_steps_before_stop=len(visits),native_return_to_caller=completed,
   strict_original_E8_unknown_frontier=bool(fault),blocked_PC=f'{c.pc:04x}',
   unmodeled_SFR_E8_no_side_effect=bool(fault and atomic),
   original_IE_at_stop=f'{r[0x28]:02x}',hardware_validated=False)
def compare(im):
 rows=[one(im,v,rb,call,bit0b,bit09,bit0a,src) for v,rb,call,bit0b,bit09,bit0a,src in
      itertools.product((0,1),range(4),CALLERS,(0,1),(0,1),(0,1),(0,0x5a))]
 assert len(rows)==256
 assert rows[:128]==[{**r,'view':0} for r in rows[128:]]
 assert sum(x['native_return_to_caller'] for x in rows)==128
 assert sum(x['strict_original_E8_unknown_frontier'] for x in rows)==128
 assert all(x['unmodeled_SFR_E8_no_side_effect'] for x in rows if x['bit0b'])
 return dict(baseline=BASELINE,cases=len(rows),
    original_direct_D724_callers=[f'{p:04x}' for p in CALLERS],
    native_original_steps=sum(x['native_steps_before_stop'] for x in rows),
    bounded_native_original_returns=128,
    atomic_unknown_SFR_E8_at_D72F=128,
    distinct_from_original_D713=True,
    rows=rows,hardware_validated=False,
    scope='original direct W2 native D724 LCALL from two original callers; bit0B=0 bounded return, bit0B=1 strict no-side-effect unmapped E8 D72F; synthetic IRAM/SFR, no hardware')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-D724-is-D713-oracle',action='store_true')
 p.add_argument('--wrong-no-branch-oracle',action='store_true')
 p.add_argument('--wrong-trap-side-effect-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
