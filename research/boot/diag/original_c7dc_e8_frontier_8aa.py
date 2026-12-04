"""Original W2 genuine C7DC->LCALL858E->DED7 then D713.

D713 JNB bit08 skips directly to its RET at D723 if clear, allowing
original callback IRAM68/69=BB21. If bit08 is set, strict native ABI15
stops before unmodeled SFR E8 at original PC D71E. D724 is a separate
function with its own callsites; do not conflate. Input IRAM/IE and
XDATA are explicit synthetic fixtures; no physical IRQ or status proof.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from original_858e_callers_8aa import SourceBus

SRC=0xc7dc;STOP=0xc7f3
def one(im,view,rb,status,mode,seed,branch,bit04,bit05,uartseed):
 assert branch in ('08','0b','both')
 code=im.code(view,2)
 assert code[SRC:SRC+9]==bytes.fromhex('90 7e 20 e0 70 12 12 85 8e')
 assert code[0xc7e5:0xc7ed]==bytes.fromhex('30 7d 02 80 10 12 d7 13')
 assert code[0xc7ed:0xc7f3]==bytes.fromhex('75 68 bb 75 69 21')
 assert code[0xd713:0xd718]==bytes.fromhex('30 08 0d a2 05')
 assert code[0xd724:0xd728]==bytes.fromhex('30 0b 0d a2')
 b=SourceBus(status,mode,0,0,0)
 with CpuSession(CodeMap.image_view(im,view,2),SRC,bus=b,ie_map=(),startup_latches='w2-reconnect') as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x2f]=seed;i[0x2e]=seed
  # Bit-addresses 0x08/0B are IRAM0x21[0]/[3]. Bits 04/05 IRAM0x20[4]/[5].
  i[0x21]=(i[0x21]&~0x09)|(1 if branch in ('08','both') else 0)|(8 if branch in ('0b','both') else 0)
  i[0x20]=(i[0x20]&~0x30)|(bit04<<4)|(bit05<<5)
  i[0x6e]=uartseed;i[0x6f]=uartseed^0xff
  r[1]=0x6f;r[0x50]=rb<<3;r[0x28]=0x84
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  visits=[];trap=None;trap_atomic=False;reached_stop=False
  for _ in range(95):
   if c.pc==STOP:
    reached_stop=True;break
   snap=c.snapshot();op=b.step(c)
   if op['reason']=='unmodeled-sfr':
    trap=op
    trap_atomic=(c.snapshot()==snap)
    break
   assert op['reason']=='ok',('unexpected original native refusal',op,branch,view,rb)
   visits.append(op['pc'])
  else:raise AssertionError(('bounded C7DC path not complete or trap',hex(c.pc),branch))
  # D713 and D724 are TWO DISTINCT stock routines. D713 JNB bit08
  # jumps directly to RET at D723 if clear; it NEVER falls through to D724.
  active='08' if branch in ('08','both') else 'skip08'
  assert all(pc in visits for pc in (0xc7dc,0xc7e2,0x858e,0x8593,0xded7,0xc7e5,0xc7ea,0xd713))
  assert 0xd724 not in visits
  assert not(c.state()['iram'][0x2f]&0x30) and not(c.state()['iram'][0x2e]&0x20)
  assert b.values[0x7cfc]==(1 if mode=='ordinary' else status&~1)
  iram=c.state()['iram'];sfr=c.state()['sfr']
  if active=='08':
   assert trap and (trap['pc'],trap['address'],trap['write'])==(0xd71e,0xe8,True),trap
   assert trap_atomic and c.pc==0xd71e and not reached_stop
   assert not any(pc in visits for pc in (0xc7ed,0xc7f0,0xc7f3))
   assert iram[0x68:0x6a]!=bytes((0xbb,0x21))
   assert sfr[1]==0x71 and sfr[0x68]==0 # unknown E8 NOT written
   assert iram[0x21]&1==1
   assert (sfr[0x28]&1)==bit05 and bool(sfr[0x28]&0x80)==bool(bit04)
  else:
   assert trap is None and reached_stop and c.pc==STOP and not trap_atomic
   assert 0xd723 in visits and 0xc7ed in visits and 0xc7f0 in visits
   assert iram[0x68:0x6a]==bytes((0xbb,0x21))
   assert sfr[1]==0x6f and sfr[0x28]==0x84 and sfr[0x68]==0
   assert iram[0x21]&1==0 and iram[0x21]&8==8
  if '--wrong-branch-priority-oracle' in sys.argv[2:] and branch=='both':
   assert 0xd724 in visits,'wrong original D713 bit0B overrides bit08'
  if '--wrong-frontier-oracle' in sys.argv[2:] and active=='08':
   assert reached_stop,'wrong original D713 with bit08 can complete without modeling E8'
  if '--wrong-bit0b-oracle' in sys.argv[2:] and active=='skip08':
   assert 0xd724 in visits,'wrong D713 falls through into separate D724 entry'
  if '--wrong-SFR-effect-oracle' in sys.argv[2:] and active=='08':
   assert sfr[0x68]==uartseed,'wrong E8 SFR write happens despite refusal'
  return dict(view=view,register_bank=rb,x7cfc_input=f'{status:02x}',mode=mode,
    software_seed=f'{seed:02x}',IRAMbit08_0b=branch,
    IRAMbit04=bit04,IRAMbit05=bit05,IRAM6E_input=f'{uartseed:02x}',
    original_native_steps=len(visits),original_callback68_69_written=(active=='skip08'),
    original_D713_path=active,strict_native_SFR_E8_trap=(active=='08'),
    trap_atomic=trap_atomic,original_IE_after=f'{sfr[0x28]:02x}',
    original_E8_unmodified=f'{sfr[0x68]:02x}',
    final_PC=f'{c.pc:04x}',no_physical_hardware_proof=True)

def compare(im):
 rows=[one(im,view,rb,status,mode,seed,branch,bit04,bit05,uart) for
  view,rb,status,mode,seed,branch,bit04,bit05,uart in
  itertools.product((0,1),range(4),(0,1,2,3),('ordinary','W1C'),(0,0x30),
    ('08','0b','both'),(0,1),(0,1),(0,0x5a))]
 assert len(rows)==3072
 assert rows[:1536]==[{**r,'view':0} for r in rows[1536:]]
 assert sum(r['original_D713_path']=='08' for r in rows)==2048
 assert sum(r['original_D713_path']=='skip08' for r in rows)==1024
 assert sum(r['strict_native_SFR_E8_trap'] for r in rows)==2048
 assert sum(r['original_callback68_69_written'] for r in rows)==1024
 assert all(r['trap_atomic'] for r in rows if r['strict_native_SFR_E8_trap'])
 return dict(baseline=BASELINE,cases=len(rows),
    original_native_steps=sum(r['original_native_steps'] for r in rows),
    genuine_C7DC_858E_DED7_D713_reached=len(rows),
    strict_original_SFR_E8_blocked_before_callback=2048,
    original_D713_bit08_clear_returns_and_selects_BB21=1024,
    original_D713_bit08_set_frontier_PC='d71e',
    separate_original_function_D724_not_executed=True,
    rows=rows,hardware_validated=False,
    scope='original C7DC direct source C7E2 LCALL858E->DED7 then D713; bit08 set hits strict original SFR E8 at D71E before callback; bit08 clear jumps directly D723 RET then callback IRAM68/69=BB21. D724 is distinct independent function. All IRAM/IE input seeded, no physical peripheral/IRQ qualified.')

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-branch-priority-oracle',action='store_true')
 p.add_argument('--wrong-frontier-oracle',action='store_true')
 p.add_argument('--wrong-SFR-effect-oracle',action='store_true')
 p.add_argument('--wrong-bit0b-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
