"""DIAG8ac original stock W2 gated SFR E8 pre-read interposition.

Use real original LCALL gate from each of 15 literal callsites. Stop BEFORE
unknown E8 read on first fresh gate. Explicitly substitute PC with another
real original LCALL site IN THE SAME native CPU while preserving IRAM/SFR/stack
exactly. Test same latch and independent other latch. No actual nested
firmware caller, hardware IRQ, physical E8 read/write or synthetic SFR model.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from original_e8_save_gates_8ab import CALLS

SITES=tuple((target,site) for target,loc in CALLS.items() for site in loc)
assert len(SITES)==15
def mask_bit(bit):
 return (0x20+(bit>>3),1<<(bit&7))
def is_set(iram,bit):
 a,m=mask_bit(bit);return bool(iram[a]&m)
def expected_flag_pair(iram,root,IE):
 if root==0xd49f:
  return is_set(iram,5)==bool(IE&1) and is_set(iram,4)==bool(IE&0x80)
 return is_set(iram,0x0a)==bool(IE&1) and is_set(iram,0x09)==bool(IE&0x80)
def one(im,v,first,second,rb,IE,other_latched):
 first_target,first_site=first;second_target,second_site=second
 same=(first_target==second_target)
 first_bit=8 if first_target==0xd49f else 11
 second_bit=8 if second_target==0xd49f else 11
 first_front=0xd4ac if first_target==0xd49f else 0xd4c0
 second_front=0xd4ac if second_target==0xd49f else 0xd4c0
 code=im.code(v,2)
 assert code[first_site:first_site+3]==bytes((0x12,first_target>>8,first_target&255))
 assert code[second_site:second_site+3]==bytes((0x12,second_target>>8,second_target&255))
 with CpuSession(CodeMap.image_view(im,v,2),first_site,ie_map=()) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x21]&=~0x09
  if not same and other_latched:i[0x21]|=1<<(second_bit-8)
  i[0x20]=0x30;i[0x21]|=0x06
  i[0x6e]=0xa6;i[0x6f]=0xb7
  r[1]=0x6f;r[0x28]=IE;r[0x50]=rb<<3
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  before=c.state();first_steps=[]
  for _ in range(10):
   if c.pc==first_front:break
   op=c.step();assert op['reason']=='ok',(op,first_site,first_target)
   first_steps.append(op['pc'])
  else:raise AssertionError(('first E8 frontier not reached',hex(c.pc)))
  assert len(first_steps)==7 and first_steps[0]==first_site and first_steps[1]==first_target
  assert c.pc==first_front and c.state()['sfr'][1]==0x71
  a=c.state();assert a['iram'][0x6e:0x70]==bytes((0xa6,0xb7))
  assert is_set(a['iram'],first_bit) and expected_flag_pair(a['iram'],first_target,IE)
  assert a['iram'][0x70:0x72]==bytes(((first_site+3)&255,(first_site+3)>>8))
  orig_frame=a['iram'][0x70:0x72]
  # CRITICAL: this is a SYNTHETIC interposition. It does NOT claim that
  # actual hardware/ISR calls a second gate before original SFR E8 read.
  snap=c.snapshot();c.restore(replace(snap,pc=second_site))
  expected_return=(same or other_latched)
  steps=[];second_blocked=False
  for _ in range(10):
   if expected_return and c.pc==second_site+3:break
   if not expected_return and c.pc==second_front:
    second_blocked=True;break
   op=c.step();assert op['reason']=='ok',(op,second_site,second_target,other_latched)
   steps.append(op['pc'])
  else:raise AssertionError(('second nested gate unexpected',hex(c.pc),expected_return))
  assert len(steps)==(3 if expected_return else 7)
  assert steps[:2]==[second_site,second_target]
  out=c.state()
  assert c.pc==(second_site+3 if expected_return else second_front)
  assert out['iram'][0x70:0x72]==orig_frame
  assert out['iram'][0x6e:0x70]==before['iram'][0x6e:0x70]
  assert out['sfr'][0x28]==IE and out['sfr'][0x68]==before['sfr'][0x68]
  assert out['sfr'][1]==(0x71 if expected_return else 0x73)
  assert is_set(out['iram'],first_bit) and expected_flag_pair(out['iram'],first_target,IE)
  assert is_set(out['iram'],second_bit)==(expected_return or second_blocked)
  if not expected_return:
   assert second_blocked and expected_flag_pair(out['iram'],second_target,IE)
   assert out['iram'][0x72:0x74]==bytes(((second_site+3)&255,(second_site+3)>>8))
  if '--wrong-reentry-reads-E8-oracle' in sys.argv[2:] and same:
   assert second_blocked,'wrong same latched gate reads E8 a second time'
  if '--wrong-shared-latch-oracle' in sys.argv[2:] and not same and not other_latched:
   assert expected_return,'wrong first channel latch also protects second channel'
  if '--wrong-frame-oracle' in sys.argv[2:] and not same and not other_latched:
   assert out['sfr'][1]==0x71,'wrong unknown second caller has no native nested frame'
  return dict(view=v,first=f'{first_site:04x}',first_function=f'{first_target:04x}',
   second=f'{second_site:04x}',second_function=f'{second_target:04x}',rb=rb,IE=f'{IE:02x}',
   other_latched=bool(other_latched),second_same_channel=same,
   first_real_native_steps=len(first_steps),second_real_native_steps=len(steps),
   first_pre_E8_read_boundary=f'{first_front:04x}',
   second_native_latched_RET=expected_return,second_fresh_pre_E8_read_boundary=second_blocked,
   original_first_frame_unchanged=True,original_E8_never_executed=True,
   artificial_PC_interposition=True,physical_irq_or_E8_validated=False)
def compare(im):
 rows=[one(im,v,first,second,rb,IE,l) for v,first,second,rb,IE,l in
    itertools.product((0,1),SITES,SITES,range(4),(0,1,0x80,0x81),(0,1))]
 assert len(rows)==14400
 half=len(rows)//2
 assert rows[:half]==[{**r,'view':0} for r in rows[half:]]
 nret=sum(r['second_native_latched_RET'] for r in rows)
 nblocked=sum(r['second_fresh_pre_E8_read_boundary'] for r in rows)
 assert nret==10816 and nblocked==3584,(nret,nblocked)
 assert sum(r['second_same_channel'] for r in rows)==7232
 assert all(r['original_first_frame_unchanged'] and r['original_E8_never_executed'] for r in rows)
 return dict(baseline=BASELINE,cases=len(rows),
    original_first_native_steps=sum(r['first_real_native_steps'] for r in rows),
    original_second_native_steps=sum(r['second_real_native_steps'] for r in rows),
    second_original_latched_RET=nret,
    second_original_independent_fresh_frontier=nblocked,
    same_channel_cases=sum(r['second_same_channel'] for r in rows),
    synthetic_PC_interposition_cases=len(rows),
    rows=rows,hardware_validated=False,
    scope='two original literal LCALL gates in SAME native original CPU with explicit artificial PC interposition at first original pre-SFR-E8 boundary. This does NOT establish original reachability/reentrance, IRQ path, E8 value/read or physical safety')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-reentry-reads-E8-oracle',action='store_true')
 p.add_argument('--wrong-shared-latch-oracle',action='store_true')
 p.add_argument('--wrong-frame-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
