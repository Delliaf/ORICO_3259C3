"""Original unchanged W2 REAL caller PC4B91/C7DC→LCALL858E→software
MOVX x7CFC=01 → explicit synthetic IRQ at original PC8594 →
original ISR auxiliary flag triplet → RETI → original LCALL DED7 clears
flag triplet → original source RET → real original caller continuation.

Single CPU throughout. Caller start PC is manually selected; IRQ request,
IE-bit2/IRQ43 binding, physical MMIO semantics and IRAM guard seeds are
hypothetical. No natural reset / real device event or physical operation.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.bus import Bus,Region,BusFault
from original_858e_callers_8aa import ALLOWED as CALLER_SITES
from original_irq_event_8w import SITES as ISR_SITES

ALLOWED=CALLER_SITES|ISR_SITES|{(0x8784,'r',0x7cfc),(0x878a,'w',0x7cfc)}
REG=(0x7cfc,0x3450,0x3487,0x3417,0x7e20,0x7ce0,0x7cd0,0x7cd4,0x35b2,0x35b3,0x35b8,0x35bc)
class CoupledBus(Bus):
 def __init__(self,status,mode,x3450,x3417):
  assert mode in ('ordinary','W1C')
  data={0x7cfc:status,0x3450:x3450,0x3487:0xb6,0x3417:x3417,
        0x7e20:0,0x7ce0:0,0x7cd0:0,0x7cd4:0,
        0x35b2:0,0x35b3:0,0x35b8:0xb6,0x35bc:0xb7}
  assert set(data)==set(REG)
  super().__init__(tuple(Region(a,a,'explicit synthetic native original W2 xdata source and IRQ peripherals',reset=data[a]) for a in sorted(data)))
  self.mode=mode;self.pc=None;self.sites=[];self.x7cfcwrites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in ALLOWED:raise BusFault(f'unknown read {site}')
  self.sites.append(site)
  return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in ALLOWED:raise BusFault(f'unknown write {site}')
  self.sites.append((self.pc,'w',a,v))
  if a==0x7cfc:
   prev=self.values[a]
   super().write(a,v)
   if self.mode=='W1C':self.values[a]=prev & (0xff^v)
   self.x7cfcwrites.append((self.pc,prev,v,self.values[a]))
   return
  return super().write(a,v)
 def step(self,c):
  assert self.pc is None;self.pc=c.pc
  try:return c.step()
  finally:self.pc=None

def one(im,view,rb,caller,status,mode,seed,reg34,reg47,precondition):
 assert caller in ('4b91','c7dc')
 b=CoupledBus(status,mode,precondition,0)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 entry=int(caller,16);stop=0x4bb4 if caller=='4b91' else 0xc7ea
 code=im.code(view,2)
 assert code[0x4baf:0x4bb2]==code[0xc7e2:0xc7e5]==bytes.fromhex('12 85 8e')
 assert code[0x858e:0x8597]==bytes.fromhex('90 7c fc 74 01 f0 12 de d7')
 assert code[0xded7:0xdede]==bytes.fromhex('c2 7c c2 7d c2 75 22')
 assert code[0x8795:0x879b]==bytes.fromhex('c2 7d d2 7c d2 75')
 with CpuSession(CodeMap.image_view(im,view,2),entry,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x2f]=seed;i[0x2e]=seed;i[0x34]=reg34;i[0x47]=reg47
  r[1]=0x6f;r[0x28]=0x84;r[0x50]=rb<<3
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  visits=[];requested=False;returned=False;preclear=None;isr_change=None
  for _ in range(130):
   if c.pc==stop and returned:break
   if c.pc==0x8594 and not requested:
    assert b.x7cfcwrites and b.x7cfcwrites[0][0]==0x8593
    assert b.values[0x7cfc] == (1 if mode=='ordinary' else status&0xfe)
    irq.request('synthetic-vector43')
    requested=True
    snapshot=c.state()
    assert c.pc==0x8594
    first=b.step(c)
    assert first['reason']=='ok' and first['event']=='irq-entry' and c.pc==0x43
    assert c.state()['sfr'][1]==snapshot['sfr'][1]+2
   if c.pc==0xded7 and preclear is None:
    assert returned and requested
    preclear=(c.state()['iram'][0x2f],c.state()['iram'][0x2e])
   op=b.step(c)
   assert op['reason']=='ok',('original strict refusal',op,caller,mode,status,hex(c.pc))
   visits.append(op['pc'])
   if op.get('event')=='irq-return':
    assert op['pc']==0x87a3 and c.pc==0x8594 and not irq.active
    returned=True
    isr_change=(c.state()['iram'][0x2f],c.state()['iram'][0x2e])
  else:raise AssertionError(('native root did not return',hex(c.pc),caller,mode,status))
  assert requested and returned and isr_change==preclear
  assert c.pc==stop and c.state()['sfr'][1]==0x6f
  assert 0x858e in visits and 0x8593 in visits and 0x8721 in visits and 0x87a3 in visits
  assert 0x8594 in visits and 0xded7 in visits and 0xdedd in visits and 0x8617 in visits
  assert (0x4baf in visits)==(caller=='4b91')
  assert (0xc7e2 in visits)==(caller=='c7dc')
  conditional=(mode=='ordinary' and reg34==3 and reg47==14)
  assert (0x8795 in visits)==conditional
  if conditional:
   expected_preclear=(seed&~0x20)|0x10, seed|0x20
  else:expected_preclear=(seed,seed)
  assert preclear==expected_preclear,(preclear,expected_preclear,caller,status,mode)
  assert c.state()['iram'][0x2f]&0x30==0 and c.state()['iram'][0x2e]&0x20==0
  if '--wrong-persist-flags-oracle' in sys.argv[2:] and conditional:
   assert c.state()['iram'][0x2f]&0x10, 'wrong ISR flag survives original later DED7'
  if '--wrong-W1C-source-oracle' in sys.argv[2:] and mode=='W1C':
   assert 0x8795 in visits,'wrong original software source always causes ISR triplet under W1C'
  expected_source=1 if mode=='ordinary' else status&0xfe
  assert b.values[0x7cfc]==expected_source
  assert [x[0] for x in b.x7cfcwrites]==([0x8593,0x878a] if mode=='ordinary' else [0x8593])
  assert c.state()['sfr'][0x28]==0x84
  if caller=='4b91':
   assert b.values[0x3487]==max(precondition-1,0)
   assert b.values[0x3417]==(8 if precondition==0 else 0)
  return dict(view=view,rb=rb,caller=caller,x7cfc_initial=f'{status:02x}',mode=mode,
    guard_IRAM34=reg34,guard_IRAM47=reg47,software_seed=f'{seed:02x}',
    x3450=precondition if caller=='4b91' else 0,
    original_source_858e_executed=True,explicit_IRQ_at_original_8594=True,
    original_ISR_flag_triplet_mutation=conditional,
    original_DED7_undoes_ISR_flag_triplet=conditional,
    software_flags_after_ISR=[f'{x:02x}' for x in preclear],
    after_original_DED7=[f'{c.state()["iram"][0x2f]:02x}',f'{c.state()["iram"][0x2e]:02x}'],
    original_native_instructions=len(visits)+1,
    final_x7cfc=f'{b.values[0x7cfc]:02x}',final_PC=f'{c.pc:04x}',original_native_IRQ_RETI=True)

def compare(im):
 rows=[one(im,view,rb,caller,status,mode,seed,r34,r47,pre) for view,rb,caller,status,mode,seed,r34,r47,pre in
    itertools.product((0,1),range(4),('4b91','c7dc'),(0,1,2,3),('ordinary','W1C'),(0,0x30),(0,3),(0,14),(0,2))]
 assert len(rows)==2048
 assert rows[:1024]==[{**r,'view':0} for r in rows[1024:]]
 event=sum(r['original_ISR_flag_triplet_mutation'] for r in rows)
 assert event==256
 assert sum(r['original_DED7_undoes_ISR_flag_triplet'] for r in rows)==event
 return dict(baseline=BASELINE,cases=len(rows),
    genuine_original_caller_and_subroutine_with_IRQ=len(rows),
    native_IRQ_RETI_completed=len(rows),
    original_ISR_software_flag_triplet_mutations=event,
    original_DED7_cleared_triplet_after_ISR=event,
    original_native_instruction_steps=sum(r['original_native_instructions'] for r in rows),
    rows=rows,hardware_validated=False,
    scope='true original PC4B91/C7DC caller through native LCALL858E->PC8593 source, explicit synthetically requested vector43 IRQ at original8594 before DED7, then ISR RETI and real original DED7 plus caller return; IE/status, register semantics and IRQ not physical')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-persist-flags-oracle',action='store_true')
 p.add_argument('--wrong-W1C-source-oracle',action='store_true')
 args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
