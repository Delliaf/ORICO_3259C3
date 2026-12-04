"""Original immutable W2 first native EA enable and DD22 clear, with alternate
explicit synthetic IRQ timing windows before vs after ORIGINAL DD22. Preserves
actual reset-derived PC and full IRAM/SFR; new native IRQ-capable CPU instance.
No real hardware IRQ source, status, physical timing, or disk operations.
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
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot
from original_irq_event_8w import SITES as ISR_SITES

ROOT=0x8663
SITES=ISR_SITES|{(0xdd26,'w',0x35b2),(0xdd2a,'w',0x35b3)}
PRIOR=(0x35b2,0x35b3,0x35b8,0x35bc)
SYNTH=(0x7ce0,0x7cd0,0x7cd4,0x7cfc)
class WindowBus(Bus):
 def __init__(self,parent,status,metadata,delta):
  assert all(a in parent['known'] and a in parent['values'] for a in PRIOR)
  init={a:parent['values'][a] for a in PRIOR}
  assert init[0x35b2]==0
  init.update({0x7ce0:status,0x7cd0:metadata,0x7cd4:delta,0x7cfc:0})
  super().__init__(tuple(Region(a,a,'stock reset-consistent xdata zero/callback guard' if a in PRIOR else
           'explicit hypothetical hardware status, not physical sampled',reset=init[a]) for a in sorted(init)))
  self.pc=None;self.sites=[];self.writes=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in SITES:raise BusFault(f'unknown read {site}')
  self.sites.append(site);return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in SITES:raise BusFault(f'unknown write {site}')
  self.sites.append(site);self.writes.append((self.pc,a,v))
  return super().write(a,v)
 def step(self,c):
  assert self.pc is None;self.pc=c.pc
  try:return c.step()
  finally:self.pc=None
def capture(raw,im,bank,profile):
 config,status,x2=profile
 b=LoopBus(raw,config,status,x2)
 with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-return') as c:
  p=b.run(c,60000,stops=(0xdcd9,))
  assert p['stop']=='breakpoint'
  u=UartBoot(c,b,2)
  for _ in range(26000):
   if c.pc==ROOT:
    s=c.state()
    assert s['sfr'][0x28]==4 and s['iram'][0x22]&1
    assert b.loop_trace is not None
    assert s['iram'][0x6c]*256+s['iram'][0x6d]==0x8618
    assert all(a in b.known and a in b.values for a in PRIOR)
    return dict(pc=s['pc'],iram=s['iram'],sfr=s['sfr'],values=dict(b.values),known=set(b.known),boot_steps=b.tick)
   f=u.step()
   if f['reason']!='ok':raise AssertionError(('native reset trap',f))
  raise AssertionError('no original EA instruction from reset')
def one(im,bank,parent,mode,status,metadata,delta):
 assert mode in ('pre-clear','post-clear')
 code=im.code(bank,2)
 assert code[0x8663:0x8668]==bytes.fromhex('d2 af 12 dd 22')
 assert code[0xdd22:0xdd2c]==bytes.fromhex('e4 90 35 b2 f0 90 35 b3 f0 22')
 b=WindowBus(parent,status,metadata,delta)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 with CpuSession(CodeMap.image_view(im,bank,2),ROOT,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();c.restore(replace(s,pc=parent['pc'],iram=parent['iram'],sfr=parent['sfr']))
  assert c.state()['iram']==parent['iram'] and c.state()['sfr']==parent['sfr']
  if mode=='pre-clear':irq.request('synthetic-vector43')
  first=b.step(c)
  assert first['reason']=='ok' and first['pc']==ROOT and first['opcode']==0xd2 and c.pc==0x8665
  assert c.state()['sfr'][0x28]==0x84
  if mode=='pre-clear':
   assert irq.pending=={'synthetic-vector43'} and not irq.active
  else:assert not irq.pending and not irq.active
  observed=[]
  production_before_clear=None
  original_dd22=False
  delivered=False
  reti=False
  if mode=='post-clear':
   for _ in range(12):
    if c.pc==0x8668:break
    op=b.step(c)
    assert op['reason']=='ok',('DD22',op)
    observed.append(op['pc'])
   else:raise AssertionError('original DD22 did not return')
   assert 0x8665 in observed and 0xdd26 in observed and 0xdd2a in observed
   assert b.values[0x35b2]==b.values[0x35b3]==0
   original_dd22=True
   irq.request('synthetic-vector43')
   assert irq.pending=={'synthetic-vector43'}
  irq_pc=0x8665 if mode=='pre-clear' else 0x8668
  entry=b.step(c)
  assert entry['event']=='irq-entry' and entry['reason']=='ok' and c.pc==0x43
  assert c.state()['sfr'][1]==parent['sfr'][1]+2 and irq.active==['synthetic-vector43']
  delivered=True
  for _ in range(90):
   op=b.step(c)
   assert op['reason']=='ok',('ISR',op)
   observed.append(op['pc'])
   if op.get('event')=='irq-return':
    assert op['pc']==0x87a3 and c.pc==irq_pc and c.state()['sfr'][1]==parent['sfr'][1]
    assert c.state()['sfr'][0x28]==0x84 and not irq.active
    reti=True;break
  assert reti and 0x8721 in observed
  event=bool(status&1) and metadata==0
  assert (0x8745,0x35b2,1) in b.writes if event else (0x8745,0x35b2,1) not in b.writes
  assert b.values[0x35b2]==(1 if event else 0),('original ISR producer after RETI',status,metadata)
  production_before_clear=b.values[0x35b2]
  if mode=='pre-clear':
   for _ in range(12):
    if c.pc==0x8668:break
    op=b.step(c);assert op['reason']=='ok',('post IRQ DD22',op)
    observed.append(op['pc'])
   else:raise AssertionError('original DD22 did not return')
   assert 0xdd26 in observed and 0xdd2a in observed
   assert b.writes[-2:]==[(0xdd26,0x35b2,0),(0xdd2a,0x35b3,0)], (mode,status,metadata,delta,b.writes[-8:])
   assert b.values[0x35b2]==b.values[0x35b3]==0
   original_dd22=True
  assert c.pc==0x8668 and original_dd22
  expected=0 if mode=='pre-clear' else int(event)
  if '--wrong-early-preserves-oracle' in sys.argv[2:] and mode=='pre-clear' and event:expected=1
  if '--wrong-late-erased-oracle' in sys.argv[2:] and mode=='post-clear' and event:expected=0
  assert b.values[0x35b2]==expected,('time-order stock original DD22 vs IRQ guard',mode,status,metadata,expected,b.values[0x35b2])
  assert c.state()['sfr'][0x28]==0x84 and c.state()['sfr'][1]==parent['sfr'][1]
  return dict(view=bank,mode=mode,status=f'{status:02x}',payload=f'{metadata:02x}',data=f'{delta:02x}',
    natural_pc='8663',early_ie='04',ie_after_original_setb='84',irq_entered=delivered,
    original_reti=reti,interrupt_produced_guard=event,guard_after_ISR=production_before_clear,
    guard_after_dd22=b.values[0x35b2],original_dd22_completed=original_dd22,
    final_pc='8668',retired_original_steps=len(observed)+1+int(delivered))
def compare(raw):
 im=parse(raw)
 profiles=((0,0,0),(1,3,16))
 contexts={(bank,p):capture(raw,im,bank,p) for bank,p in itertools.product((0,1),profiles)}
 rows=[]
 for bank,p,mode,status,metadata,delta in itertools.product((0,1),profiles,('pre-clear','post-clear'),(0,1,2,3,16,17),(0,5),(0,3)):
  rows.append(one(im,bank,contexts[bank,p],mode,status,metadata,delta))
 assert len(rows)==192
 assert rows[:96]==[{**r,'view':0} for r in rows[96:]]
 event=[r for r in rows if r['interrupt_produced_guard']]
 assert len(event)==48
 assert sum(r['guard_after_dd22']==0 for r in rows if r['mode']=='pre-clear')==96
 assert sum(r['guard_after_dd22']==1 for r in rows if r['mode']=='post-clear')==24
 assert all(r['irq_entered'] and r['original_reti'] and r['original_dd22_completed'] for r in rows)
 return dict(baseline=BASELINE,cases=len(rows),original_stock_startup_captures=len(contexts),
  reset_original_steps=sum(x['boot_steps'] for x in contexts.values()),
  native_post_handoff_original_steps=sum(r['retired_original_steps'] for r in rows),
  synthetic_irq_entries=len(rows),native_irq_returns=len(rows),
  original_ISR_guard_producers=len(event),
  pre_clear_original_DD22_erased_guard=24,
  post_clear_original_IRQ_retained_guard=24,
  rows=rows,hardware_validated=False,
  scope='exact reset-derived PC8663 CPU state in separate original native IRQ-enabled session; explicit timing of synthetic pending IRQ relative to native SETB EA and original DD22; real hardware IRQ/timing/status not observed')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-early-preserves-oracle',action='store_true')
 p.add_argument('--wrong-late-erased-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(verify_baseline(args.archive)),sort_keys=True,separators=(',',':')))
