"""Original reset-to-third-scheduler CPU state handed into a separate native
IRQ-capable CPU instance with all PC/IRAM/SFR bytes unchanged.

The prior boot uses verified EMU LoopBus/BootUart. At two *original*
PC7CDD points, a new CPU session receives exact stock-run CPU bytes, NOT
a constructed callback/PSW. New IRQ source and XDATA7CE0/7CD0/7CD4/
7CFC are explicitly hypothetical. This is a state handoff, NOT a single
uninterrupted original reset CPU/physical IRQ observation. No device I/O.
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
from original_dispatch_d903_8w import ALLOWED as CALLBACK_SITES

ROOT=0x7cdd
PRIOR=(2,0x35b2,0x35b3,0x35b8,0x35bc,0x7cff)
OTHER=(0x7034,0x7cfd)
EXPLICIT=(0x7ce0,0x7cd0,0x7cd4,0x7cfc)
SITES=ISR_SITES|CALLBACK_SITES
class ForkBus(Bus):
 def __init__(self,parent,status,metadata,delta):
  assert all(a in parent["values"] and a in parent["known"] for a in PRIOR)
  init={a:parent["values"][a] for a in PRIOR}
  init.update({0x7034:0,0x7cfd:0}) # never read as unproven initial values in selected original branches
  init.update({0x7ce0:status,0x7cd0:metadata,0x7cd4:delta,0x7cfc:0})
  assert set(init)==set(PRIOR)|set(OTHER)|set(EXPLICIT)
  super().__init__(tuple(Region(a,a,"original reset-observed prior byte" if a in PRIOR else
                                "external virtual status input" if a in EXPLICIT else
                                "original write-only unobserved before CPU write",reset=init[a]) for a in sorted(init)))
  self.pc=None;self.sites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in SITES:raise BusFault(f"unknown original read site: {site}")
  self.sites.append(site);return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in SITES:raise BusFault(f"unknown original write site: {site}")
  self.sites.append(site);return super().write(a,v)
 def step(self,c):
  assert self.pc is None
  self.pc=c.pc
  try:return c.step()
  finally:self.pc=None
def capture(raw,im,view,config,status,x2):
 b=LoopBus(raw,config,status,x2)
 with CpuSession(CodeMap.image_view(im,view,2),bus=b,ie_map=(),startup_latches="w2-return") as c:
  p=b.run(c,60000,stops=(0xdcd9,))
  assert p["stop"]=="breakpoint"
  u=UartBoot(c,b,2)
  rows=[]
  for _ in range(26000):
   if c.pc==ROOT:
    state=c.state();i=state["iram"];r=state["sfr"]
    assert i[0x22]&1
    assert b.loop_trace is not None
    assert all(a in b.values and a in b.known for a in PRIOR)
    assert b.values[0x35b2]==0 and b.values[2]==x2
    assert (r[0x28],i[0x6c]*256+i[0x6d])==(4,0x8618) if not rows else (r[0x28],i[0x6c]*256+i[0x6d])==(0x84,0x7f5d)
    rows.append(dict(pc=state["pc"],iram=state["iram"],sfr=state["sfr"],values=dict(b.values),known=set(b.known),boot_steps=b.tick))
    if len(rows)==2:break
   f=u.step()
   if f["reason"]!="ok":raise AssertionError(("stock continuous loop trap",hex(c.pc),f))
  else:raise AssertionError(("not two natural third dispatches",hex(c.pc)))
  return rows
def one(im,view,context,phase,status,metadata,delta):
 parent=context[phase]
 b=ForkBus(parent,status,metadata,delta)
 irq=Interrupts([IRQ(0x43,0,"synthetic-vector43")])
 with CpuSession(CodeMap.image_view(im,view,2),ROOT,bus=b,irq=irq,ie_map=(("synthetic-vector43",2),)) as c:
  s=c.snapshot()
  c.restore(replace(s,pc=parent["pc"],iram=parent["iram"],sfr=parent["sfr"]))
  assert c.state()["iram"]==parent["iram"] and c.state()["sfr"]==parent["sfr"] and c.pc==parent["pc"]
  before=c.state()
  assert c.state()["sfr"][0x28]==(4 if phase==0 else 0x84)
  assert (before["iram"][0x6c]*256+before["iram"][0x6d])==(0x8618 if phase==0 else 0x7f5d)
  irq.request("synthetic-vector43")
  first=b.step(c)
  admitted=first.get("event")=="irq-entry"
  if "--wrong-early-IRQ-oracle" in sys.argv[2:]:
   assert admitted,"wrong claim synthetic IRQ admitted at original IE04 first gate"
  if phase==0:
   assert not admitted and first["reason"]=="ok" and first["pc"]==ROOT
   assert c.pc==0x7ce0 and b.values[0x35b2]==0 and not b.sites
   assert irq.pending=={"synthetic-vector43"} and irq.active==[]
   return dict(view=view,phase=phase,IE="04",callback="8618",status=f"{status:02x}",metadata=metadata,delta=delta,
               irq_admitted=False,producer35b2=False,entered_d903=False,stop="7ce0",
               fork_original_steps=1,boot_original_steps=parent["boot_steps"])
  assert admitted and first["reason"]=="ok" and c.pc==0x43
  assert irq.active==["synthetic-vector43"] and c.state()["sfr"][1]==0x71
  produced=bool(status&1) and metadata==0
  stop=(0x7fa7 if produced and not b.values[2]&0x10 else 0x7f81 if produced else 0x7fd0)
  trace=[];native_reti=False
  for _ in range(110):
   if native_reti and c.pc==stop:break
   f=b.step(c)
   if f["reason"]!="ok":raise AssertionError(("native strict site",f,view,status,metadata))
   trace.append(f["pc"])
   if f.get("event")=="irq-return":
    assert c.pc==ROOT and c.state()["sfr"][1]==0x6f and c.state()["sfr"][0x28]==0x84
    assert not irq.active
    native_reti=True
  else:raise AssertionError(("fork original completion budget",hex(c.pc),status,metadata,delta))
  assert native_reti and trace[0]==0x43 and 0x8721 in trace and 0x87a3 in trace
  assert 0x7cea in trace and 0x5ae6 in trace and 0x7f5d in trace
  actual_produced=(0x8745,'w',0x35b2) in b.sites
  assert actual_produced==produced
  d903=0xd903 in trace
  assert d903==produced,(d903,produced,status,metadata)
  if "--wrong-payload-oracle" in sys.argv[2:]:
   assert d903==bool(status&1),"wrong claim nonzero x7CD0 payload admits D903"
  if "--wrong-bit4-oracle" in sys.argv[2:]:
   assert actual_produced==bool(status&0x10),"wrong claim bit4 owns 35B2 producer"
  if d903:
   assert b.values[0x35b2]==b.values[0x35b3]==0
   assert b.values[0x7034]==0
   assert c.state()["sfr"][1]==0x71
   assert bool(c.state()["iram"][0x20]&0x80)==(not bool(b.values[2]&16))
  else:assert b.values[0x35b2]==0
  return dict(view=view,phase=phase,IE="84",callback="7f5d",status=f"{status:02x}",metadata=metadata,delta=delta,
         irq_admitted=True,producer35b2=produced,entered_d903=d903,
         stop=f"{stop:04x}",fork_original_steps=len(trace),boot_original_steps=parent["boot_steps"],
         native_reti_complete=True)
def compare(raw):
 im=parse(raw)
 contexts={}
 for view in (0,1):
  for profile in ((0,0,0),(1,3,16)):
   contexts[view,profile]=capture(raw,im,view,*profile)
 rows=[one(im,view,contexts[view,profile],phase,status,metadata,delta)
       for view,profile,phase,status,metadata,delta in
       itertools.product((0,1),((0,0,0),(1,3,16)),(0,1),(0,1,16,17),(0,5),(0,3))]
 assert len(rows)==128
 assert rows[:64]==[{**r,"view":0} for r in rows[64:]]
 a=[r for r in rows if r["phase"]==0]
 b=[r for r in rows if r["phase"]==1]
 assert len(a)==len(b)==64 and all(not r["irq_admitted"] for r in a)
 assert all(r["irq_admitted"] for r in b)
 assert sum(r["entered_d903"] for r in b)==16
 return dict(baseline=BASELINE,cases=len(rows),
    independently_captured_original_reset_contexts=len(contexts),
    native_original_boot_steps=sum(contexts[k][-1]["boot_steps"] for k in contexts),
    synthetic_IRQ_admitted=sum(r["irq_admitted"] for r in rows),
    synthetic_IRQ_refused=sum(not r["irq_admitted"] for r in rows),
    original_native_RETI_returned=sum(r.get("native_reti_complete",False) for r in rows),
    stock_ISR_producers=sum(r["producer35b2"] for r in rows),
    original_D903_entries=sum(r["entered_d903"] for r in rows),
    native_original_steps_after_fork=sum(r["fork_original_steps"] for r in rows),
    rows=rows,hardware_validated=False,
    scope="real original stock reset CPU state at two observed PC7CDD points transferred intact to distinct IRQ-capable native CPU session with new explicit IRQ/status bus; no manually seeded IE/bit10/callback PC or IRAM; NOT same CPU session from reset and no physical IRQ/USB event")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-early-IRQ-oracle",action="store_true")
 p.add_argument("--wrong-payload-oracle",action="store_true")
 p.add_argument("--wrong-bit4-oracle",action="store_true");args=p.parse_args()
 print(json.dumps(compare(verify_baseline(args.archive)),sort_keys=True,separators=(",",":")))
