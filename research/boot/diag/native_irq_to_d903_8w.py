"""One original native CPU from explicit IRQ request, W2 vector43 ISR/RETI,
then original 7CDD dispatcher->5AE6->7F5D->D903 (if produced).

Critical: IRQ request, initial PC at 7CDD, software bit10, pointer6C/6D,
status XDATA7CE0 and sideband registers are all synthetic starting
conditions. No PC injection, IRQ rearming, or state mutation after RETI.
No physical hardware event or actual reset->IRQ provenance established.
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
from original_irq_event_8w import SITES as ISR_SITES
from original_dispatch_d903_8w import ALLOWED as CALLBACK_SITES

ROOT=0x7cdd
ALLOWED=ISR_SITES|CALLBACK_SITES
REGS=(2,0x35b2,0x35b3,0x35b8,0x35bc,0x7034,0x7cd0,0x7cd4,
      0x7cfc,0x7cfd,0x7cff,0x7ce0)
class CoupledBus(Bus):
 def __init__(self,status,metadata,mode,x2,prefix):
  init={2:x2,0x35b2:0,0x35b3:0x07,0x35b8:0xb6,0x35bc:0xb7,
        0x7034:0x8e,0x7cd0:metadata,0x7cd4:0,0x7cfc:0,0x7cfd:0xa7,
        0x7cff:prefix,0x7ce0:status}
  super().__init__(tuple(Region(a,a,"explicit native IRQ-to-callback fixture, no real MMIO admission",reset=init[a]) for a in REGS))
  self.pc=None;self.sites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in ALLOWED:raise BusFault(f"unknown original read site: {site}")
  self.sites.append(site);return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in ALLOWED:raise BusFault(f"unknown original write site: {site}")
  self.sites.append(site);return super().write(a,v)
 def step(self,c):
  assert self.pc is None
  self.pc=c.pc
  try:return c.step()
  finally:self.pc=None
def one(im,bank,rb,gate,status,metadata,x2,prefix):
 code=im.code(bank,2)
 assert code[0x43:0x46]==bytes.fromhex("02 87 21")
 assert code[0x7cdd:0x7ce0]==bytes.fromhex("30 10 0d")
 assert code[0x7cea:0x7ced]==bytes.fromhex("12 5a e6")
 assert code[0x5ae6:0x5aec]==bytes.fromhex("8a 83 89 82 e4 73")
 b=CoupledBus(status,metadata,None,x2,prefix)
 irq=Interrupts([IRQ(0x43,0,"synthetic-vector43")])
 with CpuSession(CodeMap.image_view(im,bank,2),ROOT,bus=b,irq=irq,ie_map=(("synthetic-vector43",2),)) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x22]=(i[0x22]&~1)|gate
  i[0x6c:0x6e]=bytes((0x7f,0x5d))
  r[1]=0x6f;r[0x50]=rb<<3;r[0x28]=0x84
  r[2]=0x6d;r[3]=0x3c
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  pre=c.state()
  irq.request("synthetic-vector43")
  entry=b.step(c)
  assert entry["event"]=="irq-entry" and c.pc==0x43 and c.state()["sfr"][1]==0x71
  trace=[];reti=False
  producer=bool(status&1) and metadata==0
  stop=(0x7ced if not gate else 0x7fa7 if producer and not x2&16 else 0x7f81 if producer else 0x7fd0)
  for _ in range(120):
   if reti and c.pc==stop:break
   op=b.step(c)
   if op["reason"]!="ok":raise AssertionError(("strict native",op,bank,rb,gate,status,metadata,x2))
   trace.append(op["pc"])
   if op.get("event")=="irq-return":
    assert not reti and c.pc==ROOT and c.state()["sfr"][1]==0x6f
    assert c.state()["sfr"][0x50]==pre["sfr"][0x50]
    assert c.state()["sfr"][2:4]==pre["sfr"][2:4]
    assert not irq.active
    reti=True
  else:raise AssertionError(("budget",hex(c.pc),status,metadata,gate))
  assert reti and trace[0]==0x43 and 0x8721 in trace and 0x87a3 in trace
  assert c.pc==stop
  writes35=sum(s==(0x8745,'w',0x35b2) for s in b.sites)
  assert writes35==int(producer)
  if gate:
   assert 0x7cea in trace and 0x5ae6 in trace and 0x5aeb in trace and 0x7f5d in trace
  else:assert not any(x in trace for x in (0x7cea,0x5aeb,0x7f5d))
  d903=0xd903 in trace
  expected=bool(gate) and producer
  if "--wrong-irq-to-d903-oracle" in sys.argv[2:]:expected=bool(gate) and bool(status&1)
  assert d903==expected,("original D903 admission condition",status,metadata,gate,d903,expected)
  if d903:
   assert 0xdd22 in trace and (0xdd26,'w',0x35b2) in b.sites
   assert c.state()["sfr"][1]==0x71
   assert b.values[0x35b2]==0 and b.values[0x35b3]==0
   assert b.values[0x7034]==0
   assert bool(c.state()["iram"][0x20]&0x80)==(not bool(x2&16))
  elif producer:
   assert b.values[0x35b2]==1
  else:assert b.values[0x35b2]==0
  return dict(view=bank,register_bank=rb,software_bit10=gate,status=f"{status:02x}",
      metadata=f"{metadata:02x}",xdata2=f"{x2:02x}",mode7cff=f"{prefix:02x}",
      native_irq_return=int(reti),native_producer=int(producer),native_d903=int(d903),
      stop=f"{stop:04x}",original_steps=len(trace),mmio_sites=len(b.sites),
      physical_event_proven=False)
def compare(im):
 cases=list(itertools.product((0,1),range(4),(0,1),(0,1,16,17),(0,5),(0,16),(0,2)))
 rows=[one(im,*a) for a in cases]
 assert len(rows)==512
 assert rows[:256]==[{**r,"view":0} for r in rows[256:]]
 return dict(baseline=BASELINE,cases=len(rows),
    native_irq_returned=sum(r["native_irq_return"] for r in rows),
    producer35b2=sum(r["native_producer"] for r in rows),
    actual_d903_after_original_reti=sum(r["native_d903"] for r in rows),
    total_native_original_steps=sum(r["original_steps"] for r in rows),
    rows=rows,hardware_validated=False,
    scope="single original native CPU: explicitly requested IRQ from preempted PC7CDD->real vector/ISR/RETI->real scheduler/indirect callback/D903 with original event producer35B2; explicit synthetic state, no physical IRQ/transport")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-irq-to-d903-oracle",action="store_true");args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
