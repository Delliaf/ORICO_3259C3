"""Original W2 0043 LJMP8721 IRQ handler exact native producer of XDATA35B2.

Manual IRQ vector entry/return frame; explicit MMIO state 7CE0 and 7CFC
are fixtures, NOT real hardware IRQ/ack semantics. Never accesses device.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault
from emulator.hardware.irq import IRQ,Interrupts

START=0x0043;ISR=0x8721;RETURN=0x7c6f
SITES={
 (0x872c,'r',0x7ce0),(0x872f,'r',0x7ce0),
 (0x8735,'w',0x7ce0),(0x8739,'r',0x7cd0),
 (0x873d,'w',0x35b8),(0x873e,'r',0x35b8),(0x8745,'w',0x35b2),
 (0x874b,'r',0x7ce0),(0x8751,'w',0x7ce0),
 (0x8755,'r',0x7cd4),(0x8759,'w',0x35bc),(0x875a,'r',0x35bc),
 (0x8761,'r',0x35b3),(0x8764,'w',0x35b3),
 (0x8767,'r',0x35b3),(0x876a,'w',0x35b3),
 (0x876e,'r',0x35bc),(0x8775,'r',0x35b3),(0x8778,'w',0x35b3),
 (0x877d,'w',0x7ce0),(0x8781,'r',0x7cfc)
}
REGS=(0x35b2,0x35b3,0x35b8,0x35bc,0x7cd0,0x7cd4,0x7ce0,0x7cfc)
class IrqBus(Bus):
 def __init__(self,status,metadata,event4,initial35b2,sub):
  init={0x35b2:initial35b2,0x35b3:sub,0x35b8:0xb6,0x35bc:0xb7,
        0x7cd0:metadata,0x7cd4:event4,0x7ce0:status,0x7cfc:0x00}
  super().__init__(tuple(Region(a,a,"explicit native ISR fixture; not silicon W1C or timing",reset=init[a]) for a in REGS))
  self.pc=None;self.sites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in SITES:raise BusFault(f"unknown IRQ read site {site}")
  self.sites.append(site);return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in SITES:raise BusFault(f"unknown IRQ write site {site}")
  self.sites.append(site);return super().write(a,v)
 def step(self,c):
  assert self.pc is None
  self.pc=c.pc
  try:return c.step()
  finally:self.pc=None
def one(im,bank,rb,status,metadata,event4,initial35b2,sub):
 code=im.code(bank,2)
 assert code[START:START+3]==bytes.fromhex("02 87 21")
 assert code[ISR:ISR+8]==bytes.fromhex("c0 e0 c0 83 c0 82 c0 d0")
 assert code[0x873e:0x8748]==bytes.fromhex("e0 70 38 90 35 b2 04 f0 80 31")
 assert code[0x879b:0x87a4]==bytes.fromhex("d0 d0 d0 82 d0 83 d0 e0 32")
 b=IrqBus(status,metadata,event4,initial35b2,sub)
 irq=Interrupts([IRQ(START,0,"synthetic-vector43")])
 # Native engine pushes the real 8051 interrupt return address itself.
 with CpuSession(CodeMap.image_view(im,bank,2),RETURN,bus=b,irq=irq,
                 ie_map=(("synthetic-vector43",2),)) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  r[1]=0x6f;r[0x50]=rb<<3;r[0x28]=0x84
  r[3]=0x3c;r[2]=0x6d
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  start=c.state()
  irq.request("synthetic-vector43")
  entry=b.step(c)
  assert entry["reason"]=="ok" and entry["event"]=="irq-entry" and c.pc==START
  assert c.state()["sfr"][1]==0x71 and irq.active==["synthetic-vector43"]
  visited=[]
  returned=False
  for _ in range(90):
   if c.pc==RETURN:break
   op=b.step(c)
   if op["reason"]!="ok":raise AssertionError(("strict IRQ native refusal",op,hex(c.pc)))
   visited.append(op["pc"])
   if op.get("event")=="irq-return":
    assert op["pc"]==0x87a3 and c.pc==RETURN and not irq.active
    returned=True
  else:raise AssertionError(("IRQ original RETI not reached",hex(c.pc),status,metadata))
  st=c.state();r=st['sfr']
  assert returned and visited[0]==START and ISR in visited and 0x87a3 in visited,visited
  assert r[1]==0x6f,("RETI SP",r[1])
  assert r[0x28]==start["sfr"][0x28] and r[3]==start["sfr"][3] and r[2]==start["sfr"][2],("ISR restored",r)
  assert r[0x50]==start["sfr"][0x50],("PSW bank/flags not preserved",r[0x50])
  assert r[0x28]==0x84,("IE source settings unexpectedly changed",r[0x28])
  write35=0x8745 in visited
  expect=bool(status&1) and metadata==0
  if "--wrong-35b2-producer-oracle" in sys.argv[2:]:expect=not expect
  assert write35==expect,("event35B2 producer",status,metadata,write35,expect)
  assert b.values[0x35b2]==(1 if expect else initial35b2)
  assert b.values[0x7ce0]==0
  assert b.values[0x7cfc]==0
  if status&1:
   assert b.values[0x35b8]==metadata
   assert 0x873d in visited
  else:assert b.values[0x35b8]==0xb6
  bit4_path=bool(status&16) and not bool(status&1)
  if "--wrong-irq-priority-oracle" in sys.argv[2:]:
   bit4_path=bool(status&16)
  assert (0x8751 in visited)==bit4_path,("priority of original status bit0 before bit4",status)
  if bit4_path:
   expected35b3=sub | (2 if event4&1 else 1) | (0 if event4&2 else 4)
   assert b.values[0x35b3]==expected35b3,(status,event4,sub,expected35b3,b.values[0x35b3])
   assert b.values[0x35bc]==event4
  else:
   assert b.values[0x35b3]==sub and b.values[0x35bc]==0xb7
  assert 0x8735 in visited if status&1 else 0x8735 not in visited
  return dict(view=bank,register_bank=rb,status=f"{status:02x}",metadata=f"{metadata:02x}",
    initial_35b2=initial35b2,initial_35b3=sub,event4_data=f"{event4:02x}",
    after_35b2=b.values[0x35b2],after_35b3=b.values[0x35b3],
    set_35b2=int(write35),irq_return_original_pc=f"{c.pc:04x}",
    original_steps=len(visited),mmio_sites=len(b.sites),
    saved_context_restored=True,native_irq_entered_and_returned=True,physical_irq_proven=False)
def compare(im):
 # cover IRQ bit0 & bit4 priority; no hardware status semantics implied
 rows=[one(im,b,rb,status,metadata,event4,initial,sub)
   for b,rb,status,metadata,event4,initial,sub in
   itertools.product((0,1),range(4),(0,1,2,3,16,17),(0,5),(0,1,2,3),(0,9),(0,1))]
 assert len(rows)==1536
 assert rows[:768]==[{**row,"view":0} for row in rows[768:]]
 return dict(baseline=BASELINE,cases=len(rows),
   irq_vector="0043",original_handler="8721",direct_35b2_writer="8745",
   original_reti="87a3",producer35b2=sum(r["set_35b2"] for r in rows),
   return_interrupt_contexts=len(rows),
   priority_bit0_over_bit4=sum(bool(int(r["status"],16)&1) and bool(int(r["status"],16)&16) for r in rows),
   bit4_status_path=sum(bool(int(r["status"],16)&16) and not bool(int(r["status"],16)&1) for r in rows),
   original_steps=sum(r["original_steps"] for r in rows),
   rows=rows,hardware_validated=False,scope="native ORIGINAL vector handler: explicit synthetic IRQ request -> original vector LJMP/ISR -> native RETI to preempted PC, full CPU save/restore; MMIO flags and W1C semantics hypothetical; no real IRQ admission observed")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-35b2-producer-oracle",action="store_true")
 p.add_argument("--wrong-irq-priority-oracle",action="store_true");args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
