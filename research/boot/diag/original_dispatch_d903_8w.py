"""Original 7CDD → 5AE6 indirect 7F5D → D903 native entry.

No PC injection after root; all 8051 instructions and calls execute in one
CPU session. Inputs at 7CDD are explicitly seeded test values, NOT reset
state or physical USB event. Halt BEFORE downstream unmodeled peripherals.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

START=0x7cdd
ALLOWED={
 (0x7f60,'r',0x35b2),(0x7f66,'r',0x7cff),
 (0x7f70,'r',0x7cfd),(0x7f73,'w',0x7cfd),
 (0xdd26,'w',0x35b2),(0xdd2a,'w',0x35b3),
 (0x7f7b,'w',0x7034),(0xd906,'r',2)
}
class SiteBus(Bus):
 def __init__(self,x2,flag,prefix,seed):
  super().__init__((
   Region(2,2,"explicit physical-status fixture, not real measurement",reset=x2,write_mask=0),
   Region(0x35b2,0x35b2,"callback guard fixture",reset=flag),
   Region(0x35b3,0x35b3,"callback companion bytes",reset=0x39),
   Region(0x7034,0x7034,"original callback zero write",reset=0x8e),
   Region(0x7cfd,0x7cfd,"original conditional mode RMW",reset=seed),
   Region(0x7cff,0x7cff,"explicit original gate fixture",reset=prefix,write_mask=0)))
  self.pc=None;self.sites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in ALLOWED:raise BusFault(f"unknown read site: {site}")
  self.sites.append(site)
  return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in ALLOWED:raise BusFault(f"unknown write site: {site}")
  self.sites.append(site)
  return super().write(a,v)
 def step(self,c):
  assert self.pc is None
  self.pc=c.pc
  try:return c.step()
  finally:self.pc=None
def one(im,bank,rb,gate,flag,prefix,x2,seed):
 code=im.code(bank,2)
 assert code[START:START+3]==bytes.fromhex("30 10 0d")
 assert code[0x7cea:0x7ced]==bytes.fromhex("12 5a e6")
 assert code[0x5ae6:0x5aec]==bytes.fromhex("8a 83 89 82 e4 73")
 assert code[0x7f5d:0x7f63]==bytes.fromhex("90 35 b2 e0 60 6d")
 assert code[0x7f7c:0x7f7f]==bytes.fromhex("12 d9 03")
 b=SiteBus(x2,flag,prefix,seed)
 with CpuSession(CodeMap.image_view(im,bank,2),START,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x22]=(i[0x22]&~1)|gate
  i[0x6c:0x6e]=bytes((0x7f,0x5d))
  i[0x6a:0x6c]=bytes((0xf0,0x0d))
  i[0x20]&=0x7f
  r[1]=0x6f;r[0x50]=rb<<3
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  stop_pc=0x7ced if not gate else 0x7fd0 if flag==0 else 0x7fa7 if x2&16==0 else 0x7f81
  visited=[]
  for _ in range(72):
   if c.pc==stop_pc:break
   op=b.step(c)
   if op["reason"]!="ok":raise AssertionError(("strict refusal",op))
   visited.append(op["pc"])
  else:raise AssertionError(("bounded native stop",hex(c.pc),hex(stop_pc)))
  assert c.pc==stop_pc,(gate,flag,prefix,x2,hex(c.pc),hex(stop_pc))
  if not gate:
   assert visited==[START] and b.sites==[]
   assert b.values[0x35b2]==flag and b.values[0x7cfd]==seed
   assert c.state()["sfr"][1]==0x6f
  else:
   assert all(pc in visited for pc in (0x7cea,0x5ae6,0x5aeb,0x7f5d,0x7f60))
   if flag==0:
    assert 0x7f7c not in visited and 0xd903 not in visited
    assert b.sites==[(0x7f60,'r',0x35b2)]
    assert b.values[0x35b2]==0
   else:
    assert 0x7f7c in visited and 0xd903 in visited and 0xd906 in visited and 0x7f7f in visited
    assert b.values[0x35b2]==0 and b.values[0x35b3]==0
    assert b.values[0x7034]==0
    if (prefix&3)==2:
     assert b.values[0x7cfd]==(seed&0xe1)
     assert (0x7f73,'w',0x7cfd) in b.sites
    else:
     assert b.values[0x7cfd]==seed
     assert (0x7f73,'w',0x7cfd) not in b.sites
    assert bool(c.state()["iram"][0x20]&0x80)==(not bool(x2&16))
    assert bool(c.state()["sfr"][0x50]&0x80)==(not bool(x2&16))
    assert c.state()["sfr"][1]==0x71 # original outer LCALL5AE6 return frame remains for 7F5D to return later
  if "--wrong-original-admission-oracle" in sys.argv[2:]:
   assert (0xd903 in visited)==bool(gate),"incorrect assumption D903 always runs when original scheduler enabled"
  if "--wrong-callback-gate-oracle" in sys.argv[2:]:
   assert (0x7f5d in visited)==(not bool(gate)),"incorrect inverted third callback gate"
  return dict(view=bank,register_bank=rb,software_bit10=gate,
       x35b2_initial=flag,x7cff=f"{prefix:02x}",xdata2=f"{x2:02x}",x7cfd_initial=f"{seed:02x}",
       stop_pc=f"{stop_pc:04x}",indirect_trampoline=int(0x5aeb in visited),
       d903_executed=int(0xd903 in visited),
       original_steps=len(visited),xdata_reads_writes=len(b.sites),
       initial_sp="6f",stopped_before_unknown_mmio=True)
def compare(im):
 rows=[one(im,b,rb,gate,flag,prefix,x2,seed) for b,rb,gate,flag,prefix,x2,seed in
  itertools.product((0,1),range(4),(0,1),(0,1),(0,2,3),(0,16),(0xa7,0x5e))]
 assert len(rows)==384
 assert rows[:192]==[{**r,"view":0} for r in rows[192:]]
 ctr={(gate,flag):sum(r["software_bit10"]==gate and r["x35b2_initial"]==flag for r in rows) for gate in (0,1) for flag in (0,1)}
 assert set(ctr.values())=={96}
 assert sum(x["d903_executed"] for x in rows)==96
 return dict(baseline=BASELINE,cases=len(rows),native_original_steps=sum(x["original_steps"] for x in rows),
   dispatches=sum(x["indirect_trampoline"] for x in rows),
   d903_entry_count=sum(x["d903_executed"] for x in rows),
   partitions={f"bit10_{g}_x35b2_{f}":n for (g,f),n in ctr.items()},
   rows=rows,hardware_validated=False,
   scope="selected original scheduler PC7CDD, original 5AE6 indirect thunk, original7F5D callback native flow with explicitly seeded bit10/35B2/7CFF/XDATA2; stops before unmapped downstream operations")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-original-admission-oracle",action="store_true")
 p.add_argument("--wrong-callback-gate-oracle",action="store_true");args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
