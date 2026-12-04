"""Original W2 7686 conditional producer -> native 7CD0 dispatcher -> C7DC.

The 7686 ENTRY and later 7CD0 SCHEDULER PC are explicitly selected.
Unmodified original instructions create IRAM 68/69 and XDATA 7E20=05
before the sole scheduler PC handoff. No callback pointer, SP or DPTR
is host-written after entry; alternate external 7E20 clear is an
explicit counterfactual event and is NOT observed controller behavior.
"""
import argparse,itertools,json
from dataclasses import dataclass,replace
from pathlib import Path
from emulator.hardware.bus import Bus,BusState,Region,BusFault,integer
from emulator.tools.w2_bab8 import BASELINE,digest,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

ENTRY=0x7686
PRODUCER=0x7692
PRODUCER_END=0x769E
OTHER_END=0x7691
DISPATCH=0x7CD0
CALLBACK=0xC7DC
WRITER=0x858E
FRONTIER=0x8594
BYPASS=0xC7F4
SOURCE_CODE=((0x7686,"30 7d 09 c2 7d 75 68 de 75 69 ec 22"),
             (PRODUCER,"90 7e 20 74 05 f0 75 68 c7 75 69 dc 22"),
             (DISPATCH,"85 68 66 85 69 67 aa 66 a9 67 12 5a e6"),
             (CALLBACK,"90 7e 20 e0 70 12 12 85 8e"),
             (WRITER,"90 7c fc 74 01 f0 12 de d7"))

def pin(im):
 for bank in (0,1):
  code=im.code(bank,2)
  for pc,hx in SOURCE_CODE:
   expected=bytes.fromhex(hx)
   if code[pc:pc+len(expected)]!=expected:
    raise AssertionError(("original CPU byte precondition",bank,hex(pc)))
 return True

@dataclass(frozen=True)
class ProducerState:
 base:BusState
 sites:tuple

class ProducerBus(Bus):
 def __init__(self,status,aux,source_bit=0,clear=False):
  for v in (status,aux):integer(v,255)
  if type(source_bit) is not int or source_bit not in (0,1) or type(clear) is not bool:
   raise ValueError("explicit original bit gate and event flag required")
  if source_bit and clear:raise ValueError("cannot clear unproduced status")
  super().__init__(tuple(Region(a,a,"synthetic selected source only") for a in (0x7CFC,0x7E20)))
  self.start=(status,aux,source_bit,clear)
  self.profile=digest((self.profile,self.start,"original-7686-producer-7cd0-dispatch-v1"))
  self.initial={0x7E20:status,0x7CFC:aux}
  self.values=dict(self.initial)
  self._pc=None
  self.sites=[]
  self.clear=clear
  seq=[]
  if not source_bit:
   seq.append((PRODUCER+5,"w",0x7E20,5))
   if clear:seq.append((None,"event",0x7E20,0))
   seq.append((0xC7DF,"r",0x7E20,0 if clear else 5))
   if clear:seq.append((0x8593,"w",0x7CFC,1))
  self.expected=tuple(seq)
 def _accept(self,op,a,v=None):
  i=len(self.sites)
  if i>=len(self.expected):raise BusFault("unknown original producer/consumer XDATA")
  pc,o,addr,val=self.expected[i]
  if (pc,o,addr)!=(self._pc,op,a) or v is not None and val!=v:
   raise BusFault("wrong PC/address/operation/original-value")
  return pc,o,addr,val
 def read(self,a):
  site=self._accept("r",a)
  actual=super().read(a)
  if actual!=site[3]:raise BusFault("read does not match original firmware write/event provenance")
  self.sites.append((self.tick,*site))
  return actual
 def write(self,a,v):
  site=self._accept("w",a,v)
  super().write(a,v)
  self.sites.append((self.tick,*site))
 def inject(self,values):
  if not self.clear or values!=((0x7E20,0),) or len(self.sites)!=1 or self._pc is not None:
   raise ValueError("only one explicit 7E20 clear after original producer, never an automatic IRQ")
  super().inject(values)
  self.sites.append((self.tick,None,"event",0x7E20,0))
 def schedule(self,*args):raise ValueError("no synthetic clock/event source")
 def step(self,c):
  if self._pc is not None or c.bus is not self:raise ValueError("exclusive original CPU bus")
  self._pc=c.pc
  try:return c.step()
  finally:self._pc=None
 def snapshot(self):return ProducerState(super().snapshot(),tuple(self.sites))
 def validate(self,s):
  if not isinstance(s,ProducerState):raise ValueError("producer state shape")
  super().validate(s.base)
  if len(s.sites)>len(self.expected):raise ValueError("too many original sites")
  values=dict(self.initial)
  log=[];last=-1
  for actual,expect in zip(s.sites,self.expected):
   if type(actual) is not tuple or len(actual)!=5:raise ValueError("site tuple shape")
   tick,pc,op,a,v=actual
   integer(tick,s.base.tick)
   if tick<last or (pc,op,a,v)!=expect:raise ValueError("forged original site history")
   last=tick
   if op=="r" and values[a]!=v:raise ValueError("forged original read")
   if op in ("w","event"):values[a]=v
   if op not in ("r","w","event"):raise ValueError("unknown site operation")
   log.append((tick,{"r":"read","w":"write","event":"event"}[op],a,v,"ok"))
  if values!=dict(s.base.values) or tuple(log)!=s.base.trace:
   raise ValueError("XDATA bytes not caused by original writes/explicit event")
  if s.base.pending or s.base.serial:raise ValueError("unapproved scheduled event")
 def restore(self,s):
  self.validate(s)
  self.values=dict(s.base.values);self.tick,self.serial=s.base.tick,s.base.serial
  self.pending,self.trace=list(s.base.pending),list(s.base.trace)
  self.sites=list(s.sites)

def one(im,bank,status,aux,source_bit,clear,wrong=None):
 pin(im)
 bus=ProducerBus(status,aux,source_bit,clear)
 with CpuSession(CodeMap.image_view(im,bank,2),ENTRY,bus=bus) as cpu:
  s=cpu.snapshot()
  if source_bit:
   data=bytearray(s.iram)
   data[0x2F]|=0x20 # explicit synthetic bit7D=1 input before executing original JNB
   cpu.restore(replace(s,iram=bytes(data)))
  first=cpu.snapshot()
  def execute():
   prefix=[];limit=OTHER_END if source_bit else PRODUCER_END
   for _ in range(12):
    if cpu.pc==limit:break
    at=cpu.pc
    op=bus.step(cpu)
    if op["reason"]!="ok":raise AssertionError(("unqualified original producer instruction",op))
    prefix.append(at)
   else:raise AssertionError(("original conditional producer exceeded budget",hex(cpu.pc)))
   iram=cpu.state()["iram"]
   assert iram[0x68:0x6A]==(bytes.fromhex("de ec") if source_bit else bytes.fromhex("c7 dc"))
   if source_bit:
    assert not bus.sites and bus.values[0x7E20]==status
    assert cpu.pc==OTHER_END and PRODUCER not in prefix
    return dict(view=bank,source_bit=1,initial_status=status,initial_aux=aux,
                explicit_clear=False,source_produced_status=False,
                original_pointer="deec",writer_reached=False,
                native_steps=len(prefix),native_site_count=0,
                callback_entry=None,stop="7691",
                trace_hash=digest(prefix))
   assert cpu.pc==PRODUCER_END and bus.values[0x7E20]==5
   assert [(pc,op,a,v) for _,pc,op,a,v in bus.sites]==[(0x7697,"w",0x7E20,5)]
   if clear:
    bus.inject(((0x7E20,0),))
    assert bus.values[0x7E20]==0
   # Only this PC is deliberately staged; native IRAM callback pair 68/69
   # and DPTR/SP/IE/PSW remain original results of producer instructions.
   old=cpu.state()
   at=cpu.snapshot()
   cpu.restore(replace(at,pc=DISPATCH))
   assert cpu.state()["iram"]==old["iram"] and cpu.state()["sfr"]==old["sfr"]
   dispatch=[]
   for _ in range(22):
    if cpu.pc in (FRONTIER,BYPASS):break
    at=cpu.pc
    op=bus.step(cpu)
    if op["reason"]!="ok":raise AssertionError(("unqualified original dispatcher or callback",op))
    dispatch.append(at)
   else:raise AssertionError(("original native dispatcher exceeded budget",hex(cpu.pc)))
   reached=cpu.pc==FRONTIER
   assert reached==clear
   assert 0x7CDA in dispatch and CALLBACK in dispatch, (list(map(hex,dispatch)),hex(cpu.pc),bus.sites)
   assert cpu.state()["iram"][0x66:0x68]==bytes.fromhex("c7 dc")
   if reached:
    assert WRITER in dispatch and 0x8593 in dispatch
    assert bus.values[0x7CFC]==1 and bus.values[0x7E20]==0
    assert cpu.state()["sfr"][1]==11
    assert cpu.state()["iram"][8:12]==bytes.fromhex("dd 7c e5 c7")
   else:
    assert WRITER not in dispatch and 0x8593 not in dispatch
    assert bus.values[0x7CFC]==aux and bus.values[0x7E20]==5
    assert cpu.state()["sfr"][1]==9
    assert cpu.state()["iram"][8:10]==bytes.fromhex("dd 7c")
   if wrong=="automatic" and not clear:
    assert reached,"wrong: original 7E20=05 automatically enters 858E"
   if wrong=="no-clear" and clear:
    assert not reached,"wrong: explicit synthetic clear cannot enable original C7DC"
   return dict(view=bank,source_bit=0,initial_status=status,initial_aux=aux,
               explicit_clear=clear,source_produced_status=True,
               original_pointer="c7dc",writer_reached=reached,
               native_steps=len(prefix)+len(dispatch),
               native_site_count=len(bus.sites),callback_entry="c7dc",
               stop=f"{cpu.pc:04x}",trace_hash=digest((prefix,dispatch,bus.sites)))
  result=execute();end=cpu.snapshot()
  cpu.restore(first)
  if execute()!=result or cpu.snapshot()!=end:
   raise AssertionError("same original CPU state not reproducible after exact snapshot replay")
  return result

def compare(raw,wrong=None):
 im=parse(raw,BASELINE);pin(im)
 cases=[]
 for view in (0,1):
  for status,aux,clear in itertools.product((0,0x5A),(0,3),(False,True)):
   cases.append(one(im,view,status,aux,0,clear,wrong))
  for status,aux in itertools.product((0,0x5A),(0,3)):
   cases.append(one(im,view,status,aux,1,False,wrong))
 assert len(cases)==24
 assert [{**r,"view":0} for r in cases[:12]]==[{**r,"view":0} for r in cases[12:]]
 assert sum(r["writer_reached"] for r in cases)==8
 assert sum(r["source_produced_status"] for r in cases)==16
 return dict(baseline_sha256=BASELINE,abi=15,cases=len(cases),
             original_pinned_7686_producer_guard="bit7D",
             explicitly_selected_initial_pc="7686",
             manually_selected_next_scheduler_pc="7cd0",
             native_original_7e20_05_writes=16,
             original_native_callback_c7dc_entries=16,
             original_native_858e_writes=8,
             no_clear_bypass=8,
             alternate_pointer_deec_without_7e20_producer=8,
             native_steps=sum(r["native_steps"] for r in cases),
             exact_same_cpu_replays=len(cases),
             virtual_external_clear_cases=8,
             matrix_sha256=digest(cases),rows=cases,hardware_validated=False,
             scope="Original 7686 JNB producer installs 7E20=05 and IRAM68/69=C7DC; manual PC7CD0 scheduler step, original 5AE6 computed dispatch; without *explicit hypothetical 7E20 clear* no original 858E write; bit7D positive input selects DEEC instead. No original reset ingress, silicon or real event proof.")

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("archive",type=Path);p.add_argument("--out",type=Path,required=True)
 p.add_argument("--wrong-automatic-oracle",action="store_true")
 p.add_argument("--wrong-no-clear-oracle",action="store_true")
 opt=p.parse_args(argv)
 if opt.out.exists():p.error("private report must be new")
 if opt.wrong_automatic_oracle and opt.wrong_no_clear_oracle:p.error("choose one bad oracle")
 wrong="automatic" if opt.wrong_automatic_oracle else "no-clear" if opt.wrong_no_clear_oracle else None
 d=compare(verify_baseline(opt.archive),wrong)
 with opt.out.open("x") as f:json.dump(d,f,indent=2,sort_keys=True);f.write("\n")
 print("original W2 7686→7E20→7CD0→C7DC",d["cases"],"cases",d["matrix_sha256"])
if __name__=="__main__":main()
