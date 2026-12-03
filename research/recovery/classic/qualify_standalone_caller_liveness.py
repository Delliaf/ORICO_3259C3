#!/usr/bin/env python3
"""CLASSIC F07: exact original caller register-liveness through two paths.

Extends pinned source-produced W2 7702/DADF -> 7CDD with original
7CDD branch and original 5901/5AE6 frontiers. Native CPU, synthetic MMIO
and manually admitted dispatcher; this is NOT physical/IRQ qualification.
"""
import argparse,hashlib,itertools,json,sys,zipfile
from dataclasses import replace
from pathlib import Path
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
CAND="03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
PIN={"emulator/tools/w2_gateway_native.py":"1eba3b839709be5b089740a47b0e237f4248bd9d","emulator/tools/w2_callback_chain.py":"85c3fb5d1a1e273b741cfcfcf39ecc92033ccfe9","emulator/hardware/bus.py":"e1e9f93932b5af30e65e65329d8999accd6a0be9","emulator/memory/spi.py":"44d42f5355da1ef1f110e42a7f0b9c036d0921f7","emulator/memory/code_map.py":"b4d1d494b25b0c4c73d7a9b59307ed1942b29779","emulator/runner.py":"4a8f2666ea3fe2ae0ceab286883eccb4d9344171","emulator/tools/w2_bab8.py":"dac2302a6f09260131aed0473e2ac109de95b21a","emulator/core/cpu.c":"8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596","emulator/core/cpu.h":"b6ef4ddde296a36a0ecaf445ec343754b61c198b","emulator/core/session.c":"4be9c7b73cea224716c2e39fcc8bd32361457948","emulator/core/w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8","emulator/tools/build.py":"f78025bf74fb290bd60e57eafdd868ac82ea5ffb"}
BUILDER={"patches/builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def",
"patches/builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
"patches/window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3",
"classic/no-auto-standby.json":"386350aab17bc977dacf5e2abd23368581cda1ca"}
def pin(root,spec):
 for p,sha in spec.items():
  b=(root/p).read_bytes()
  actual=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\x00"+b).hexdigest()
  if actual!=sha:raise ValueError("pin mismatch "+p)
def load(root):
 pin(root,BUILDER)
 src=root/"binaries_only.zip"
 if hashlib.sha256(src.read_bytes()).hexdigest()!=ZIP:raise ValueError("original archive mismatch")
 with zipfile.ZipFile(src) as z:
  if z.testzip() is not None:raise ValueError("ZIP CRC mismatch")
  copies=[z.read(m) for m in z.infolist() if m.file_size==524288]
  if len(copies)!=2 or copies[0]!=copies[1]:raise ValueError("original copies mismatch")
 sys.path.insert(0,str(root/"patches"))
 import builder,builder_v2
 raw=builder.load(src)
 if hashlib.sha256(raw).hexdigest()!=BASE:raise ValueError("original digest mismatch")
 cand,rep=builder_v2.build(raw,builder.strict_json(root/"classic/no-auto-standby.json"))
 if hashlib.sha256(cand).hexdigest()!=CAND or rep["changed_bytes"]!=38 or not rep["configuration_preserved"] or not rep["outside_allowed_ranges_unchanged"]:raise ValueError("exact standalone identity mismatch")
 if rep["hardware_validated"] or rep["release_approved"]:raise ValueError("unexpected qualified image")
 return raw,cand
def run(im,bank,rb,runtime,signal,initial,wrong=False,bit10=0,helper_byte=0,wrong_helper=False):
 from emulator.tools.w2_gateway_native import GatewayBus,TRIGGER,DISPATCH,RETURN,ENTRY,CHAIN,JUMP
 from emulator.hardware.bus import Region
 from emulator.memory.code_map import CodeMap
 from emulator.runner import CpuSession
 from emulator.tools.w2_bab8 import digest
 code=im.code(bank,2)
 edit=code[0x6a99:0x6a9c]
 if edit not in (bytes.fromhex("20 1a 03"),bytes.fromhex("02 6b 37")):raise AssertionError("F07 changed beyond contract")
 if code[0xbb4b]!=0xf0 or code[0x6aa2]!=0xe0 or code[0x6ab2]!=0xe0:raise AssertionError("unreviewed W2 sites")
 if code[0x7cdd:0x7cf3]!=bytes.fromhex("30 10 0d 85 6c 6a 85 6d 6b aa 6a a9 6b 12 5a e6 12 59 01 02 7c 6f"):
  raise AssertionError("original caller branch/callback bytes unexpectedly changed")
 if code[0x5ae6:0x5aec]!=bytes.fromhex("8a 83 89 82 e4 73") or code[0x5901:0x5906]!=bytes.fromhex("90 34 00 e0 70"):
  raise AssertionError("original caller consumers unexpectedly changed")
 if bit10 not in (0,1) or helper_byte not in (0,1) or type(bit10) is not int or type(helper_byte) is not int:
  raise ValueError("explicit bounded original caller branch and 3400 observation required")
 class BusForF07(GatewayBus):
  def __init__(self):
   super().__init__(0,signal,produced=True,transition_status=1)
   for a,region in ((0x7e24,Region(0x7e24,0x7e24,"BB4B original latch",reset=0,write_mask=255)),
                    (2,Region(2,2,"6AA2 explicit idle state",reset=0 if wrong else 16,write_mask=0)),
                    (0x3400,Region(0x3400,0x3400,"5904 exact first helper read",reset=helper_byte,write_mask=0))):
    if a in self.rules:raise AssertionError("overlapping hardware observation")
    self.rules[a]=region
    self.values[a]=region.reset
    self.regions=tuple(sorted((*self.regions,region),key=lambda r:r.start))
   self.allowed=self.allowed | frozenset(((0xbb4b,"w",0x7e24,1),
                  (0x6aa2,"r",2,16),(0x6ab2,"r",0x7e24,1),
                  (0x5904,"r",0x3400,helper_byte^int(wrong_helper))))
   self.profile=digest((self.profile,sorted(self.allowed),tuple((a,r.reset,r.write_mask) for a,r in sorted(self.rules.items())),"CLASSIC-F07-caller-consumer-v1"))
 bus=BusForF07()
 with CpuSession(CodeMap.image_view(im,bank,2),0xde40,bus=bus,ie_map=(),startup_latches="w2-reconnect") as cpu:
  s=cpu.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x70:0x72]=b"\xff\xff"
  i[0x20]=0
  i[0x21]=(i[0x21]|0x10)&~0x80
  i[0x2e]=(i[0x2e]|4)&~0x20
  i[0x23]=(i[0x23]&~4)|(runtime<<2)
  i[0x22]=(i[0x22]&~1)|bit10 # software bit0x10 controls 7CDD JNB
  i[0x68:0x6a]=b"\x00\x00" if initial==0 else b"\xde\xad"
  r[1]=0x71;r[0x18]=0x52;r[0x50]=rb*8
  cpu.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  uart=0
  def until(dest,budget=180):
   nonlocal uart
   pcs=[];jumps=[]
   for _ in range(budget):
    if cpu.pc==dest:return ("target",tuple(pcs),tuple(jumps),None)
    if cpu.pc==0xdcd9:
     s=cpu.snapshot();r=bytearray(s.sfr);r[0x18]|=2
     cpu.restore(replace(s,sfr=bytes(r)));uart+=1
    f=bus.step(cpu)
    if f["reason"]!="ok":return ("fault",tuple(pcs),tuple(jumps),(f["pc"],f["address"],f["write"],f["reason"]))
    pcs.append(f["pc"])
    if f["pc"]==JUMP:
     assert f["opcode"]==0x73;jumps.append(cpu.pc)
   return ("budget",tuple(pcs),tuple(jumps),cpu.pc)
  def need(dest,budget=180):
   t=until(dest,budget)
   if t[0]!="target":raise AssertionError(("source path failed",hex(dest),t))
   return t
  nested=need(0xffff,12)
  assert nested[1]==(0xde40,0xde42,0xde45,0xde48)
  assert cpu.state()["iram"][0x58:0x5a]==b"\xdf\x58"
  s=cpu.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x70:0x72]=b"\xff\xff";r[1]=0x71
  cpu.restore(replace(s,pc=TRIGGER,iram=bytes(i),sfr=bytes(r)))
  producer=need(0xffff,12)
  assert producer[1]==(0x7702,0x7705,0xdadf,0xdae2,0xdae4,0xdae5,0xdae8,0xdaeb)
  assert bus.values[0x7e20]==0x5a and cpu.state()["iram"][0x68:0x6a]==ENTRY.to_bytes(2,"big")
  stages=[]
  for target in (RETURN,RETURN,RETURN,RETURN,0x6a83):
   s=cpu.snapshot();assert s.sfr[1]==0x6f
   cpu.restore(replace(s,pc=DISPATCH))
   stages.append(need(target))
  assert tuple(x[2] for x in stages)==((ENTRY,),(ENTRY,),(CHAIN[0],),(CHAIN[1],),(CHAIN[2],0xdf58))
  assert cpu.state()["iram"][0x68:0x6a]==CHAIN[2].to_bytes(2,"big")
  assert cpu.state()["iram"][0x2e]&4==0 and bool(cpu.state()["iram"][0x23]&4)==bool(runtime)
  pre=need(0x6a99,24)
  state=cpu.state()
  prefix={"pc":state["pc"],"iram":state["iram"],"sfr":state["sfr"],
          "bus_sites":tuple(bus.sites),"bus_values":tuple(sorted(bus.values.items()))}
  after=until(0x6b37,32)
  end=cpu.state()
  returned=until(RETURN,24) if after[0]=='target' else ('not_entered',(),(),None)
  end_return=cpu.state()
  continuation=until(0x5aeb if bit10 else 0x5905,30) if returned[0]=="target" else ("not_admitted",(),(),None)
  end_continuation=cpu.state()
  follow=None
  if continuation[0]=="target":
   f=bus.step(cpu)
   if f["reason"]!="ok":raise AssertionError(("original next caller instruction failed",f))
   follow=(f["pc"],f["opcode"],f["next_pc"],f["reason"])
  return {"kind":"stock" if edit[0]==0x20 else "candidate","prefix":prefix,
          "after":after,"iram":end["iram"],"sfr":end["sfr"],"pc":end["pc"],
          "bus_sites":tuple(bus.sites),"bus_values":tuple(sorted(bus.values.items())),
          "uart":uart,"after_return":returned,"return_sfr":end_return["sfr"],"return_iram":end_return["iram"],
          "continuation":continuation,"continuation_iram":end_continuation["iram"],
          "continuation_sfr":end_continuation["sfr"],"continuation_pc":end_continuation["pc"],
          "continuation_bus_values":tuple(sorted(bus.values.items())),
          "continuation_bus_sites":tuple(bus.sites),"continuation_uart":uart,"follow":follow,
          "source_steps":len(producer[1]),
          "stage_steps":tuple(len(x[1]) for x in stages),"prefix_steps":len(pre[1])}
def qualification(raw,verbose=False):
 from emulator.memory.spi import parse
 from emulator.tools.w2_bab8 import digest
 images=(parse(raw[0],BASE),parse(raw[1],CAND))
 counts={"pairs":0,"runtime0_equal_at_return":0,"runtime1_diff_at_return":0,
         "liveness_converged":0,"bit10_skip_to_5901":0,"bit10_callback_5ae6":0,
         "first_helper_read0":0,"first_helper_read1":0}
 rows=[]
 for bank,rb,runtime,bit10,helper_byte,signal in itertools.product((0,1),range(4),(0,1),(0,1),(0,1),(0,1)):
  a=run(images[0],bank,rb,runtime,signal,0,bit10=bit10,helper_byte=helper_byte)
  b=run(images[1],bank,rb,runtime,signal,0,bit10=bit10,helper_byte=helper_byte)
  key=(bank,rb,runtime,bit10,helper_byte,signal)
  assert a["prefix"]==b["prefix"],("original/candidate pre-F07 differs",key)
  assert a["return_iram"]==b["return_iram"],("return IRAM differs",key)
  assert a["after_return"][0]==b["after_return"][0]=="target"
  diff=tuple(i+0x80 for i,(l,r) in enumerate(zip(a["return_sfr"],b["return_sfr"])) if l!=r)
  assert diff==((0x82,0x83,0xd0,0xe0) if runtime else ()),("return SFR delta changed",key,diff)
  if runtime:counts["runtime1_diff_at_return"]+=1
  else:counts["runtime0_equal_at_return"]+=1
  want=(0x7cdd,0x7ced,0x5901,0x5904) if not bit10 else (0x7cdd,0x7ce0,0x7ce3,0x7ce6,0x7ce8,0x7cea,0x5ae6,0x5ae8,0x5aea)
  assert a["continuation"][0]==b["continuation"][0]=="target",("frontier incomplete",key,a["continuation"],b["continuation"])
  assert a["continuation"][1]==b["continuation"][1]==want,("caller PC sequence changed",key,a["continuation"],b["continuation"])
  assert a["follow"]==b["follow"],("next original CPU instruction diverged",key)
  if bit10:
   assert a["follow"][:2]==(0x5aeb,0x73)
   assert a["continuation_pc"]==b["continuation_pc"]==0x5aeb
   counts["bit10_callback_5ae6"]+=1
  else:
   assert a["follow"][:2]==(0x5905,0x70)
   assert a["follow"][2]==(0x5946 if helper_byte else 0x5907)
   assert a["continuation_pc"]==b["continuation_pc"]==0x5905
   counts["bit10_skip_to_5901"]+=1
   counts["first_helper_read"+str(helper_byte)]+=1
  assert a["continuation_iram"]==b["continuation_iram"],("IRAM caller divergence",key)
  assert a["continuation_sfr"]==b["continuation_sfr"],("live caller SFR divergence",key)
  assert a["continuation_bus_values"]==b["continuation_bus_values"],("MMIO value divergence",key)
  assert a["continuation_uart"]==b["continuation_uart"],("UART provenance divergence",key)
  removed=set(a["continuation_bus_sites"])-set(b["continuation_bus_sites"])
  assert removed==({(0x6aa2,"r",2,16),(0x6ab2,"r",0x7e24,1)} if runtime else set()),("unexpected original MMIO difference",key,removed)
  first_read=(0x5904,"r",0x3400,helper_byte)
  assert (first_read in a["continuation_bus_sites"]) == (not bit10)
  assert (first_read in b["continuation_bus_sites"]) == (not bit10)
  counts["liveness_converged"]+=1
  counts["pairs"]+=1
  rows.append((key,tuple(hex(x) for x in want),
               tuple(hex(x) for x in diff),
               a["continuation_pc"],
               a["continuation_sfr"][2:4].hex(),
               a["continuation_sfr"][0x50],
               a["continuation_sfr"][0x60],a["follow"]))
 assert counts=={"pairs":128,"runtime0_equal_at_return":64,"runtime1_diff_at_return":64,
   "liveness_converged":128,"bit10_skip_to_5901":64,"bit10_callback_5ae6":64,
   "first_helper_read0":32,"first_helper_read1":32},counts
 # Bank view must not alter normalized PC/SFR observations.
 assert [r[0][1:]+r[1:] for r in rows[:64]]==[r[0][1:]+r[1:] for r in rows[64:]]
 # Negative control 1: a too-early equality oracle at 7CDD is false in runtime1.
 x=run(images[0],0,0,1,0,0,bit10=1,helper_byte=0)
 y=run(images[1],0,0,1,0,0,bit10=1,helper_byte=0)
 assert x["return_sfr"]!=y["return_sfr"] and x["continuation_sfr"]==y["continuation_sfr"]
 # Negative control 2: incorrect claimed 5904 input is refused at that PC.
 wrong=run(images[0],0,0,1,0,0,bit10=0,helper_byte=0,wrong_helper=True)
 assert wrong["continuation"][0]=="fault" and wrong["continuation"][3]==(0x5904,0x3400,False,"unmodeled-xdata")
 # Negative control 3: contradictory synthetic input value is not read on bit10=1 route.
 other=run(images[0],0,0,1,0,0,bit10=1,helper_byte=0,wrong_helper=True)
 assert other["continuation"][0]=="target" and other["continuation_pc"]==0x5aeb
 return {"counts":counts,"matrix_sha256":digest(rows),"negative_controls_rejected":3,
   "frontier_skip_branch":"5905 after 5901 MOV DPTR #3400, MOVX A, first site-value 3400 read",
   "frontier_callback_branch":"5AEB after 5AE6 MOV DPH,R2, MOV DPL,R1, CLR A",
   "registers_converge_before_next_use":True,
   "only_two_original_7CDD_branches":True,
   "actual_next_pc_equal_in_all_pairs":True,
   "natural_irq_or_usb_admission_proven":False,"physical_qualification":False,
   "image_exported":False,"release_approved":False}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--private-root",required=True,type=Path)
 p.add_argument("--emu-root",required=True,type=Path)
 p.add_argument("--verbose",action="store_true")
 a=p.parse_args()
 pin(a.emu_root,PIN);sys.path.insert(0,str(a.emu_root))
 raw=load(a.private_root)
 first=qualification(raw,a.verbose)
 again=qualification(raw)
 if first!=again:raise AssertionError("repeated matrix mismatch")
 print(json.dumps({**first,"repeats":2,"original_sha256":BASE,"candidate_sha256":CAND},
                  sort_keys=True,indent=2))
if __name__=="__main__":main()