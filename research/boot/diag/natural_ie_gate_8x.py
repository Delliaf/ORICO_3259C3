"""Original immutable W2 reset->foreground native IE, bit10 and callback 6C/6D
lifecycle: NO synthetic IRQ request, seeded EA or post-reset PC/IRAM edits.
Only prior EMU LoopBus/BootUart fixed byte inputs; 64 turns per context.
"""
import argparse,json,itertools
from collections import Counter
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline, BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot

WATCH=(0x7c6f,0x7cdd,0x7cea,0x7f5d,0x7f60,0x8663,0x8665,0xd903,0x8745,0x87a3)
def one(raw,im,view,config,status,xdata2):
 b=LoopBus(raw,config,status,xdata2)
 with CpuSession(CodeMap.image_view(im,view,2),bus=b,ie_map=(),startup_latches="w2-return") as c:
  p=b.run(c,60000,stops=(0xdcd9,))
  assert p["stop"]=="breakpoint"
  u=UartBoot(c,b,2)
  for _ in range(23000):
   if c.pc==0x7c5c:break
   f=u.step()
   assert f["reason"]=="ok",f
  else:raise AssertionError(("caller boundary",hex(c.pc)))
  assert b.values[0x7058]==4 and b.values[0x7054]==0xfb
  root=[];before=[];hits=Counter();third=[];enable_transitions=[]
  for _ in range(60000):
   pc=c.pc
   if pc in WATCH:
    hits[f"{pc:04x}"]+=1
    s=c.state();i=s["iram"];r=s["sfr"]
    snapshot=(r[0x28],bool(i[0x22]&1),i[0x6c]*256+i[0x6d],i[0x68]*256+i[0x69])
    if pc==0x7c6f:
     root.append(snapshot)
     if len(root)==65:break
    if pc==0x7cdd:
     before.append(snapshot)
    if pc==0x7cea:
     third.append(snapshot)
   f=u.step()
   if f["reason"]!="ok":raise AssertionError(("native loop trap",hex(pc),f))
   if pc==0x8663:
    assert f["opcode"]==0xd2 and c.pc==0x8665
    assert snapshot[0]==4 and c.state()["sfr"][0x28]==0x84
    enable_transitions.append((pc,snapshot[0],c.state()["sfr"][0x28]))
  else:raise AssertionError(("native loop budget",hex(c.pc),len(root)))
  assert len(root)==65 and len(before)==64,("root",len(root),len(before))
  assert len(third)==64 and all(b[1] for b in third)
  assert enable_transitions==[(0x8663,4,0x84)],enable_transitions
  assert [entry[0] for entry in root]==[4]+[0x84]*64
  assert [entry[0] for entry in before]==[4]+[0x84]*63
  assert all(x[1] for x in before)
  assert [entry[2] for entry in root]==[0x8618]+[0x7f5d]*64
  assert all(entry[2]==0x8618 if k==0 else entry[2]==0x7f5d for k,entry in enumerate(before))
  return dict(view=view,config=config,status=status,xdata2=xdata2,
              roots=len(root),third_gate_hits=len(before),third_indirect_calls=len(third),
              root_IE=dict(sorted(Counter(f"{x[0]:02x}" for x in root).items())),
              third_IE=dict(sorted(Counter(f"{x[0]:02x}" for x in before).items())),
              root_softbit10=dict(sorted(Counter(str(int(x[1])) for x in root).items())),
              third_softbit10=dict(sorted(Counter(str(int(x[1])) for x in before).items())),
              root_callback_pointers=dict(sorted(Counter(f"{x[2]:04x}" for x in root).items())),
              third_callback_pointers=dict(sorted(Counter(f"{x[2]:04x}" for x in before).items())),
              third_callback_dispatches=len(third),
              original_IE_enable_site=f"{enable_transitions[0][0]:04x}",
              IE_enable_before_after=[f"{x:02x}" for x in enable_transitions[0][1:]],
              exact_program_sites=dict(sorted(hits.items())),
              original_native_instructions=b.tick,
              x7ce0_already_in_input_profile=0x7ce0 in b.values,
              physical_IRQ_validated=False)
def compare(raw):
 im=parse(raw)
 cases=[one(raw,im,view,conf,status,x2) for view,conf,status,x2 in
        itertools.product((0,1),(0,1),(0,3),(0,16))
        if (conf,status,x2) in ((0,0,0),(1,3,16))]
 assert len(cases)==4 and cases[:2]==[{**row,"view":0} for row in cases[2:]]
 assert sum(c["roots"]-1 for c in cases)==256
 assert sum(c["third_callback_dispatches"] for c in cases)==256
 return dict(baseline=BASELINE,cases=len(cases),total_original_native_instructions=sum(c["original_native_instructions"] for c in cases),
      original_foreground_turns=256,root_observations=260,original_third_callback_calls=256,
      physically_observed_IRQ_sources=0,rows=cases,hardware_validated=False,
      scope="original native reset-to-foreground under pinned existing LoopBus UartBoot virtual observations, without any injected IRQ or changes to CPU state")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-EA-oracle",action="store_true");args=p.parse_args()
 result=compare(verify_baseline(args.archive))
 if args.wrong_EA_oracle:
  assert all("04" not in x["third_IE"] for x in result["rows"]),"incorrect early natural EA-enabled assumption"
 print(json.dumps(result,sort_keys=True,separators=(",",":")))
