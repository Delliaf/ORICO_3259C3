"""Original immutable W2 reset/foreground finite audit for LCALL858E caller ingress.

No PC/IE/IRAM/SFR mutation after true reset, no IRQ request or physical event.
Exact original byte inventory also distinguishes D713 and D724 entrypoints.
Negative 'not seen' is finite MODEL coverage only, never reachability proof.
"""
import argparse,json,itertools
from collections import Counter
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot

WATCH=(0x4b91,0x4baf,0xc7dc,0xc7e2,0x858e,0x8593,0xded7,0xd713,0xd724,0x8663,0x7cdd)
CALLS={0x858e:(0x4baf,0xc7e2),0xd713:(0x4416,0x5e19,0x5e53,0x79bd,0x8237,0x905b,0xa1e0,0xb185,0xb4c8,0xb4f3,0xbd57,0xbd77,0xbd88,0xbda8,0xc2af,0xc2c9,0xc5de,0xc606,0xc7ea),0xd724:(0x677f,0x6801)}
def literal_inventory(im):
 a=im.code(0,2);b=im.code(1,2)
 assert a==b
 assert a[0x4baf:0x4bb2]==a[0xc7e2:0xc7e5]==bytes.fromhex('12 85 8e')
 assert a[0xd713:0xd718]==bytes.fromhex('30 08 0d a2 05')
 assert a[0xd723]==0x22 and a[0xd724:0xd729]==bytes.fromhex('30 0b 0d a2 0a')
 result={}
 for target,expected in CALLS.items():
  needle=bytes((0x12,target>>8,target&255));arr=[];p=0
  while True:
   p=a.find(needle,p)
   if p<0:break
   arr.append(p);p+=1
  assert tuple(arr)==expected,(hex(target),arr,expected)
  result[f'{target:04x}']=[f'{p:04x}' for p in arr]
 return result
def one(raw,im,view,config,status,xdata2):
 b=LoopBus(raw,config,status,xdata2)
 with CpuSession(CodeMap.image_view(im,view,2),bus=b,ie_map=(),startup_latches='w2-return') as c:
  boot=b.run(c,60000,stops=(0xdcd9,))
  assert boot['stop']=='breakpoint'
  u=UartBoot(c,b,2)
  counts=Counter();root=0
  for _ in range(60000):
   pc=c.pc
   if pc in WATCH:
    counts[f'{pc:04x}']+=1
   if pc==0x7c6f:
    root+=1
    if root==65:break
   result=u.step()
   assert result['reason']=='ok',('unmodeled reset path',result)
  else:raise AssertionError(('finite loop budget',view,config,status,xdata2))
  assert root==65 and counts['7cdd']==64 and counts['8663']==1
  assert not any(counts[f'{p:04x}'] for p in (0x4b91,0x4baf,0xc7dc,0xc7e2,0x858e,0x8593,0xd713,0xd724))
  return dict(view=view,config=config,status=status,xdata2=xdata2,
    root_observations=root,foreground_turns=64,
    original_native_instructions=b.tick,
    exact_original_PCs=dict(sorted(counts.items())),
    physical_input_verified=False)

def compare(raw):
 im=parse(raw);literal=literal_inventory(im)
 cases=[one(raw,im,v,*p) for v,p in itertools.product((0,1),((0,0,0),(1,3,16)))]
 assert len(cases)==4 and cases[:2]==[{**r,'view':0} for r in cases[2:]]
 assert sum(c['foreground_turns'] for c in cases)==256
 return dict(baseline=BASELINE,cases=4,
   exact_original_direct_LCALL_sites=literal,
   total_original_native_steps=sum(c['original_native_instructions'] for c in cases),
   original_foreground_turns=256,
   finite_observed_858e_or_4b91_c7dc_entries=0,
   rows=cases,hardware_validated=False,
   scope='actual original native reset through64 foreground turns per context under fixed EMU LoopBus/UartBoot virtual startup inputs; 858E/4B91/C7DC not encountered in these FINITE contexts only, no global unreachability proof')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-naturally-called-oracle',action='store_true');args=p.parse_args()
 result=compare(verify_baseline(args.archive))
 if args.wrong_naturally_called_oracle:
  assert result['finite_observed_858e_or_4b91_c7dc_entries']>0,'wrong finite natural caller hit'
 print(json.dumps(result,sort_keys=True,separators=(',',':')))
