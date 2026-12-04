#!/usr/bin/env python3
"""CLASSIC 021: natural-reset original versus exact F07 standalone candidate.

No synthetic callback PC, status000F or IRQ injection. The already reviewed
EMU LoopBus/UartBoot is a *model*, not real silicon/peripheral evidence.
"""
import argparse,itertools,json,sys
from pathlib import Path
from collections import Counter
import qualify_standalone_caller_liveness as prior

EMU_PINS={
 "emulator/tools/w2_continuous_loop.py":"5211060f15715ea266655f4e75d66464697e1f87",
 "emulator/tools/w2_boot_uart.py":"ed4b8e051505c46472306165b34932f42a01c6ba",
 "emulator/tools/w2_continuous.py":"7d0f0ede2a27749c35acc951fe549431e7db8e07",
 "emulator/tools/w2_contexts.py":"9209f14d0cf604ed21f57650ca8a8c97de2445b1",
 "emulator/tools/w2_loop_reference.py":"c5104a319402e0f587f5091c281e55e424a85348",
 "emulator/tools/w2_boot_pio.py":"942123edbfca49cf57c875f50fcad087f35b5284",
 "emulator/tools/uart_events.py":"6653c710a91079a5b7d309b2f03b83bf6ffb436e"
}

def run(stock,image,bank,config,status,x2):
 from emulator.memory.code_map import CodeMap
 from emulator.runner import CpuSession
 from emulator.tools.w2_continuous_loop import LoopBus
 from emulator.tools.w2_boot_uart import UartBoot
 from emulator.tools.w2_bab8 import digest

 bus=LoopBus(stock,config,status,x2)
 hits=Counter()
 direct=(0x6a99,0x7702,0xdadf,0xc746,0xd2db,0xbb21,0x6a76,0x7ccf)
 roots=0;uart=None
 with CpuSession(CodeMap.image_view(image,bank,2),bus=bus,ie_map=(),
                 startup_latches="w2-return") as cpu:
  for n in range(60000):
   if cpu.pc==0x7c6f:
    roots+=1
    if roots==65:break
   pc=cpu.pc
   if pc in direct or pc in (0x7cdd,0x5aeb):hits[hex(pc)]+=1
   if pc==0xdcd9 and uart is None:uart=UartBoot(cpu,bus,2)
   f=bus.step(cpu) if uart is None else uart.step()
   if f["reason"]!="ok":raise AssertionError(("natural model unexpected boundary",pc,f))
  else:raise AssertionError("bounded 64-turn natural reset exceeded")
  assert uart is not None
  state=cpu.state()
  assert cpu.pc==0x7c6f
  assert roots==65 and hits["0x7cdd"]==64
  assert all(hits[hex(pc)]==0 for pc in direct),(bank,config,status,x2,dict(hits))
  assert hits["0x5aeb"]==128
  assert state["sfr"][0x28]==0x84 # original EA software instruction on natural boot
  assert state["iram"][0x22]&1 # bit10 pre-existing original software
  assert (state["iram"][0x6c],state["iram"][0x6d])==(0x7f,0x5d)
  return {"bank":bank,"config":config,"status":status,"x2":x2,
          "roots":roots,"steps":bus.tick,
          "pc":cpu.pc,"iram":state["iram"],"sfr":state["sfr"],
          "bus_values":tuple(sorted(bus.values.items())),
          "bus_trace_sha256":digest(bus.trace),
          "uart_sha256":digest(uart.events),
          "hits":dict(sorted(hits.items()))}

def compare(pair):
 from emulator.memory.spi import parse
 from emulator.tools.w2_bab8 import digest
 raw,candidate=pair
 ims=(parse(raw,prior.BASE),parse(candidate,prior.CAND))
 scenarios=[(bank,config,status,x2) for bank,config,status,x2 in
            itertools.product((0,1), (0,1), (0,3), (0,16))
            if (config,status,x2) in ((0,0,0),(1,3,16))]
 # Exactly four scenarios, two historical original LoopBus tuples, two CODE views.
 assert len(scenarios)==4
 rows=[]
 for params in scenarios:
  original=run(raw,ims[0],*params)
  edited=run(raw,ims[1],*params)
  for key in ("roots","steps","pc","iram","sfr","bus_values","bus_trace_sha256","uart_sha256","hits"):
   assert original[key]==edited[key],("unexpected candidate natural foreground difference",params,key)
  assert original["hits"].get("0x6a99",0)==edited["hits"].get("0x6a99",0)==0
  rows.append({"params":params,"steps":original["steps"],"roots":original["roots"],
               "native_state_sha256":digest((original["pc"],original["iram"].hex(),original["sfr"].hex(),original["bus_values"])),
               "bus_trace_sha256":original["bus_trace_sha256"],
               "uart_sha256":original["uart_sha256"],
               "software_EA":original["sfr"][0x28],
               "bit10":int(bool(original["iram"][0x22]&1)),
               "F07_hits_stock":0,"F07_hits_candidate":0})
 assert rows[0]["steps"]==rows[2]["steps"] and rows[1]["steps"]==rows[3]["steps"]
 return {"pairs":len(rows),"original_cpu_sessions":len(rows),"candidate_cpu_sessions":len(rows),
         "original_foreground_turns":64*len(rows),"candidate_foreground_turns":64*len(rows),
         "patch_site_6A99_reached":False,
         "full_state_equal_within_model":True,
         "native_software_EA_84_observed":True,
         "native_bit10_set_observed":True,
         "matrix_sha256":digest(rows),
         "rows":[{"bank":t["params"][0],"startup":[*t["params"][1:]],
                  "steps":t["steps"],"native_state_sha256":t["native_state_sha256"],
                  "bus_trace_sha256":t["bus_trace_sha256"],
                  "F07_hits":0} for t in rows],
         "physical_idle_time_observed":False,"hardware_validated":False,
         "independent_irq_source_proven":False,"modified_firmware_exported":False,
         "release_approved":False}

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--private-root",required=True,type=Path)
 p.add_argument("--emu-root",required=True,type=Path)
 a=p.parse_args()
 prior.pin(a.emu_root,{**prior.PIN,**EMU_PINS})
 sys.path.insert(0,str(a.emu_root))
 pair=prior.load(a.private_root)
 first=compare(pair);second=compare(pair)
 if first!=second:raise AssertionError("natural-foreground report differs on repeat")
 print(json.dumps({**first,"repeats":2,"original_sha256":prior.BASE,
                   "candidate_sha256":prior.CAND},sort_keys=True,indent=2))
if __name__=="__main__":main()