"""Original reset-to-foreground 64-turn negative/positive observation on flag bits.

Uses exactly existing EMU LoopBus/BootUart contracts (not extra generated
events or hardware measurements). Site absence is bounded to tested runs.
"""
import argparse,json,sys
from collections import Counter
from pathlib import Path
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot

WATCH=(0x7c6f,0x7c7b,0x7c92,0x7c99,0x7cb0,0x7ccf,0xd903,0xd906,0x7f7c,
       0xc86e,0xc88d,0xc890,0xcb23,0xdca2,0xda0e,0xdd40,
       0x4a48,0xb8c9,0xc75d,0xc787,0xce04,0xdd89,0xd2db,0xbb21)
PROFILE=((0,0,0),(1,3,16))
def run(raw,img,bank,config,status,x2):
    bus=LoopBus(raw,config,status,x2)
    visits=Counter();flag_observations=Counter();x7058=Counter();roots=0;uart=None
    with CpuSession(CodeMap.image_view(img,bank,2),bus=bus,ie_map=(),startup_latches="w2-return") as c:
        for tick in range(60000):
            pc=c.pc
            if pc==0x7c6f:
                roots+=1
                ir=c.state()["iram"]
                flag_observations[int(bool(ir[0x20]&0x80))]+=1
                if 0x7058 in bus.values:x7058[bus.values[0x7058]]+=1
                if roots==65:break
            if pc==0xdcd9 and uart is None:uart=UartBoot(c,bus,2)
            step=bus.step(c) if uart is None else uart.step()
            if step["reason"]!="ok":raise AssertionError(("original blocked",step,bank,config,status,x2))
            if pc in WATCH:visits[f"{pc:04x}"]+=1
        else:raise AssertionError(("bound",hex(c.pc),roots))
    assert roots==65,(roots,bank)
    assert visits["7c6f"]==64
    return dict(bank=bank,config=config,status=status,x2=x2,roots=roots,
                native_steps=bus.tick,visit_counts=dict(sorted(visits.items())),
                root_flag07=dict(sorted(flag_observations.items())),
                root_7058=dict(sorted(x7058.items())))
def compare(raw):
    img=parse(raw)
    cases=[run(raw,img,bank,*profile) for bank in (0,1) for profile in PROFILE]
    assert [dict(row,bank=0) for row in cases[:2]]==[dict(row,bank=0) for row in cases[2:]]
    if "--wrong-natural-oracle" in sys.argv[2:]:
        assert any(c["visit_counts"].get("d903",0) for c in cases),"wrong natural D903 admission assumption"
    return dict(baseline=BASELINE,cases=len(cases),total_foreground_turns=sum(c["roots"]-1 for c in cases),
                total_native_instructions=sum(c["native_steps"] for c in cases),
                observed_d903=sum(c["visit_counts"].get("d903",0) for c in cases),
                observed_c86e=sum(c["visit_counts"].get("c86e",0) for c in cases),
                observed_7c92=sum(c["visit_counts"].get("7c92",0) for c in cases),
                root_flag07_counts=dict(sorted(Counter({int(k):sum(c["root_flag07"].get(k,0) for c in cases) for k in (0,1)}).items())),
                rows=cases,hardware_validated=False,
                scope="finite original reset/foreground with pinned previous boot XDATA fixture; no inserted host event, explicit finite negative observation")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("--wrong-natural-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(compare(verify_baseline(args.archive)),sort_keys=True,separators=(",",":")))
