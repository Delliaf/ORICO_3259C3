"""Original W2 candidate setter -> central foreground indirect 5AE6 -> D2DB.

Exact stock instructions, explicit isolated entry points; no reset-to-foreground
reachability, physical callback owner, UART/USB timing or hardware inference.
"""
import argparse,hashlib,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region

D2DB=(0x4a48,0xb8c9,0xc75d,0xc787,0xce04,0xdd89)
BB21=(0xc7ed,)
DISPATCH=0x7cd0
PREFIX=0x7c7b
TRAMP=0x5ae6
D2DB_TARGET=0xd2db
BB21_TARGET=0xbb21

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def inspect(image):
    all_rows=[]
    for bank,rb,source in itertools.product((0,1),range(4),D2DB+BB21):
        raw=image.code(bank,2)
        expected=D2DB_TARGET if source in D2DB or "--wrong-dispatch-oracle" in sys.argv[2:] else BB21_TARGET
        need(raw[source:source+6]==bytes((0x75,0x68,expected>>8,0x75,0x69,expected&255)),("bad literal writer",source))
        need(raw[DISPATCH:DISPATCH+12]==bytes.fromhex("85 68 66 85 69 67 aa 66 a9 67 12 5a"),"dispatcher prefix")
        need(raw[DISPATCH+12]==0xe6 and raw[TRAMP:TRAMP+6]==bytes.fromhex("8a 83 89 82 e4 73"),"indirect trampoline")
        # No model bus; all pre-target accesses are IRAM/SFR only.
        with CpuSession(CodeMap.image_view(image,bank,2),source,bus=Bus((Region(2,2,"explicit bit4 observable, not physical link",reset=16,write_mask=0),)),ie_map=(),startup_latches="w2-reconnect") as cpu:
            init=cpu.snapshot()
            ir=bytearray(init.iram);sr=bytearray(init.sfr)
            sr[1]=0x6f;sr[0x50]=rb<<3;sr[0x18]=0x52
            ir[0x68:0x6a]=b"\x00\x00"
            cpu.restore(replace(init,iram=bytes(ir),sfr=bytes(sr)))
            pcs=[]
            def run_until(stops,limit=120):
                for _ in range(limit):
                    if cpu.pc in stops:
                        return cpu.pc
                    f=cpu.step()
                    need(f["reason"]=="ok",("unqualified CPU access",source,hex(cpu.pc),f))
                    pcs.append(f["pc"])
                raise AssertionError(("budget",source,hex(cpu.pc)))
            def entry(pc):
                s=cpu.snapshot()
                sr=bytearray(s.sfr);ir=bytearray(s.iram)
                need(sr[1]==0x6f,"unexpected stack precondition")
                sr[1]=0x71;ir[0x70:0x72]=b"\xff\xff"
                cpu.restore(replace(s,pc=pc,sfr=bytes(sr),iram=bytes(ir)))
            entry(source)
            need(run_until({0xffff})==0xffff,"setter return")
            need(cpu.state()["sfr"][1]==0x6f,"setter SP")
            need(cpu.state()["iram"][0x68:0x6a]==bytes((expected>>8,expected&255)),"setter pointer")
            setter_steps=len(pcs)
            pcs.clear()
            entry(PREFIX)
            need(run_until({expected})==expected,"dynamic callback target")
            actual=cpu.state()
            need(actual["sfr"][1]==0x73,"retained pending dispatcher call return address")
            # Verify unmodified dispatcher and indirect helper were executed.
            for site in (PREFIX,PREFIX+3,PREFIX+4,0x7cc0,DISPATCH,DISPATCH+3,DISPATCH+6,DISPATCH+8,DISPATCH+10,TRAMP,TRAMP+2,TRAMP+4,TRAMP+5):
                need(site in pcs,("missing original site",hex(site),source))
            need(actual["sfr"][0x02:0x04]==bytes((expected&255,expected>>8)),"DPTR target")
            dispatch_steps=len(pcs)
            original_callback_steps=0
            uart_observations=0
            if expected==D2DB_TARGET:
                # The dispatcher LCALL return is 7CDD. No forced PC or
                # state transition inside D2DB. SCON.TI is a synthetic
                # observation only when the original UART loop requests it.
                pcs.clear()
                for _ in range(120):
                    if cpu.pc==0x7cdd:
                        break
                    if cpu.pc==0xdcd9:
                        snap=cpu.snapshot()
                        sf=bytearray(snap.sfr)
                        if not (sf[0x18]&2):
                            sf[0x18]|=2
                            cpu.restore(replace(snap,sfr=bytes(sf)))
                            uart_observations+=1
                    step=cpu.step()
                    need(step["reason"]=="ok",("callback refusal",source,step))
                    pcs.append(step["pc"])
                else:
                    raise AssertionError(("callback budget",source,hex(cpu.pc)))
                need(cpu.pc==0x7cdd,"unwound to dispatcher")
                need(cpu.state()["sfr"][1]==0x71,"callback return SP")
                need(cpu.state()["iram"][0x68:0x6a]==bytes((0xbb,0x21)),"original D2DB switched next callback BB21")
                need(0xd2db in pcs and 0xd2e5 in pcs and 0xdcd9 in pcs,"required original callback path")
                original_callback_steps=len(pcs)
                # Synthetic *new scheduler entry* only: copy retained IRAM
                # (including the D2DB-written 68/69 pair), restore the
                # caller SP as in the original explicit fixture, then execute
                # the exact dispatcher again. Not natural main-loop admission.
                saved=cpu.snapshot()
                sr=bytearray(saved.sfr);sr[1]=0x6f
                cpu.restore(replace(saved,sfr=bytes(sr)))
                pcs.clear()
                entry(PREFIX)
                need(run_until({BB21_TARGET})==BB21_TARGET,"second dispatch must use original stored callback")
                need(cpu.state()["iram"][0x68:0x6a]==bytes((0xbb,0x21)),"target not retained on second pass")
                need(cpu.state()["sfr"][1]==0x73,"second dispatcher retained return")
                second_dispatch_steps=len(pcs)
            else:
                second_dispatch_steps=0
            all_rows.append(dict(bank=bank,register_bank=rb,source=f"{source:04x}",target=f"{expected:04x}",setter_steps=setter_steps,dispatch_steps=dispatch_steps,callback_steps=original_callback_steps,uart_observations=uart_observations,second_dispatch_steps=second_dispatch_steps,original_sites_qualified=True))
    # Negative: same stock 4A48 setter, explicit XDATA[2] bit4 clear.
    # No dummy peripheral value is invented at the next original read:
    # strict XDATA 0x7054 rejection is the expected, observed boundary.
    negative=[]
    for bank,rb in itertools.product((0,1),range(4)):
        bus=Bus((Region(2,2,"explicit bit4 observable, not physical link",reset=0,write_mask=0),))
        with CpuSession(CodeMap.image_view(image,bank,2),0x4a48,bus=bus,ie_map=(),startup_latches="w2-reconnect") as cpu:
            snap=cpu.snapshot();ir=bytearray(snap.iram);sr=bytearray(snap.sfr)
            sr[1]=0x71;sr[0x50]=rb<<3;sr[0x18]=0x52
            ir[0x70:0x72]=b"\xff\xff"
            cpu.restore(replace(snap,iram=bytes(ir),sfr=bytes(sr)))
            for _ in range(10):
                if cpu.pc==0xffff:break
                f=cpu.step()
                need(f["reason"]=="ok",("setter negative",f))
            else:raise AssertionError("setter negative timeout")
            need(cpu.state()["iram"][0x68:0x6a]==bytes((0xd2,0xdb)),"pointer not seeded by original")
            snap=cpu.snapshot();ir=bytearray(snap.iram);sr=bytearray(snap.sfr)
            sr[1]=0x71;ir[0x70:0x72]=b"\xff\xff"
            cpu.restore(replace(snap,pc=PREFIX,iram=bytes(ir),sfr=bytes(sr)))
            seen=[]
            for _ in range(12):
                f=cpu.step()
                if f["reason"]=="ok":seen.append(f["pc"]);continue
                need((f["reason"],f["pc"],f["space"],f["address"])==("unmodeled-xdata",0x7c85,"xdata",0x7054),("unexpected gate boundary",f))
                need(DISPATCH not in seen and D2DB_TARGET not in seen,"unexpected scheduler admission")
                need(cpu.state()["iram"][0x68:0x6a]==bytes((0xd2,0xdb)),"pointer mutated on reject")
                negative.append(dict(bank=bank,register_bank=rb,stop_pc="7c85",unmapped_xdata="7054",retired=len(seen)))
                break
            else:raise AssertionError("negative path did not stop at strict boundary")
    return dict(baseline=BASELINE,stock_code_modified=False,counts={"cases":len(all_rows),"d2db_targets":sum(x["target"]=="d2db" for x in all_rows),"bb21_targets":sum(x["target"]=="bb21" for x in all_rows),"callback_returns":sum(x["callback_steps"]>0 for x in all_rows),"modeled_uart_ready":sum(x["uart_observations"] for x in all_rows),"total_instructions":sum(x["setter_steps"]+x["dispatch_steps"]+x["callback_steps"]+x["second_dispatch_steps"] for x in all_rows),"second_dispatches":sum(x["second_dispatch_steps"]>0 for x in all_rows),"root_prefix_bridge":len(all_rows),"negative_bit4_refusals":len(negative)} ,rows=all_rows,negative_gate=negative,scope="explicit original setter entry and independent dispatcher entry, explicit original 7C7B foreground suffix with synthetic XDATA2 bit4, not reset-to-event control flow")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("--wrong-dispatch-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(inspect(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
