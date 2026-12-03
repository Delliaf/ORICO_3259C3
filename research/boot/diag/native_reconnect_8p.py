"""Independent native engine replay of reviewed stock reconnect continuation.
Offline fixed synthetic observations, no device access or hardware semantics.
"""
import hashlib,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.hardware.bus import Bus,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import verify_baseline,BASELINE

def check(ok,why):
    if not ok: raise AssertionError(why)

def run(image):
    counts=dict(cases=0,alternate=0,reconnect=0,rearmed=0,disabled_preserved=0,reported_disabled_rearmed=0,native_steps=0,serial_observations=0,post_reconnect_timer_checks=0,refused=0,first_continuation_pass=0,refusal_sites={},completed_reconnect=0,site_counts={"dd2c":0,"ddcb":0,"0031":0})
    for bank,rb,reported,runtime,armed,latch,alternate,mode,signal in itertools.product(range(2),range(4),*(range(2) for _ in range(7))):
        seeds={0x3422:0x12,0x3423:0x34,0:signal*2,0x7071:0x55,0x7203:0x55,0x7e24:latch,0x4c6d:reported,2:16}
        writable={0x7071,0x7203,0x7e24}
        b=Bus(tuple(Region(a,a,"reviewed synthetic reconnect fixture",reset=v,write_mask=255 if a in writable else 0) for a,v in sorted(seeds.items())))
        with CpuSession(CodeMap.image_view(image,bank,2),0xd2db,bus=b,ie_map=(),startup_latches="w2-return") as c:
            s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
            r[1]=0x6f;r[0x50]=rb<<3;r[0x18]=0x52
            i[0x20]=mode;i[0x22]=alternate*32;i[0x23]=runtime*4+armed*8
            i[0x3c:0x40]=bytes((1,2,3,4))
            initial=bytes(i[0x3c:0x40]);c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
            def entry(pc,stops=(0xffff,)):
                s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
                check(r[1]==0x6f,"unexpected initial SP")
                i[0x70:0x72]=b"\xff\xff";r[1]=0x71
                c.restore(replace(s,pc=pc,iram=bytes(i),sfr=bytes(r)))
                for _ in range(1000):
                    if c.pc in stops:
                        if c.pc==0xffff:check(c.state()["sfr"][1]==0x6f,"stack imbalance")
                        return c.pc
                    if c.pc==0xdcd9:
                        s=c.snapshot();r=bytearray(s.sfr)
                        r[0x18]|=2
                        c.restore(replace(s,sfr=bytes(r)))
                        counts["serial_observations"]+=1
                    step=c.step();counts["native_steps"]+=1
                    site=f"{step['pc']:04x}"
                    if step["reason"]=="ok" and site in counts["site_counts"]:
                        check(step["opcode"]==0x75,("unexpected site opcode",site))
                        a,v=(0xe8,3) if site=="0031" else (0x8d,0xf9 if site=="dd2c" else 0xf2)
                        check(c.state()["sfr"][a-128]==v,("site literal not stored",site))
                        counts["site_counts"][site]+=1
                    if step["reason"]!="ok":
                        return ("refusal",step["reason"],step["pc"],step["space"],step["address"],step["write"])
                raise AssertionError("budget")
            check(entry(0xd2db)==0xffff,"first continuation refused");i=c.state()["iram"]
            counts["first_continuation_pass"]+=1
            if alternate:
                check(i[0x68:0x6a]==b"\x12\x34","alternate selection")
                check(i[0x3c:0x40]==initial and b.values[0x7e24]==latch,"alternate preservation")
                counts["alternate"]+=1
            else:
                check(i[0x68:0x6a]==b"\xbb\x21","reconnect selection")
                stop=entry(0xbb21)
                if isinstance(stop,tuple):
                    check(stop[0]=="refusal" and stop[1]=="unmodeled-sfr" and stop[3]=="sfr" and stop[5] is True,("unexpected refusal",stop))
                    key=f"{stop[2]:04x}:{stop[4]:02x}"
                    counts["refusal_sites"][key]=counts["refusal_sites"].get(key,0)+1
                    cfg=f"mode{mode}_signal{signal}_runtime{runtime}_latch{latch}_armed{armed}"
                    counts.setdefault("refusal_configs",{})[cfg]=counts.setdefault("refusal_configs",{}).get(cfg,0)+1
                    counts["refused"]+=1;counts["cases"]+=1
                    continue
                i=c.state()["iram"]
                check(i[0x68:0x6a]==b"\x6a\x76","next selection")
                check(i[0x3c:0x40]==(bytes(4) if (reported if "--wrong-report-oracle" in sys.argv[2:] else runtime) else initial),"elapsed count")
                check(bool(i[0x23]&8)==bool(runtime or armed),"armed")
                check(b.values[0x7e24]==(1 if runtime else latch),"held")
                counts["reconnect"]+=1
                counts["completed_reconnect"]+=1
                counts["rearmed"]+=runtime
                counts["disabled_preserved"]+=1-runtime
                counts["reported_disabled_rearmed"]+=int(runtime and not reported)
                # Same CPU state, one separately invoked reviewed timer prefix.
                # No autonomous dispatch or external latch release asserted.
                before=i[0x3c:0x40];held=b.values[0x7e24]
                check(entry(0x6a99,(0x6b37,0x6b0b))==0x6b37,"unexpected timer expiry")
                check(c.state()["iram"][0x3c:0x40]==before and b.values[0x7e24]==held,"retained timer state")
                counts["post_reconnect_timer_checks"]+=1
            check(b.values[0x4c6d]==reported and bool(c.state()["iram"][0x23]&4)==bool(runtime),"report/runtime preservation")
            counts["cases"]+=1
    return counts

if __name__=="__main__":
    path=Path(sys.argv[1]);raw=verify_baseline(path)
    image=parse(raw)
    print(json.dumps({"baseline":BASELINE,"counts":run(image),"hardware_validated":False,"scope":"site-limited opaque 0x8d and 0xe8 writes in scratch-only CPU; fixed reviewed reconnect continuation with explicit observations and separate timer-prefix invocation"},sort_keys=True,separators=(",",":")))
