"""Original W2 0xCB23 calls C86E: exact read-modify-write 7058 proof.
Offline verified image, finite native CPU/Bus, no physical peripheral model.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline, BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

START=0xcb23
STOP=0xcb26
XREG=(0x7054,0x7055,0x7056,0x7058,0x7059)
READS={(0xc871,0x7054),(0xc876,0x7055),(0xc87b,0x7056),(0xc87f,0x7056),
       (0xc886,0x7059),(0xc88d,0x7058)}
WRITES={(0xc874,0x7054),(0xc879,0x7055),(0xc87e,0x7056),
        (0xc882,0x7056),(0xc889,0x7059),(0xc890,0x7058)}
class SiteBus(Bus):
    def __init__(self,initial):
        super().__init__(tuple(Region(a,a,"explicit native W2 RMW fixture; not physical MMIO",reset=initial[a]) for a in XREG))
        self.pc=None;self.sites=[]
    def _check(self,op,a):
        if (self.pc,a) not in (READS if op=="r" else WRITES):
            raise BusFault("unknown original XDATA site")
        self.sites.append((self.pc,op,a))
    def read(self,a):
        self._check("r",a);return super().read(a)
    def write(self,a,v):
        self._check("w",a);return super().write(a,v)
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None
def one(im,bank,rb,x58,seed):
    code=im.code(bank,2)
    assert code[START:START+3]==bytes.fromhex("12 c8 6e")
    assert code[0xc88a:0xc892]==bytes.fromhex("90 70 58 e0 44 04 f0 22")
    inp={0x7054:seed,0x7055:seed^0x55,0x7056:seed^0xff,0x7058:x58,0x7059:seed^0xaa}
    bus=SiteBus(inp)
    with CpuSession(CodeMap.image_view(im,bank,2),START,bus=bus,ie_map=(),startup_latches="w2-reconnect") as cpu:
        s=cpu.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x70:0x72]=bytes((0xff,0xff))
        r[1]=0x71;r[0x50]=rb<<3
        cpu.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        steps=[]
        for _ in range(50):
            if cpu.pc==STOP:break
            op=bus.step(cpu)
            if op["reason"]!="ok":raise AssertionError(("CPU",hex(cpu.pc),op))
            steps.append(op["pc"])
        else:raise AssertionError(("budget",hex(cpu.pc)))
        assert 0xc86e in steps and 0xc890 in steps and 0xc891 in steps
        assert cpu.state()["sfr"][1]==0x71
        exp={0x7054:seed&0xfb,0x7055:(seed^0x55)&0x5f,
             0x7056:((seed^0xff)|1)&0xfb,0x7058:x58|4,
             0x7059:(seed^0xaa)&0x7f}
        assert bus.values==exp,(inp,exp,bus.values)
        assert bus.sites==[(pc,op,a) for pc,op,a in [
            (0xc871,'r',0x7054),(0xc874,'w',0x7054),
            (0xc876,'r',0x7055),(0xc879,'w',0x7055),
            (0xc87b,'r',0x7056),(0xc87e,'w',0x7056),
            (0xc87f,'r',0x7056),(0xc882,'w',0x7056),
            (0xc886,'r',0x7059),(0xc889,'w',0x7059),
            (0xc88d,'r',0x7058),(0xc890,'w',0x7058)]],bus.sites
        assert ((bus.values[0x7058]^x58)&0x10)==0
        if "--wrong-bit4-oracle" in sys.argv[2:]:
            assert bool(bus.values[0x7058]&0x10)!=bool(x58&0x10),"wrong inferred hardware bit4 writer"
        return dict(bank=bank,register_bank=rb,initial_x7058=x58,initial_other_seed=seed,
                    result_x7058=bus.values[0x7058],original_steps=len(steps),
                    xdata_accesses=len(bus.sites))
def compare(im):
    xvalues=(0,4,0x10,0x14,0x80,0xff)
    rows=[one(im,b,rb,x,seed) for b,rb,x,seed in itertools.product((0,1),range(4),xvalues,(0,0x5a,0xff))]
    assert len(rows)==144
    assert rows[:72]==[{**row,"bank":0} for row in rows[72:]]
    return dict(baseline=BASELINE,cases=len(rows),
                preserved_bit4=len(rows),
                changed_bit4=0,
                initial_bit4_clear=sum(not(row["initial_x7058"]&16) for row in rows),
                initial_bit4_set=sum(bool(row["initial_x7058"]&16) for row in rows),
                original_steps=sum(row["original_steps"] for row in rows),
                result_rows=rows,hardware_validated=False,
                scope="original CB23->C86E exact byte writes, all XDATA initial bytes explicit; no physical origin of bit4 or ordinary caller")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("--wrong-bit4-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
