"""Original 7C7B foreground gate -> 7CB0 shadow lifecycle, native W2.
Explicit isolated entry and synthetic XDATA/soft-bit observations only.
"""
import argparse,json,itertools
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

START=0x7c7b;STOP=0x7cc0
CALLBACK=(0xc6ac,0x7f5d)
EXPECTED_SITES={(0x7c7e,'r',0x0002),(0x7c85,'r',0x7054),(0x7c88,'w',0x7054),
                (0x7c8e,'w',0x7c04),(0x7c92,'r',0x7058),
                (0xdd46,'w',0x3422),(0xdd48,'w',0x3423),
                (0xdca8,'w',0x3422),(0xdcab,'w',0x3423)}
class RootBus(Bus):
    def __init__(self,x2,x7058):
        regs=(Region(2,2,"explicit external observation, not physical host",reset=x2,write_mask=0),
              Region(0x3422,0x3423,"callback shadow, physical mapping unknown",reset=0x55),
              Region(0x7054,0x7054,"explicit prior report-side value",reset=0xfb),
              Region(0x7058,0x7058,"explicit experimental external bit4",reset=x7058,write_mask=0),
              Region(0x7c04,0x7c04,"bounded original write",reset=0))
        super().__init__(regs);self.pc=None;self.sites=[]
    def _checked(self,op,a):
        if (self.pc,op,a) not in EXPECTED_SITES:raise BusFault("unknown original XDATA site")
        self.sites.append((self.pc,op,a))
    def read(self,a):
        self._checked('r',a);return super().read(a)
    def write(self,a,v):
        self._checked('w',a);return super().write(a,v)
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None

def case(im,bank,rb,x2,x7058,soft7,callback):
    b=RootBus(x2,x7058)
    with CpuSession(CodeMap.image_view(im,bank,2),START,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x68:0x6a]=callback.to_bytes(2,'big')
        i[0x20]=soft7<<7
        r[1]=0x6f;r[0x50]=rb<<3;r[0x18]=0x52
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        steps=uart=0;sites=[]
        for _ in range(220):
            if c.pc==STOP:break
            if c.pc==0xdcd9:
                s=c.snapshot();r=bytearray(s.sfr);r[0x18]|=2
                c.restore(replace(s,sfr=bytes(r)));uart+=1
            f=b.step(c)
            if f['reason']!='ok':raise AssertionError(("boundary",x2,x7058,soft7,f))
            steps+=1;sites.append(f['pc'])
        else:raise AssertionError(("budget",hex(c.pc)))
        assert c.pc==STOP and c.state()['sfr'][1]==0x6f
        saved=(x2&16)==0 and (x7058&16)!=0 and not soft7
        if saved:
            assert 0x7cb0 in sites and 0xdca2 in sites
            assert c.state()['iram'][0x68:0x6a]==bytes((0xdb,0x06))
            assert c.state()['iram'][0x22]&0x20
            assert (b.values[0x3422],b.values[0x3423])==(callback>>8,callback&255)
            assert b.sites[-4:]==[(0xdd46,'w',0x3422),(0xdd48,'w',0x3423),
                                   (0xdca8,'w',0x3422),(0xdcab,'w',0x3423)]
        else:
            assert 0x7cb0 not in sites and 0xdca2 not in sites
            assert c.state()['iram'][0x68:0x6a]==callback.to_bytes(2,'big')
            assert (b.values[0x3422],b.values[0x3423])==(0x55,0x55)
            assert not c.state()['iram'][0x22]&0x20
        return dict(bank=bank,rb=rb,x2=x2,x7058=x7058,soft7=soft7,
                    initial=f"{callback:04x}",shadow=saved,steps=steps,uart=uart,
                    xdata_sites=[(f"{p:04x}",op,f"{a:04x}") for p,op,a in b.sites])
def run(im):
    selection=((0,0x14,0),(0,4,0),(16,0x14,0),(0,0x14,1))
    rows=[case(im,b,r,x2,x58,soft,ptr) for b,r,(x2,x58,soft),ptr in itertools.product((0,1),range(4),selection,CALLBACK)]
    assert len(rows)==64
    assert rows[:32]==[{**row,"bank":0} for row in rows[32:]]
    return {"baseline":BASELINE,"cases":len(rows),"saves":sum(r['shadow'] for r in rows),
            "skips":sum(not r['shadow'] for r in rows),
            "total_original_instructions":sum(r['steps'] for r in rows),
            "synthetic_uart_ti":sum(r['uart'] for r in rows),
            "rows":rows,"scope":"explicit entry original 7C7B, xdata2 and xdata7058 and software bit07 observations; one synthetic 7058 bit4=1 candidate unverified physically","hardware_validated":False}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);args=p.parse_args()
    print(json.dumps(run(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
