"""Original 7CAE foreground slice automatically clears/re-saves callback shadow.
Entry PC and old pointer are explicit observations; no physical host event.
"""
import argparse,itertools,json
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

START=0x7cb0;STOP=0x7cc0;VALUES=(0xc6ac,0x8618,0x7f5d)
SITES={(0xdd46,'w',0x3422),(0xdd48,'w',0x3423),(0xdca8,'w',0x3422),(0xdcab,'w',0x3423)}
class ExactBus(Bus):
    def __init__(self):
        super().__init__((Region(0x3422,0x3423,"explicit stock callback shadow; physical mapping unknown",reset=0x55),))
        self.pc=None;self.sites=[]
    def write(self,a,v):
        if (self.pc,'w',a) not in SITES:raise BusFault("unknown write")
        self.sites.append((self.pc,a,v))
        return super().write(a,v)
    def read(self,a):raise BusFault("no XDATA reads allowed in observed foreground suffix")
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None

def case(image,bank,rb,initial):
    b=ExactBus()
    with CpuSession(CodeMap.image_view(image,bank,2),START,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        raw=image.code(bank,2)
        assert raw[START:STOP]==bytes.fromhex("12 dd 40 af 69 ae 68 12 dc a2 75 68 db 75 69 06")
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x68:0x6a]=initial.to_bytes(2,"big")
        i[0x22]|=0x20
        r[1]=0x6f;r[0x50]=rb<<3
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        visited=[]
        for _ in range(30):
            if c.pc==STOP:break
            f=b.step(c)
            if f["reason"]!="ok":raise AssertionError(("refused",f))
            visited.append(f["pc"])
        else:raise AssertionError("budget")
        assert c.pc==STOP and c.state()["sfr"][1]==0x6f
        assert (c.state()["iram"][0x22]&0x20)==0x20
        assert c.state()["iram"][0x68:0x6a]==bytes((0xdb,0x06))
        assert (b.values[0x3422],b.values[0x3423])==(initial>>8,initial&255)
        assert b.sites==[(0xdd46,0x3422,0),(0xdd48,0x3423,0),(0xdca8,0x3422,initial>>8),(0xdcab,0x3423,initial&255)],b.sites
        assert 0xdd40 in visited and 0xdca2 in visited and 0x7cb3 in visited and 0x7cb7 in visited
        return {"bank":bank,"rb":rb,"previous_pointer":f"{initial:04x}","next_pointer":"db06",
                "saved_at":"3422/3423","steps":len(visited),
                "sites":[(hex(pc),hex(a),v) for pc,a,v in b.sites]}
def run(im):
    rows=[case(im,b,r,x) for b,r,x in itertools.product((0,1),range(4),VALUES)]
    assert len(rows)==24
    assert rows[:12]==[{**row,"bank":0} for row in rows[12:]]
    return {"baseline":BASELINE,"cases":len(rows),"shadow_saves":len(rows),"original_instructions":sum(x["steps"] for x in rows),
            "rows":rows,"scope":"explicit entry at original foreground 7CB0; DD40 and DCA2 called by actual original instructions; selected IRAM old callback; no normal reset-to-entry or hardware mapping","hardware_validated":False}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);args=p.parse_args()
    print(json.dumps(run(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
