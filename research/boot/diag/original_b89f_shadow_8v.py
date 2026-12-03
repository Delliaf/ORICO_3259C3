"""Original B89F D903 carry gate -> optional DD40 callback shadow cancel.

All PC transitions are original W2 native instructions. XDATA0002 is an
explicit simulated observation. No physical reconnect event, Flash write or
real board power/restore operation is involved.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

START=0xb89f
X2=(0,0x10,0xef,0xff)
POINTERS=(0xc6ac,0x7f5d,0x55aa)
ALLOWED={(0xd906,'r',2),(0xdd46,'w',0x3422),(0xdd48,'w',0x3423)}
class ExactBus(Bus):
    def __init__(self,x2,ptr):
        super().__init__((Region(2,2,"explicit firmware event byte; synthetic",reset=x2,write_mask=0),
                          Region(0x3422,0x3422,"callback shadow high; synthetic seed",reset=ptr>>8),
                          Region(0x3423,0x3423,"callback shadow low; synthetic seed",reset=ptr&255)))
        self.pc=None;self.sites=[]
    def read(self,a):
        if (self.pc,'r',a) not in ALLOWED:raise BusFault("unknown read site")
        self.sites.append((self.pc,'r',a))
        return super().read(a)
    def write(self,a,v):
        if (self.pc,'w',a) not in ALLOWED:raise BusFault("unknown write site")
        self.sites.append((self.pc,'w',a,v))
        return super().write(a,v)
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None
def one(im,bank,rb,x2,ptr,initial_bit,initial_bit07):
    code=im.code(bank,2)
    assert code[START:START+5]==bytes.fromhex("12 d9 03 50 0d")
    assert code[0xdd40:0xdd4a]==bytes.fromhex("c2 15 e4 90 34 22 f0 a3 f0 22")
    b=ExactBus(x2,ptr)
    with CpuSession(CodeMap.image_view(im,bank,2),START,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x22]=(i[0x22]&~0x20)|(initial_bit<<5)
        i[0x20]=(i[0x20]&~0x80)|(initial_bit07<<7)
        r[1]=0x6f;r[0x50]=rb<<3
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        visits=[];target=0xb8a7 if not(x2&16) else 0xb8b1
        for _ in range(24):
            if c.pc==target:break
            op=b.step(c)
            if op["reason"]!="ok":raise AssertionError(("strict denied",op,hex(c.pc)))
            visits.append(op["pc"])
        else:raise AssertionError(("budget",hex(c.pc),hex(target)))
        canceled=not bool(x2&16)
        if "--wrong-cancel-polarity" in sys.argv[2:]:canceled=not canceled
        ir=c.state()["iram"]
        assert bool(0xdd40 in visits)==canceled,("DD40 conditional branch",hex(x2),visits,canceled)
        if canceled:
            assert ir[0x22]&0x20==0
            assert (b.values[0x3422],b.values[0x3423])==(0,0)
            assert b.sites==[(0xd906,'r',2),(0xdd46,'w',0x3422,0),(0xdd48,'w',0x3423,0)]
        else:
            assert bool(ir[0x22]&0x20)==bool(initial_bit)
            assert (b.values[0x3422],b.values[0x3423])==(ptr>>8,ptr&255)
            assert b.sites==[(0xd906,'r',2)]
        assert bool(ir[0x20]&0x80)==(not bool(x2&16))
        assert bool(c.state()["sfr"][0x50]&0x80)==(not bool(x2&16))
        assert c.state()["sfr"][1]==0x6f
        return dict(view=bank,register_bank=rb,xdata2=f"{x2:02x}",seed_shadow=f"{ptr:04x}",
                    initial_callback_bit15=initial_bit,initial_soft_bit07=initial_bit07,
                    canceled=canceled,stop=f"{target:04x}",native_instructions=len(visits),
                    read_write_sites=len(b.sites))
def compare(im):
    rows=[one(im,b,rb,x2,ptr,bit,bit07)
          for b,rb,x2,ptr,bit,bit07 in itertools.product((0,1),range(4),X2,POINTERS,(0,1),(0,1))]
    assert len(rows)==384
    assert rows[:192]==[{**r,"view":0} for r in rows[192:]]
    return dict(baseline=BASELINE,cases=len(rows),
                stock_caller_b89f="b89f",helper_d903="d903",cancel_d_d40="dd40",
                canceled=sum(r["canceled"] for r in rows),
                preserved=sum(not r["canceled"] for r in rows),
                total_original_instructions=sum(r["native_instructions"] for r in rows),
                rows=rows,hardware_validated=False,
                scope="original native B89F LCALL D903 JNC carries to DD40 in bounded synthetic XDATA2 states; not natural event ingress or physical protection completion")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
    p.add_argument("--wrong-cancel-polarity",action="store_true");args=p.parse_args()
    print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
