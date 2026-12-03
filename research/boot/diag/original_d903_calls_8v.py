"""DIAG.8v stock W2 direct caller provenance for D903 software bit07 helper.

Original four real LCALL source PCs, real native LCALL/RET stack, exact XDATA2
read only at D906, no peripheral/USB/IRQ/external-event modeling.
"""
import argparse,itertools,json,sys
from collections import Counter
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

CALLS=(0x7f7c,0x917e,0xb89f,0xb8ba)
X2=(0,0x10,0xef,0xff)
FLAG=0xd903
class CallBus(Bus):
    def __init__(self,x2):
        super().__init__((Region(2,2,"explicit isolated original D903 ACC.4 read, no physical signal",reset=x2,write_mask=0),))
        self.pc=None;self.sites=[]
    def read(self,a):
        if (self.pc,a)!=(0xd906,2):
            raise BusFault("unknown read site")
        self.sites.append((self.pc,"read",a))
        return super().read(a)
    def write(self,a,v):
        raise BusFault("write disallowed")
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None
def one(im,bank,call,x2,rb,initial_bit):
    code=im.code(bank,2)
    assert code[call:call+3]==bytes((0x12,0xd9,0x03)),("expected literal call",hex(call))
    assert code[FLAG:FLAG+15]==bytes.fromhex("90 00 02 e0 30 e4 04 c2 07 c3 22 d2 07 d3 22")
    b=CallBus(x2)
    with CpuSession(CodeMap.image_view(im,bank,2),call,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x20]=(i[0x20]&0x7f)|(initial_bit<<7)
        r[1]=0x6f;r[0x50]=rb<<3
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        old=c.snapshot();sites=[];steps=0
        for _ in range(12):
            if c.pc==call+3:break
            op=b.step(c)
            assert op["reason"]=="ok",op
            sites.append(op["pc"]);steps+=1
        else:raise AssertionError("bounded native return not reached")
        state=c.state();r=state["sfr"];i=state["iram"]
        expected=int(not(x2&0x10))
        if "--wrong-bit-polarity" in sys.argv[2:]:expected=1-expected
        assert int(bool(i[0x20]&0x80))==expected,("original caller software bit07",hex(call),hex(x2),expected)
        assert int(bool(r[0x50]&0x80))==expected,("carry return",hex(call),hex(x2),expected)
        assert r[1]==0x6f and c.pc==call+3,("stack returned",hex(call),r[1],c.pc)
        assert b.sites==[(0xd906,"read",2)],b.sites
        assert sites[0]==call and FLAG in sites and (0xd90d in sites or 0xd911 in sites)
        # Execute actual next conditional branch in the *original* caller.
        branch=call+3
        assert code[branch] in (0x40,0x50) and code[branch+1]<0x80
        is_jc=code[branch]==0x40
        take=bool(expected) if is_jc else not bool(expected)
        next_pc=branch+2+(code[branch+1] if take else 0)
        if "--wrong-branch-oracle" in sys.argv[2:]:next_pc=branch+2+(code[branch+1] if not take else 0)
        op=b.step(c)
        assert op["reason"]=="ok" and op["pc"]==branch and c.pc==next_pc,("original caller branch",hex(call),hex(x2),op,c.pc,next_pc)
        assert c.state()["sfr"][1]==0x6f
        # Native caller-return behavior, no execution of branch destination.
        return dict(view=bank,caller_pc=f"{call:04x}",return_pc=f"{call+3:04x}",xdata2=f"{x2:02x}",
                    register_bank=rb,initial_bit07=initial_bit,
                    resulting_bit07=expected,carry=int(bool(r[0x50]&0x80)),original_instructions=steps+1,
                    actual_target_entry=f"{sites[1]:04x}",native_stack_restored=True,
                    branch_opcode="JC" if is_jc else "JNC",branch_taken=take,
                    branch_destination=f"{c.pc:04x}")
def compare(im):
    rows=[one(im,b,call,x2,rb,bit)
        for b,call,x2,rb,bit in itertools.product((0,1),CALLS,X2,range(4),(0,1))]
    assert len(rows)==256
    assert rows[:128]==[{**r,"view":0} for r in rows[128:]]
    return dict(baseline=BASELINE,cases=len(rows),direct_original_caller_sites=[f"{c:04x}" for c in CALLS],
                original_steps=sum(r["original_instructions"] for r in rows),
                xdata2_bit4_clear=sum(r["resulting_bit07"]==1 for r in rows),
                xdata2_bit4_set=sum(r["resulting_bit07"]==0 for r in rows),
                checked_native_return_stacks=len(rows),cpu_views_equal=True,rows=rows,
                hardware_validated=False,scope="exact original W2 four literal callsites through D903 and original return to caller; manually selected entry PC, XDATA2 and initial bit07; no natural IRQ/event")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
    p.add_argument("--wrong-bit-polarity",action="store_true")
    p.add_argument("--wrong-branch-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
