"""Original W2 saved callback roundtrip and cancellation, native ABI15.
Only finite explicitly staged original function entries and XDATA sites.
Not a physical persistent backup, real IRQ or autonomous reconnect test.
"""
import argparse,json,itertools,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

PRODUCERS=(0x4a48,0xb8c9,0xc75d,0xc787,0xce04,0xdd89)
DISPATCH=0x7ccf
STORE=0xdca2
RESTORE=0xda0e
CLEAR=0xdd40
SAVE_TARGETS=(0xdf58,0x6a76,0x1234)
SITES={(0xdca8,'w',0x3422),(0xdcab,'w',0x3423),
       (0xda13,'r',0x3422),(0xda16,'r',0x3423),
       (0xdd46,'w',0x3422),(0xdd48,'w',0x3423)}
def check(ok,thing):
    if not ok:raise AssertionError(thing)
class ContractBus(Bus):
    def __init__(self):
        super().__init__((Region(0x3422,0x3423,"explicit observed W2 callback shadow; physical mapping unknown",reset=0),))
        self.pc=None;self.sites=[]
    def _allow(self,op,a):
        if (self.pc,op,a) not in SITES:raise BusFault("unqualified address or instruction site")
        self.sites.append((self.pc,op,a))
    def read(self,a):
        self._allow('r',a);return super().read(a)
    def write(self,a,v):
        self._allow('w',a);return super().write(a,v)
    def step(self,c):
        if self.pc is not None:raise AssertionError("nested CPU")
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None

def case(image,bank,rb,producer,target,cancel):
    raw=image.code(bank,2)
    assert raw[STORE:STORE+11]==bytes.fromhex("d2 15 90 34 22 ee f0 a3 ef f0 22")
    assert raw[RESTORE:RESTORE+14]==bytes.fromhex("c2 15 90 34 22 e0 fe a3 e0 8e 68 f5 69 22")
    assert raw[CLEAR:CLEAR+10]==bytes.fromhex("c2 15 e4 90 34 22 f0 a3 f0 22")
    assert raw[producer:producer+6]==bytes.fromhex("75 68 d2 75 69 db")
    b=ContractBus()
    with CpuSession(CodeMap.image_view(image,bank,2),bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        r[1]=0x6f;r[0x50]=rb<<3;r[0x18]=0x52
        i[rb*8+6]=target>>8;i[rb*8+7]=target&255
        # Some producer suffixes re-use chosen bank registers, but the
        # original saved shadow must precede that usage.
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        steps=uart=0;execution=[]
        def entry(pc,stop=0xffff,budget=128):
            nonlocal steps,uart
            s=c.snapshot();r=bytearray(s.sfr);i=bytearray(s.iram)
            check(r[1]==0x6f,("caller SP",hex(pc),r[1]))
            i[0x70:0x72]=bytes((0xff,0xff))
            r[1]=0x71
            c.restore(replace(s,pc=pc,iram=bytes(i),sfr=bytes(r)))
            pcs=[]
            for _ in range(budget):
                if c.pc==stop:
                    if stop==0xffff:check(c.state()["sfr"][1]==0x6f,("RET SP",hex(pc)))
                    return pcs
                if c.pc==0xdcd9:
                    s=c.snapshot();r=bytearray(s.sfr)
                    r[0x18]|=2
                    c.restore(replace(s,sfr=bytes(r)))
                    uart+=1
                f=b.step(c)
                check(f['reason']=='ok',("original stopped",hex(pc),f))
                pcs.append(f['pc']);steps+=1
            raise AssertionError(("instruction budget",hex(pc),hex(c.pc)))
        # Save R6:R7 into original XDATA shadow and set bit15.
        a=entry(STORE)
        check(a==[0xdca2,0xdca4,0xdca7,0xdca8,0xdca9,0xdcaa,0xdcab,0xdcac],a)
        check(c.state()['iram'][0x22]&0x20,"bit15 not set")
        check((b.values[0x3422],b.values[0x3423])==(target>>8,target&255),"shadow store mismatch")
        if cancel:
            entry(CLEAR)
            check(not c.state()['iram'][0x22]&0x20,"bit15 not cleared after cancel")
            check((b.values[0x3422],b.values[0x3423])==(0,0),"shadow not cleared")
        entry(producer,stop=0xffff,budget=36)
        check(c.state()['iram'][0x68:0x6a]==bytes((0xd2,0xdb)),"producer did not select D2DB")
        # From actual 7CCF/5AE6 dispatcher into D2DB and through its body.
        a=entry(DISPATCH,stop=0x7cdd,budget=80)
        check(0x5aeb in a and 0xd2db in a,("original dispatch not visited",a))
        if cancel:
            check(RESTORE not in a,"unexpected saved restore on cleared bit15")
            check(c.state()['iram'][0x68:0x6a]==bytes((0xbb,0x21)),"cancelled path did not choose BB21")
            check(not c.state()['iram'][0x22]&0x20,"bit15 unexpectedly set")
        else:
            check(RESTORE in a,"saved restore not reached")
            check(c.state()['iram'][0x68:0x6a]==target.to_bytes(2,'big'),"saved callback not recovered")
            check(not c.state()['iram'][0x22]&0x20,"bit15 not consumed")
            check((b.values[0x3422],b.values[0x3423])==(target>>8,target&255),"read changed shadow")
        # Actual original next dispatcher. Stop exactly at original target;
        # do not execute arbitrary saved callback or claim it safe.
        want=(target if "--wrong-cancel-oracle" in sys.argv[2:] else 0xbb21) if cancel else target
        check(c.state()['iram'][0x68:0x6a]==want.to_bytes(2,'big'),
              ("effective callback oracle",hex(want),c.state()['iram'][0x68:0x6a].hex()))
        s=c.snapshot();r=bytearray(s.sfr)
        check(r[1]==0x71,("first dispatcher selected continuation",r[1]))
        # Second synthetic foreground entry, not continuous normal main loop.
        r[1]=0x6f
        c.restore(replace(s,sfr=bytes(r)))
        a2=entry(DISPATCH,stop=want,budget=18)
        check(0x5aeb in a2 and c.pc==want,("next dispatch target",hex(want),a2))
        if not cancel and target==0xdf58:
            # Original DF58 is an actual RET, unlike other saved targets.
            final=b.step(c)
            check(final["reason"]=="ok" and final["opcode"]==0x22 and
                  c.pc==0x7cdd and c.state()["sfr"][1]==0x71,
                  ("restored original RET did not unwind",final,hex(c.pc)))
            steps+=1
        expected=[(0xdca8,'w',0x3422),(0xdcab,'w',0x3423)]
        if cancel: expected.extend(((0xdd46,'w',0x3422),(0xdd48,'w',0x3423)))
        else: expected.extend(((0xda13,'r',0x3422),(0xda16,'r',0x3423)))
        check(b.sites==expected,("unexpected XDATA",b.sites,expected))
        return {"bank":bank,"rb":rb,"source":hex(producer),"saved":hex(target),"cancel":cancel,
                "result_callback":hex(want),"steps":steps,"uart_injections":uart,
                "observed_xdata":[(hex(p),op,hex(a)) for p,op,a in b.sites]}
def compare(image):
    all_rows=[]
    for bank,rb,producer,target,cancel in itertools.product((0,1),range(4),PRODUCERS,SAVE_TARGETS,(False,True)):
        all_rows.append(case(image,bank,rb,producer,target,cancel))
    assert len(all_rows)==288
    import hashlib
    assert all_rows[:len(all_rows)//2]==[{**row,"bank":0} for row in all_rows[len(all_rows)//2:]]
    return {"baseline":BASELINE,"cases":len(all_rows),"save_restore":sum(not r["cancel"] for r in all_rows),
            "save_cancel":sum(r["cancel"] for r in all_rows),
            "total_original_instructions":sum(r["steps"] for r in all_rows),
            "total_modeled_uart_ti":sum(r["uart_injections"] for r in all_rows),
            "rows":all_rows,"hardware_validated":False,
            "scope":"original DCA2 shadow save, optional original DD40 clear, six original literal producer entries, 7CCF/5AE6/D2DB/DA0E and next explicit 7CCF; nonphysical staged entries"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("--wrong-cancel-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
