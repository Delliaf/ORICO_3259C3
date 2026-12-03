"""Original 7C7B flag one-shot and D903 bit07 across staged entries.

Explicit synthetic XDATA/soft-bit state only; no physical reconnect or
automatic event admission claimed. Uses pinned DIAG8r RootBus exact sites.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from foreground_gate_8r import RootBus

START,STOP,FLAG=0x7c7b,0x7cc0,0xd903
POINTERS=(0xc6ac,0x7f5d)
class FlagBus(RootBus):
    def _checked(self,op,a):
        if (self.pc,op,a)==(0xd906,"r",2):
            self.sites.append((self.pc,op,a));return
        return super()._checked(op,a)

def case(im,bank,rb,x2,x7058,soft,ptr,transition):
    assert not transition or x2==0
    code=im.code(bank,2)
    assert code[FLAG:FLAG+15]==bytes.fromhex("90 00 02 e0 30 e4 04 c2 07 c3 22 d2 07 d3 22")
    b=FlagBus(x2,x7058)
    with CpuSession(CodeMap.image_view(im,bank,2),START,bus=b,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        i[0x68:0x6a]=ptr.to_bytes(2,"big")
        i[0x20]=(i[0x20]&0x7f)|(soft<<7)
        r[1]=0x6f;r[0x50]=rb<<3;r[0x18]=0x52
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        steps=uart=0;events=0
        def enter(start,stop,budget=225):
            nonlocal steps,uart
            s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
            assert r[1]==0x6f,("not returned",hex(start),r[1])
            if stop==0xffff:
                i[0x70:0x72]=bytes((0xff,0xff))
                r[1]=0x71
            c.restore(replace(s,pc=start,iram=bytes(i),sfr=bytes(r)))
            trace=[]
            for _ in range(budget):
                if c.pc==stop:
                    assert c.state()["sfr"][1]==0x6f
                    return trace
                if c.pc==0xdcd9:
                    s=c.snapshot();r=bytearray(s.sfr)
                    r[0x18]|=2
                    c.restore(replace(s,sfr=bytes(r)))
                    uart+=1
                op=b.step(c)
                if op["reason"]!="ok":raise AssertionError(("strict native refusal",hex(start),op))
                trace.append(op["pc"]);steps+=1
            raise AssertionError(("budget",hex(start),hex(c.pc)))
        def gate():
            before=(c.state()["iram"][0x68:0x6a],dict(b.values),bool(c.state()["iram"][0x20]&0x80))
            trace=enter(START,STOP)
            accepted=0xdca2 in trace
            saved=not(b.values[2]&0x10) and (b.values[0x7058]&0x10)!=0 and not before[2]
            assert accepted==saved,("gate predicate",before[2],hex(b.values[2]),hex(b.values[0x7058]),accepted)
            if accepted:
                assert 0x7c99 in trace and 0x7cb0 in trace
                assert c.state()["iram"][0x20]&0x80
                assert c.state()["iram"][0x68:0x6a]==bytes((0xdb,6))
                assert (b.values[0x3422],b.values[0x3423])==tuple(before[0])
                assert c.state()["iram"][0x22]&0x20
            else:
                assert 0x7cb0 not in trace and 0xdca2 not in trace
                assert c.state()["iram"][0x68:0x6a]==before[0]
                assert (b.values[0x3422],b.values[0x3423])==(before[1][0x3422],before[1][0x3423])
            return int(accepted),int(bool(c.state()["iram"][0x20]&0x80))
        first=gate()
        second=gate()
        assert second[0]==0,("repeat unexpectedly saves",first,second)
        if transition:
            b.inject(((2,16),));events+=1
        trace=enter(FLAG,0xffff)
        assert trace[0]==FLAG and 0xd906 in trace and len(trace)>=5
        after_flag=int(bool(c.state()["iram"][0x20]&0x80))
        assert after_flag==int(not bool(b.values[2]&16)),("inverted D903 condition",b.values[2],after_flag)
        if "--wrong-flag-oracle" in sys.argv[2:]:
            assert after_flag==int(bool(b.values[2]&16)),"wrong D903 bit07 polarity"
        if transition:
            assert after_flag==0
            b.inject(((2,0),));events+=1
        third=gate()
        expected=int((b.values[2]&16)==0 and (b.values[0x7058]&16)!=0 and after_flag==0)
        assert third[0]==expected,("third gate",third,expected)
        assert b.values[0x7058]==x7058
        return dict(bank=bank,rb=rb,initial_x2=x2,x7058=x7058,soft7_initial=soft,prior_callback=f"{ptr:04x}",
                    event_transition=transition,gates=(first[0],second[0],third[0]),flag_after=after_flag,
                    original_steps=steps,synthetic_uart=uart,injected_events=events)
def compare(im):
    rows=[case(im,b,rb,x2,x58,soft,ptr,False)
        for b,rb,x2,x58,soft,ptr in itertools.product((0,1),range(4),(0,16),(4,20),(0,1),POINTERS)]
    transitions=[case(im,b,rb,0,20,soft,ptr,True)
        for b,rb,soft,ptr in itertools.product((0,1),range(4),(0,1),POINTERS)]
    assert len(rows)==128 and len(transitions)==32
    assert rows[:64]==[{**row,"bank":0} for row in rows[64:]]
    assert transitions[:16]==[{**row,"bank":0} for row in transitions[16:]]
    return dict(baseline=BASELINE,constant_input_cases=len(rows),transition_cases=len(transitions),
                total_cases=len(rows)+len(transitions),
                callback_shadows=sum(sum(row["gates"]) for row in rows),
                transition_shadows=sum(sum(row["gates"]) for row in transitions),
                third_gate_after_transition=sum(row["gates"][2] for row in transitions),
                source_d903_cases=len(rows)+len(transitions),
                native_original_steps=sum(row["original_steps"] for row in rows+transitions),
                controlled_external_events=sum(row["injected_events"] for row in rows+transitions),
                rows=rows,transitions=transitions,hardware_validated=False,
                scope="original W2 7C7B/D903 finite staged calls; no measured 7058 bit4 or real XDATA2 transition")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("--wrong-flag-oracle",action="store_true");args=p.parse_args()
    print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(",",":")))
