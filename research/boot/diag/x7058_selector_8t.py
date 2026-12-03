"""Original 8628-8650 W2 XDATA7058 bit4 consumer -> 4FF8 -> 3463/7CD8.
Inputs: owner historic diagnostic byte0x54; bit4-cleared counterfactual 0x44;
old0x14 fixture. Other 4FF9 inputs separately controlled, not physical.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault
from historical_bit4_8t import load_historical

START,STOP=0x8628,0x8651
SITES={(0x862b,'r',0x7058),(0x8633,'w',0x4ff8),(0x863b,'w',0x4ff8),
       (0x863f,'r',0x4ff9),(0x8647,'r',0x4ff8),
       (0x864c,'w',0x3463),(0x8650,'w',0x7cd8)}
class SelectorBus(Bus):
    def __init__(self,x58,x49):
        super().__init__((Region(0x3463,0x3463,'original derived state, unknown hardware owner',reset=0x55),
                          Region(0x4ff8,0x4ff8,'bounded selector writable byte',reset=0xaa),
                          Region(0x4ff9,0x4ff9,'independent explicit nibble input',reset=x49,write_mask=0),
                          Region(0x7058,0x7058,'historical owner MMIO observation for input only',reset=x58,write_mask=0),
                          Region(0x7cd8,0x7cd8,'derived logging/staging byte',reset=0x55)))
        self.pc=None;self.sites=[]
    def _allowed(self,op,a):
        if (self.pc,op,a) not in SITES:raise BusFault('unknown original MMIO site')
        self.sites.append((self.pc,op,a))
    def read(self,a):
        self._allowed('r',a);return super().read(a)
    def write(self,a,v):
        self._allowed('w',a);return super().write(a,v)
    def step(self,c):
        assert self.pc is None
        self.pc=c.pc
        try:return c.step()
        finally:self.pc=None
def one(im,bank,rb,x58,x49):
    code=im.code(bank,2)
    assert code[START:START+7]==bytes.fromhex('90 70 58 e0 30 e4 07')
    assert code[0x8649:0x8651]==bytes.fromhex('90 34 63 f0 90 7c d8 f0')
    bus=SelectorBus(x58,x49)
    with CpuSession(CodeMap.image_view(im,bank,2),START,bus=bus,ie_map=(),startup_latches="w2-reconnect") as c:
        s=c.snapshot();r=bytearray(s.sfr)
        r[1]=0x6f;r[0x50]=rb<<3
        c.restore(replace(s,sfr=bytes(r)))
        trace=[]
        for _ in range(32):
            if c.pc==STOP:break
            op=bus.step(c)
            if op["reason"]!="ok":raise AssertionError(('native strict',op))
            trace.append(op["pc"])
        else:raise AssertionError(('budget',hex(c.pc)))
        assert c.pc==STOP and c.state()['sfr'][1]==0x6f
        sel=0 if x58&0x10 else 1
        derived=((x49&0x0f)<<4)|sel
        assert bus.values[0x4ff8]==sel,(x58,sel,bus.values)
        assert bus.values[0x3463]==bus.values[0x7cd8]==derived
        assert bus.values[0x7058]==x58 and bus.values[0x4ff9]==x49
        expect=[(0x862b,'r',0x7058),
                (0x8633,'w',0x4ff8) if sel==0 else (0x863b,'w',0x4ff8),
                (0x863f,'r',0x4ff9),(0x8647,'r',0x4ff8),
                (0x864c,'w',0x3463),(0x8650,'w',0x7cd8)]
        assert bus.sites==expect, (x58,x49,bus.sites,expect)
        return dict(bank=bank,rb=rb,x58=f'{x58:02x}',other_4ff9=f'{x49:02x}',
                    selected_4ff8=sel,combined_3463=derived,combined_7cd8=derived,
                    original_instructions=len(trace))
def compare(im,observed):
    assert observed==0x54
    values={"owner_byte":observed,"bit4_clear_counterfactual":observed&~16,
            "legacy_diagsynthetic":0x14}
    groups={}
    for name,value in values.items():
        rows=[one(im,b,r,value,a) for b,r,a in itertools.product((0,1),range(4),(0,3,0xa5,0xf0,0xff))]
        assert len(rows)==40
        assert rows[:20]==[{**row,"bank":0} for row in rows[20:]]
        groups[name]=dict(input=f'{value:02x}',cases=len(rows),
             selector_zero=sum(x["selected_4ff8"]==0 for x in rows),
             selector_one=sum(x["selected_4ff8"]==1 for x in rows),
             combined_examples={x["other_4ff9"]:x["combined_3463"] for x in rows},
             native_instructions=sum(x["original_instructions"] for x in rows))
    assert groups["owner_byte"]["combined_examples"]==groups["legacy_diagsynthetic"]["combined_examples"]
    assert all(groups["owner_byte"]["combined_examples"][x]+1==groups["bit4_clear_counterfactual"]["combined_examples"][x] for x in groups["owner_byte"]["combined_examples"])
    return dict(baseline=BASELINE,historical_mmio_byte=f'{observed:02x}',contexts=groups,
                total_cases=sum(g["cases"] for g in groups.values()),total_native_instructions=sum(g["native_instructions"] for g in groups.values()),
                physical_4ff9_value_qualified=False,normal_entry_to_8628_proven=False,
                hardware_retested=False,physical_reconnect_proven=False,
                scope="original W2 PC8628 bounded producer and site-specific derived 4FF8/3463/7CD8 under owner non-atomic 7058 byte; independent 4FF9 values hypothetical")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path);p.add_argument("bench_json",type=Path)
    p.add_argument("--wrong-selector-oracle",action="store_true")
    args=p.parse_args()
    observed,_=load_historical(args.bench_json)
    j=compare(parse(verify_baseline(args.archive)),observed)
    if args.wrong_selector_oracle:
        assert j["contexts"]["owner_byte"]["selector_one"]==40,"wrong claim owner byte selects 4FF8=1"
    print(json.dumps(j,sort_keys=True,separators=(",",":")))
if __name__=="__main__":main()
