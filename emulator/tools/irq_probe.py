"""Original W2 IRQ entry probes, explicitly injected sources, no silicon map.

The binding numbers below are fixture choices, not discovered IRQ assignments.
All executable bytes come from a verified owner-local original.
"""
import argparse
from dataclasses import replace
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.bus import Bus

# Phase19 vector/prologue anchors and independently observed first bus faults.
VECTORS=(
    (0x0003,0x976a,0x9777,0x977a,0x000e,True,0),
    (0x0013,0x7391,0x739e,0x73a1,0x7000,True,2),
    (0x003b,0x6e5d,0x6e6a,0x6e6d,0x5004,True,3),
    (0x0043,0x8721,0x8729,0x872c,0x7ce0,False,4),
)
RETURN=0xcf3e  # known mapped original PC, not an asserted interrupted context

def one(code,vector,regbank,seed):
    v,entry,end,stop,address,bank_switch,bit=vector
    irq=Interrupts([IRQ(v,0,'injected')])
    bus=Bus()
    with CpuSession(code,RETURN,irq=irq,bus=bus,ie_map=(('injected',bit),)) as cpu:
        s=cpu.snapshot()
        regs=bytearray(s.sfr)
        regs[1]=0x6f;regs[0x60]=seed;regs[0x70]=seed^0x73
        regs[2]=seed^0x12;regs[3]=seed^0x34
        regs[0x50]=0x80|(regbank<<3)|(seed.bit_count()&1)
        initial_psw=regs[0x50]
        # Request remains pending while EA=0.
        regs[0x28]=1<<bit
        cpu.restore(replace(s,sfr=bytes(regs)))
        irq.request('injected')
        initial=cpu.snapshot()
        regs[0x28]|=0x80
        cpu.restore(replace(initial,sfr=bytes(regs)))
        start=cpu.snapshot()
        enter=cpu.step()
        assert enter.get('event')=='irq-entry' and cpu.pc==v
        assert bus.tick==0 and irq.active==['injected']
        assert cpu.step()['reason']=='ok' and cpu.pc==entry
        pre=cpu.run(16,breakpoints=(end,),trace=True)
        assert pre['stop']=='breakpoint' and cpu.pc==end,pre
        st=cpu.state()
        saved=bytes([RETURN&255,RETURN>>8,seed])
        if bank_switch:saved+=bytes([seed^0x73])
        saved+=bytes([seed^0x34,seed^0x12,initial_psw])
        assert st['iram'][0x70:0x70+len(saved)]==saved
        assert st['sfr'][1]==0x6f+len(saved)
        assert st['sfr'][0x50]==(8|(seed.bit_count()&1) if bank_switch else initial_psw)
        assert irq.active==['injected'] and not bus.trace
        r=cpu.run(16,trace=True)
        assert r['stop']=='trap' and cpu.pc==stop,r
        f=r['last']
        assert (f['reason'],f['address'])==('unmodeled-xdata',address),f
        final=cpu.snapshot()
        cpu.restore(start)
        rerun=cpu.run(32,trace=True)
        assert rerun['stop']=='trap' and cpu.snapshot()==final
        assert irq.active==['injected']
        return {'vector':v,'handler_pc':entry,'prologue_end_pc':end,'fault':f,
                'sp':st['sfr'][1],'prologue_steps':pre['steps'],
                'instructions_before_fault':rerun['steps'],
                'injected_ie_bit':bit,'replay':True}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    banks=[]
    for bank in (0,1):
        m=CodeMap.image_view(image,bank,2)
        rows=[]
        for vector in VECTORS:
            n=0
            reference=None
            for regbank,seed in itertools.product(range(4),(0,0x35,0x80,0xff)):
                r=one(m,vector,regbank,seed)
                if reference is None:reference=r
                assert r==reference
                n+=1
            rows.append(reference|{'cases':n})
        banks.append({'bank':bank,'window':2,'vectors':rows})
    return {'baseline_sha256':image.digest,'banks':banks,'total_cases':sum(v['cases'] for b in banks for v in b['vectors']),
            'scope':'original W2 vector/prologue and first XDATA trap, injected IRQ and IE bindings; not complete ISR or physical mapping','hardware_validated':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(r,sort_keys=True))
    return 0
if __name__=='__main__':raise SystemExit(main())
