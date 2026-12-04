"""Observe ordinary timer admission while both original logical views run.

No new register values, event injection, firmware changes or timer forcing.
Earlier arriving W1 is not frozen at its root. Schedule ratios are explicit
laboratory choices, not physical clock relationships.
"""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.startup import W1Boot,BootObservations,LOOP
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_continuous_loop import LoopBus

# Fixed DIAG-reviewed normal standby routine and helper entry points.
# Counts refer only to actual observed retired instructions.
TIMER_ENTRY=0x6a99
HELPERS=(0xd912,0xd921)
LATCH=0x7e24
ROOT_W2=0x7c6f

def run_case(raw,im,bank,config,status,x2,ratio):
    if ratio not in ((1,1),(2,1),(1,2)):raise ValueError('unsupported explicit schedule')
    b=LoopBus(raw,config,status,x2)
    with W1Boot(raw,BootObservations(config='original-page',uart_ticks=1)) as w1, CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-return') as w2:
        u=None;roots=[0,0];first=[None,None];pre_peer=0
        timer=Counter();latch=Counter();changes=Counter()
        previous=bytes(w2.state()['iram'][0x3c:0x40])
        foreground_changes=0
        rounds=0;stop=False
        for _ in range(60000):
            for _ in range(ratio[0]):
                if w1.cpu.pc==LOOP:
                    assert w1.cpu.state()['sfr'][1]==0x5f
                    roots[0]+=1
                    if first[0] is None:first[0]=w1.instructions
                    if first[1] is None:pre_peer+=1
                f=w1.step()
                assert f['reason']=='ok',f
            for _ in range(ratio[1]):
                if w2.pc==ROOT_W2:
                    assert w2.state()['sfr'][1]==0x6f
                    roots[1]+=1
                    if first[1] is None:first[1]=b.tick
                    if roots[1]>=65 and first[0] is not None:
                        stop=True;break
                if w2.pc==0xdcd9 and u is None:u=UartBoot(w2,b,2)
                pc=w2.pc;n=len(b.trace)
                f=b.step(w2) if u is None else u.step()
                assert f['reason']=='ok',f
                phase='boot' if first[1] is None else 'foreground'
                if pc==TIMER_ENTRY:timer[phase+'-timer']+=1
                if pc in HELPERS:timer[phase+'-helper']+=1
                for _,op,a,v,out in b.trace[n:]:
                    if a==LATCH and out=='ok':latch[phase+'-'+op]+=1
                current=bytes(w2.state()['iram'][0x3c:0x40])
                if previous!=current:
                    changes[phase]+=1
                    previous=current
                    if phase=='foreground':foreground_changes+=1
            rounds+=1
            if stop:break
        else:raise AssertionError('foreground observation budget')
        assert roots[0]>0 and roots[1]>=65 and all(x is not None for x in first)
        assert w1.transferred
        return {'config':config,'status':status,'x2':x2,'ratio':ratio,
                'rounds':rounds,'w1_root_arrivals':roots[0],
                'w2_complete_turns':roots[1]-1,'w1_arrivals_before_w2_root':pre_peer,
                'first_root_ticks':first,'end_ticks':[w1.instructions,b.tick],
                'timer_entries':{p:timer[p] for p in ('boot-timer','foreground-timer','boot-helper','foreground-helper')},
                'latch_accesses':{p:latch[p] for p in ('boot-read','boot-write','boot-event','foreground-read','foreground-write','foreground-event')},
                'counter_byte_changes':{p:changes[p] for p in ('boot','foreground')},
                'w1_trace_sha256':digest(w1.bus.trace),'w2_trace_sha256':digest(b.trace)}

def compare(raw):
    im=parse(raw,BASELINE)
    cases=tuple((*p,r) for p,r in itertools.product(((0,0,0),(1,3,16)),((1,1),(2,1),(1,2))))
    rows=[[run_case(raw,im,b,*p) for p in cases] for b in (0,1)]
    assert rows[0]==rows[1]
    result={'baseline_sha256':BASELINE,'abi':15,'cases':2*len(cases),
            'w2_complete_turns':sum(r['w2_complete_turns'] for rs in rows for r in rs),
            'w1_arrivals_before_w2_root':sum(r['w1_arrivals_before_w2_root'] for rs in rows for r in rs),
            'matrix_sha256':digest(rows),'rows':rows[0],
            'hardware_validated':False,'scope':'unfrozen original logical W1/W2 execution, read-only timer coverage; no physical clock or shared channel'}
    for key in ('timer_entries','latch_accesses','counter_byte_changes'):
        result[key]={k:sum(r[key][k] for rs in rows for r in rs) for k in rows[0][0][key]}
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Joint unfrozen audit:',r['cases'],'cases;',r['w2_complete_turns'],'W2 turns;',r['timer_entries'])

if __name__=='__main__':main()

