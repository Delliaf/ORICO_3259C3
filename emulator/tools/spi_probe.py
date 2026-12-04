"""Run original W2 A22A with the explicitly experimental Phase21 PIO bus.

All bytes come from a verified local baseline, never from a copied listing.
No device access; no inferred flash command semantics.
"""
import argparse
from dataclasses import replace
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.spi_pio import SpiPioBus

ENTRY=0xa22a
RETURN=0xe000  # harness return address outside mapped W2, not a ROM address
REPLIES=(bytes(4),bytes([255])*4,bytes.fromhex('12 34 56 78'))

def run_case(code,a,busy,reply,budget=250):
    bus=SpiPioBus(busy_reads=busy,reply=reply)
    with CpuSession(code,ENTRY,bus=bus) as cpu:
        s=cpu.snapshot()
        ram=bytearray(s.iram);regs=bytearray(s.sfr)
        ram[8]=RETURN&255;ram[9]=RETURN>>8
        regs[1]=9;regs[0x60]=a;regs[0x50]=a.bit_count()&1
        cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
        r=cpu.run(budget,breakpoints=(RETURN,))
        state=cpu.state()
    writes=[(t[2],t[3]) for t in bus.trace if t[1]=='write' and t[4]=='ok']
    polls=[t[3] for t in bus.trace if t[1]=='read' and t[2]==0x714c and t[4]=='ok']
    expected=[(0x3478,a),(0x3479,3),(0x7140,a)]+[(0x7140,0)]*3+[(0x7141,i) for i in range(4)]+[(0x714c,1)]
    if busy is None:
        assert r['stop']=='budget' and r['steps']==budget and r['pc']!=RETURN
        assert writes==expected and polls and all(v==1 for v in polls)
        assert bus.phase=='running' and not any(t[1]=='read' and 0x7150<=t[2]<=0x7153 for t in bus.trace)
    else:
        expected += [(0x347a+i,v) for i,v in enumerate(reply)]
        assert r['stop']=='breakpoint' and r['pc']==RETURN and r['last']['pc']==0xa281,r
        assert writes==expected,(writes,expected)
        assert polls==[1]*busy+[0]
        assert [bus.values[0x347a+i] for i in range(4)]==list(reply)
        assert state['sfr'][1]==7 and bus.phase=='ready'
    assert bus.packet==(a,0,0,0)
    assert 0xd954 in r['coverage'] and 0xdede in r['coverage']
    return {'steps':r['steps'],'pc':r['pc'],'polls':len(polls),'stop':r['stop']}

def probe_716d(code):
    bus=SpiPioBus(busy_reads=0,reply=bytes(4))
    with CpuSession(code,0xd843,bus=bus) as cpu:
        r=cpu.run(50)
    assert r['stop']=='trap' and r['steps']==1
    f=r['last']
    assert (f['pc'],f['address'],f['write'],f['reason'])==(0xd846,0x716d,True,'unmodeled-xdata')
    return {'steps':r['steps'],'fault':f}

def compare(image):
    if image.digest!=BASELINE:
        raise ValueError('baseline required')
    banks=[]
    for bank in (0,1):
        m=CodeMap.image_view(image,bank,2)
        n=steps=0
        for a,busy,reply in itertools.product(range(256),(0,1,3,7),REPLIES):
            r=run_case(m,a,busy,reply)
            n+=1;steps+=r['steps']
        hang=run_case(m,0,None,bytes(4))
        banks.append({'bank':bank,'window':2,'entry_pc':ENTRY,'cases':n,'successful_steps':steps,'permanent_busy':hang,'unknown_716d':probe_716d(m)})
    return {'baseline_sha256':image.digest,'banks':banks,'total_cases':sum(x['cases'] for x in banks),
            'scope':'original code and synthetic SPI register responses; poll count is not physical timing; budget is not hardware timeout','hardware_validated':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv)
    result=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(result,sort_keys=True))
    return 0
if __name__=='__main__':raise SystemExit(main())
