"""Original ISR status-space exploration with bounded, explicit synthetic replies.

No physical IRQ binding or status/ack semantics inferred. No default MMIO.
Read-only status bytes stop on attempted writes; 7CE0 has a separate explicit
byte-latch hypothesis. All code comes from the verified original.
"""
import argparse
from collections import Counter
from dataclasses import replace
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.bus import Bus,Region
from emulator.tools.irq_probe import VECTORS,RETURN

SAMPLES=(0,1,2,4,8,16,32,64,128,255)
RETI={3:0x97d8,0x13:0x7447,0x3b:0x6f1e,0x43:0x87a3}

def fixtures(vector):
    if vector==3:
        for a,b in itertools.product(range(256),SAMPLES):
            yield ((0x000e,a,False),(0x000f,b,False))
    elif vector==0x13:
        for a in range(256):
            yield ((0x7000,a,False),)
    elif vector==0x3b:
        for a,b,c in itertools.product(SAMPLES,repeat=3):
            yield ((0x5004,a,False),(0x5005,b,False),(0x5006,c,False))
    elif vector==0x43:
        for a,b in itertools.product(range(256),SAMPLES):
            yield ((0x7ce0,a,True),(0x7cfc,b,False))
    else:raise ValueError('unsupported vector')

def one(code,vector,bit,fixture,seed=0x35,regbank=0):
    bus=Bus([Region(a,a,'explicit synthetic ISR status / latch',reset=v,
                    write_mask=255 if writable else 0) for a,v,writable in fixture])
    irq=Interrupts([IRQ(vector,0,'injected')])
    irq.request('injected')
    with CpuSession(code,RETURN,irq=irq,bus=bus,ie_map=(('injected',bit),)) as cpu:
        s=cpu.snapshot()
        regs=bytearray(s.sfr)
        regs[1]=0x6f;regs[0x28]=0x80|(1<<bit)
        regs[0x60]=seed;regs[0x70]=seed^0x73
        regs[2]=seed^0x12;regs[3]=seed^0x34
        regs[0x50]=0x80|(regbank<<3)|(seed.bit_count()&1)
        cpu.restore(replace(s,sfr=bytes(regs)))
        start=cpu.snapshot()
        assert cpu.step().get('event')=='irq-entry'
        r=cpu.run(1000,breakpoints=(RETURN,))
        f=r['last']
        if r['stop']=='breakpoint':
            assert cpu.pc==RETURN and not irq.active and not irq.pending
            assert f['opcode']==0x32 and f.get('event')=='irq-return'
            assert f['pc']==RETI[vector],f
            st=cpu.state()
            for a in (1,2,3,0x28,0x50,0x60,0x70):
                assert st['sfr'][a]==regs[a],(vector,fixture,a,st['sfr'][a],regs[a])
        else:
            assert r['stop']=='trap' and f['reason']=='unmodeled-xdata',r
            assert irq.active==['injected']
        final=cpu.snapshot()
        # Every outcome is replayed, including denied writes and return.
        cpu.restore(start)
        assert cpu.step().get('event')=='irq-entry'
        replay=cpu.run(1000,breakpoints=(RETURN,))
        assert replay==r and cpu.snapshot()==final
        k=(r['stop'],f['pc'],f['address'],f['write'])
        return k, r['steps'], tuple(bus.trace)

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    banks=[]
    for bank in (0,1):
        m=CodeMap.image_view(image,bank,2)
        rows=[]
        for vector,_,_,_,_,_,bit in VECTORS:
            counts=Counter();examples={};steps=0;returns=0;checks=0
            for i,fixture in enumerate(fixtures(vector)):
                k,n,trace=one(m,vector,bit,fixture,(i*37)&255,i%4)
                counts[k]+=1;steps+=n
                if k[0]=='breakpoint':returns+=1
                if k not in examples:
                    examples[k]={'inputs':[[a,v,w] for a,v,w in fixture],
                                 'bus_trace':[list(t) for t in trace]}
                checks+=1
            rows.append({'vector':vector,'cases':checks,'returns':returns,'steps':steps,
                         'outcomes':[{'stop':k[0],'pc':k[1],'address':k[2],'write':k[3],
                                      'count':n,'example':examples[k]} for k,n in counts.items()]})
        banks.append({'bank':bank,'window':2,'vectors':rows})
    assert banks[0]['vectors']==banks[1]['vectors']
    return {'baseline_sha256':image.digest,'banks':banks,'total_cases':sum(v['cases'] for b in banks for v in b['vectors']),
            'total_returns':sum(v['returns'] for b in banks for v in b['vectors']),
            'scope':'original ISR with explicit synthetic statuses, 7CE0 latch hypothesis, no physical mapping or ack semantics',
            'hardware_validated':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS cases',r['total_cases'],'returns',r['total_returns'])
    for v in r['banks'][0]['vectors']:
        print(hex(v['vector']),v['cases'],v['returns'],v['steps'],[(x['stop'],hex(x['pc']),x['address'],x['write'],x['count']) for x in v['outcomes']])
    return 0
if __name__=='__main__':raise SystemExit(main())
