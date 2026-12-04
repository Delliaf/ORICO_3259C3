"""Bounded original W2 reconnect and reset-tail native execution.

Consumes DIAG.8o reviewed synthetic-state fixture, with explicit provenance.
Runs exact original CODE via ABI15's opt-in w2-reconnect profile. This is
not ordinary reset-to-reconnect execution or physical timer behavior.
"""
import argparse
from collections import Counter
import itertools
import json
from dataclasses import replace
from pathlib import Path
from emulator.hardware.bus import Bus,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest

SITES={0xdd2c:(0x8d,0xf9),0xddcb:(0x8d,0xf2),0x0031:(0xe8,0x03)}
START=0xd2db
RECONNECT=0xbb21
TIMER=0x6a99
NEXT=0x6a76
ALT=(0x12,0x34)
RESPONSE=(0x6b37,0x6b0b)
CASE_COUNT=1024

def run_case(image,bank,rb,reported,runtime,armed,latch,alternate,mode,signal):
    # The same explicitly modeled observations as DIAG8o (not a reset state).
    seeds={0x3422:0x12,0x3423:0x34,0:signal*2,0x7071:0x55,
           0x7203:0x55,0x7e24:latch,0x4c6d:reported,2:16}
    writable={0x7071,0x7203,0x7e24}
    b=Bus(tuple(Region(a,a,'DIAG8o reviewed synthetic reconnect fixture',reset=v,
                      write_mask=255 if a in writable else 0)
                for a,v in sorted(seeds.items())))
    with CpuSession(CodeMap.image_view(image,bank,2),START,bus=b,ie_map=(),
                    startup_latches='w2-reconnect') as c:
        s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
        r[1]=0x6f;r[0x50]=rb<<3;r[0x18]=0x52
        i[0x20]=mode;i[0x22]=alternate*32;i[0x23]=runtime*4+armed*8
        i[0x3c:0x40]=bytes((1,2,3,4))
        initial=bytes(i[0x3c:0x40])
        c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        sites=Counter()
        steps=serial=0
        def entry(pc,stops=(0xffff,)):
            nonlocal steps,serial
            s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
            assert r[1]==0x6f
            i[0x70:0x72]=bytes((0xff,0xff))
            r[1]=0x71
            c.restore(replace(s,pc=pc,iram=bytes(i),sfr=bytes(r)))
            for _ in range(1000):
                if c.pc in stops:
                    if c.pc==0xffff:assert c.state()['sfr'][1]==0x6f
                    return c.pc
                if c.pc==0xdcd9:
                    s=c.snapshot();r=bytearray(s.sfr)
                    r[0x18]|=2
                    c.restore(replace(s,sfr=bytes(r)))
                    serial+=1
                f=c.step()
                if f['reason']!='ok':
                    raise AssertionError(('unqualified original boundary',f,pc))
                steps+=1
                if f['pc'] in SITES:
                    adr,value=SITES[f['pc']]
                    assert f['opcode']==0x75 and c.state()['sfr'][adr-128]==value
                    sites[hex(f['pc'])]+=1
                if f['pc'] in (0x36,0x38,0x2e):
                    sites[hex(f['pc'])]+=1
            raise AssertionError('bounded execution budget')
        assert entry(START)==0xffff
        iram=c.state()['iram']
        if alternate:
            assert iram[0x68:0x6a]==bytes(ALT)
            assert iram[0x3c:0x40]==initial
            assert b.values[0x7e24]==latch
            return {'route':'alternate','steps':steps,'serial':serial,
                    'sites':dict(sorted(sites.items())),'timer':0}
        assert iram[0x68:0x6a]==bytes((0xbb,0x21))
        assert entry(RECONNECT)==0xffff
        iram=c.state()['iram'];sfr=c.state()['sfr']
        assert iram[0x68:0x6a]==bytes((NEXT>>8,NEXT&255))
        assert iram[0x3c:0x40]==(bytes(4) if runtime else initial)
        assert bool(iram[0x23]&8)==bool(runtime or armed)
        assert b.values[0x7e24]==(1 if runtime else latch)
        assert b.values[0x4c6d]==reported and bool(iram[0x23]&4)==bool(runtime)
        if mode:
            assert sfr[0x68]==3 and sfr[0x28]&0x81==0x80, ('mode1',mode,signal,hex(sfr[0x68]),hex(sfr[0x28]),dict(sites),hex(iram[0x20]))
        else:
            assert sfr[0x28]&0x81==0x81 and sfr[0x68]==0, ('mode0',mode,signal,hex(sfr[0x68]),hex(sfr[0x28]),dict(sites),hex(iram[0x20]))
        assert sfr[0x0d]==(0xf2 if mode else 0xf9)
        saved=iram[0x3c:0x40],b.values[0x7e24]
        assert entry(TIMER,RESPONSE)==0x6b37
        iram=c.state()['iram']
        assert (iram[0x3c:0x40],b.values[0x7e24])==saved
        return {'route':'reconnect','mode':mode,'runtime':runtime,
                'reported':reported,'rearmed':runtime,'steps':steps,
                'serial':serial,'sites':dict(sorted(sites.items())),'timer':1}

def compare(raw):
    image=parse(raw)
    totals=Counter()
    site_totals=Counter()
    traces=[]
    for bank,rb,reported,runtime,armed,latch,alternate,mode,signal in itertools.product(
            range(2),range(4),*(range(2) for _ in range(7))):
        row=run_case(image,bank,rb,reported,runtime,armed,latch,alternate,mode,signal)
        totals['cases']+=1
        totals[row['route']]+=1
        totals['steps']+=row['steps']
        totals['serial']+=row['serial']
        totals['timer']+=row['timer']
        if row['route']=='reconnect':
            totals['runtime_enabled']+=row['runtime']
            totals['runtime_disabled']+=1-row['runtime']
            totals['reported_disabled_rearmed']+=int(row['runtime'] and not row['reported'])
        for site,count in row['sites'].items():site_totals[site]+=count
        traces.append((bank,rb,reported,runtime,armed,latch,alternate,mode,signal,row))
    assert totals['cases']==CASE_COUNT and totals['alternate']==totals['reconnect']==512
    assert totals['timer']==512
    assert site_totals['0xdd2c']==site_totals['0xddcb']==256
    assert site_totals['0x31']==site_totals['0x36']==256 and site_totals['0x38']==512
    assert site_totals['0x2e']==512
    assert traces[:len(traces)//2]==[(0,*t[1:]) for t in traces[len(traces)//2:]]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':totals['cases'],
            'counts':dict(sorted(totals.items())),
            'sites':dict(sorted(site_totals.items())),
            'matrix_sha256':digest(traces),'hardware_validated':False,
            'scope':'exact original reconnect/tail with reviewed synthetic initial state and explicit separate timer prefix; no physical semantics'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv)
    if a.out.exists():p.error('new report required')
    result=compare(verify_baseline(a.image))
    with a.out.open('x') as out:json.dump(result,out,sort_keys=True,indent=2);out.write('\n')
    print('W2 native reconnect:',result['cases'],'cases;',result['counts']['reconnect'],'reconnect; sites',result['sites'])
if __name__=='__main__':main()

