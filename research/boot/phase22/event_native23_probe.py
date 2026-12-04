#!/usr/bin/env python3
"""Read-only W01 probe using unmodified W07 ABI14, not an emulator extension.
Map explicit logical XDATA bytes and request synthetic IRQ vectors. Unknown
SFR accesses must trap. Separate original producer entry probes are not
presented as continuous IRQ execution."""
import argparse,hashlib,json
from dataclasses import replace
from pathlib import Path
from audit import load
from window1_codec import transform,verify_inner
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.hardware.irq import IRQ,Interrupts
from emulator.storage.service_queue import enter,RETURN,ring,word
from emulator.storage.main_loop import select,return_to_loop,LOOP
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
PIN="421105e38e4d206bfb615e1d39eadcce5cecbde0"
ROOT=0xe7d9;INITIAL=0xec1a;AUX=0xe7af;EVENT=0xe7a2;WAIT=0xe7a8
POOL=(ROOT,INITIAL,AUX,EVENT,WAIT)
def make(code,vector=3):
    # Narrow explicit logical regions only, no guessed SFR support.
    fields=(0xf69d,0xf69c,0xfc3a,0xfc3b,0xe7b7,0xe7ae,0xe7b5,
            0xf8ff,0xf737,0xf8f3,0xf8f0,0xfbe1,0xfc17,0xf8f5,
            0xf8e2,0xfd34,0xea5b)
    b=Bus([Region(n,n+5,'original node') for n in POOL]+[Region(a,a,'explicit logical fixture') for a in fields])
    irq=Interrupts((IRQ(vector,0,'probe'),))
    cpu=CpuSession(code,bus=b,irq=irq,ie_map=(('probe',0 if vector==3 else 2),),service_queue=True,service_dispatch=True)
    for entry in (0xa5d4,0xa7e9,0x6d41):
        enter(cpu,entry)
        r=cpu.run(160,breakpoints=(RETURN,))
        assert r['stop']=='breakpoint' and r['last']['opcode']==0x22,r
    assert ring(cpu,POOL)==(ROOT,INITIAL)
    assert word(b,ROOT)==0xada0 and word(b,INITIAL)==0xad44
    assert word(b,AUX)==0xacc4 and word(b,EVENT)==0xab15 and word(b,WAIT)==0xabd1
    st=cpu.snapshot();regs=bytearray(st.sfr);regs[0x28]=0x85;regs[1]=7
    cpu.restore(replace(st,pc=LOOP,sfr=bytes(regs)))
    return cpu
def actual_irq(code,vector,active):
    with make(code,vector) as c:
        if active:c.bus.inject(((0xf8f0,1),))
        start=c.snapshot();c.irq.request('probe')
        r=c.step();assert r['event']=='irq-entry' and r['next_pc']==vector
        r=c.run(200,breakpoints=(LOOP,))
        if vector==3 and not active:
            assert r['stop']=='breakpoint' and r['last']['event']=='irq-return'
            assert c.state()['sfr'][1]==7 and ring(c,POOL)==(ROOT,INITIAL)
        else:
            assert r['stop']=='trap' and r['last']['reason']=='unmodeled-sfr',r
            want=(0x6ed4,0xd2) if vector==3 else (0x9022,0xe6)
            assert (r['last']['pc'],r['last']['address'])==want,r
            assert c.irq.active==['probe']
        # Only report relevant observations, no private firmware bytes.
        return {'vector':vector,'active_fixture':active,'stop':r['stop'],'pc':r['pc'],'steps':r['steps'],'last':{k:r['last'][k] for k in ('pc','opcode','reason','space','address','write')},'ring':list(ring(c,POOL)),'stack':c.state()['sfr'][1]}
def entry(c,start):
    enter(c,start)
    r=c.run(256,breakpoints=(RETURN,))
    assert r['stop']=='breakpoint' and r['last']['opcode']==0x22,r
    st=c.snapshot();assert st.sfr[1]==7
    c.restore(replace(st,pc=LOOP))
    return r['steps']
def producer(code,route):
    with make(code) as c:
        b=c.bus
        if route=='fc3b':
            steps=entry(c,0xa58c);node=AUX;target=0xacc4
            assert b.values[0xe7b7]==1 and b.values[0xfc3b]==0x81 and b.values[0xf69c]==10
            assert int.from_bytes(c.state()['iram'][0x50:0x52],'big')==0x930a
        else:
            b.inject(((0xfc3a,1),(0xf8f5,15),(0xf8e2,1)))
            steps=entry(c,0x7d0c);node=EVENT;target=0xab15
            assert b.values[0xe7ae]==1 and b.values[0xfd34]==1
            assert int.from_bytes(c.state()['iram'][0x4e:0x50],'big')==0x467d
        assert ring(c,POOL)==(ROOT,node,INITIAL)
        # No manual target or return-frame injection between scheduler turns.
        assert select(c,POOL)==(INITIAL,0xad44)
        n=return_to_loop(c)
        assert select(c,POOL)==(node,target)
        r=c.step()
        assert r['reason']=='unmodeled-sfr' and r['address']==0xe6 and r['pc']==target,r
        return {'route':route,'producer_steps':steps,'initial_task_steps':n,'callback':target,'node':node,'trap':{k:r[k] for k in ('pc','opcode','reason','space','address','write')},'ring':list(ring(c,POOL))}
def waiting(code,busy):
    with make(code) as c:
        # Explicit coherent starting list containing an already published
        # wait node. Test actual dispatcher + ABD1, not physical producer.
        b=c.bus
        b.inject(((ROOT+2,WAIT>>8),(ROOT+3,WAIT&255),(INITIAL+4,WAIT>>8),(INITIAL+5,WAIT&255),
                  (WAIT+2,INITIAL>>8),(WAIT+3,INITIAL&255),(WAIT+4,ROOT>>8),(WAIT+5,ROOT&255),
                  (0xe7ae,busy)))
        assert ring(c,POOL)==(ROOT,INITIAL,WAIT)
        assert select(c,POOL)==(WAIT,0xabd1)
        n=return_to_loop(c)
        if busy:
            assert ring(c,POOL)==(WAIT,ROOT,INITIAL) and b.values[0xf8f0]==0
        else:
            assert WAIT not in ring(c,POOL) and b.values[0xf8f0]==1
        return {'busy':busy,'steps':n,'ring':list(ring(c,POOL)),'f8f0':b.values[0xf8f0]}
def main():
    p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    report={'baseline_sha256':BASE,'emulator_pin':PIN,'irq':[actual_irq(c,3,False),actual_irq(c,3,True),actual_irq(c,0x13,False)],
            'producer':[producer(c,'fc3b'),producer(c,'f8a1')],'waiting':[waiting(c,0),waiting(c,1)],
            'scope':'unmodified strict ABI14, synthetic IRQ and explicit logical XDATA; producer entries separate from IRQ traps; no physical event or missing SFR assumption'}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
