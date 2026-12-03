"""Original 240B UART output and computed selector, explicit TI completions."""
import argparse
from dataclasses import dataclass,replace
import json
from pathlib import Path
from emulator.tools.w2_boot_pio import BootPioBus
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

TARGETS={0x1c:0x2498,0x1f:0x24a5,0x20:0x24af,0x37:0x24c2,0x62:0x24cf,
         0x7f:0x24e2,0x8c:0x2500,0x9d:0x250d,0xa1:0x252b,0xbf:0x2538,
         0xc2:0x2548,0xc8:0x257b,0xef:0x2588}
DEFAULT=0x2595
SPI_AGAIN={0x24e2,0x250d,DEFAULT}

@dataclass(frozen=True)
class UartState:
    cpu:object
    completion_ticks:int|None
    pending:int|None
    events:tuple

class UartBoot:
    """Explicit UART completion observations; native original TI clear/TX.

    Time unit is retired instructions, not hardware baud or wall time.
    No output byte contents retained in report. No PC/stack assignment.
    """
    def __init__(self,cpu,bus,completion_ticks):
        if cpu.bus is not bus or cpu.startup_latches not in ('w2-uart','w2-copy','w2-return') or cpu.irq is not None:
            raise ValueError('explicit W2 UART boot CPU required')
        if completion_ticks is not None and (type(completion_ticks) is not int or not 1<=completion_ticks<=1000):
            raise ValueError('explicit positive completion ticks or None required')
        self.cpu=cpu;self.bus=bus;self.completion_ticks=completion_ticks
        self.pending=None;self.events=[]
    def snapshot(self):
        return UartState(self.cpu.snapshot(),self.completion_ticks,self.pending,tuple(self.events))
    def restore(self,s):
        if not isinstance(s,UartState) or s.completion_ticks!=self.completion_ticks or type(s.events) is not tuple:
            raise ValueError('UART snapshot identity mismatch')
        if s.pending is not None and (type(s.pending) is not int or self.completion_ticks is None or s.pending<s.cpu.bus.tick):
            raise ValueError('invalid pending completion')
        last=-1;tx=complete=0
        for kind,tick,pc in s.events:
            if type(tick) is not int or not last<=tick<=s.cpu.bus.tick or type(pc) is not int or not 0<=pc<=65535:
                raise ValueError('invalid event')
            last=tick
            if kind=='tx' and (pc==0xdce1 or (self.cpu.startup_latches=='w2-return' and pc==0xdcf7)) and tx==complete:tx+=1
            elif kind=='complete' and tx==complete+1:complete+=1
            else:raise ValueError('invalid UART event order')
        if s.pending is not None and (tx!=complete+1 or s.events[-1][1]+self.completion_ticks!=s.pending):
            raise ValueError('pending completion mismatch')
        if s.pending is None and self.completion_ticks is not None and tx!=complete:
            raise ValueError('missing completion')
        self.cpu.restore(s.cpu);self.pending=s.pending;self.events=list(s.events)
    def step(self):
        c,b=self.cpu,self.bus
        if self.pending is not None and b.tick>=self.pending:
            s=c.snapshot();v=bytearray(s.sfr)
            if v[0x18]!=0x50:raise RuntimeError('unexpected TI state')
            v[0x18]|=2
            c.restore(replace(s,sfr=bytes(v)))
            self.events.append(('complete',b.tick,c.pc));self.pending=None
        r=b.step(c)
        if r['reason']=='ok' and (r['pc']==0xdce1 or (c.startup_latches=='w2-return' and r['pc']==0xdcf7)):
            if r['opcode']!=0x8f or self.pending is not None or (self.events and self.events[-1][0]!='complete'):
                raise RuntimeError('invalid/overlapping UART TX')
            self.events.append(('tx',b.tick,r['pc']))
            if self.completion_ticks is not None:self.pending=b.tick+self.completion_ticks
        return r
    def run(self,budget):
        if type(budget) is not int or not 1<=budget<=1000000:raise ValueError('bounded instruction budget required')
        jumps=[];start=self.bus.tick
        for _ in range(budget):
            r=self.step()
            if r['reason']!='ok':stop='trap';break
            if r['pc']==0x5aad and r['opcode']==0x73:jumps.append(r['next_pc'])
        else:stop='budget'
        return {'stop':stop,'steps':self.bus.tick-start,'last':r,'jumps':jumps}

def run_case(im,bank,selector,ticks):
    b=BootPioBus(0,(0,0),bytes((selector,0,0,0)))
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,))
        assert p['stop']=='breakpoint' and p['steps']==26343 and c.state()['sfr'][0x18]==0x52
        uart=UartBoot(c,b,ticks);before=uart.snapshot()
        def finish():
            r=uart.run(512 if ticks is None else 8192)
            tx=sum(kind=='tx' for kind,_,_ in uart.events)
            complete=sum(kind=='complete' for kind,_,_ in uart.events)
            f=r['last'];target=TARGETS.get(selector,DEFAULT)
            if ticks is None:
                assert r['stop']=='budget' and c.pc in (0xdcd9,0xdcdb)
                assert (tx,complete)==(1,0) and r['jumps']==[] and c.state()['sfr'][0x18]==0x50
            else:
                assert r['jumps']==[target] and r['stop']=='trap' and f['reason']=='unmodeled-xdata'
                expected=(0xa23b,0x7140,True) if target in SPI_AGAIN else (0xab3c,0x4ff8,False)
                assert (f['pc'],f['address'],f['write'])==expected
                assert tx>=26 and tx-complete==int(uart.pending is not None)
                if uart.pending is not None:
                    assert uart.pending>b.tick and c.state()['sfr'][0x18]==0x50
                if ticks==2:assert uart.pending is None
            assert all(t[1]!='event' for t in b.trace)
            return {'selector':selector,'completion_ticks':ticks,'steps':b.tick,'stop':r['stop'],'pc':c.pc,
                    'fault':f if r['stop']=='trap' else None,'jumps':r['jumps'],'tx':tx,'completions':complete,
                    'pending_completion':uart.pending,'event_sha256':digest(uart.events)}
        row=finish();end=uart.snapshot();uart.restore(before)
        assert finish()==row and uart.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=[(v,2) for v in TARGETS]+[(0,2),(255,2),(0x1c,None),(0x1c,64)]
    rows=[run_case(im,b,*args) for b in (0,1) for args in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],
            'matrix_sha256':digest(rows),'hardware_validated':False,'scope':'original reset through UART and computed selector; explicit TI completion'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('W2 UART:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
