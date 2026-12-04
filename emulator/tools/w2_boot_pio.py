"""Original 240B SPI startup: two exact transaction shapes, not physical SPI."""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,BusState,BusFault,Region,integer
from emulator.tools.w2_startup import W2StartupBus
from emulator.tools.w2_foreground_entry import make_bus as prior_bus
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

FIFO,INDEX,CONTROL,REPLY=0x7140,0x7141,0x714c,0x7150
PORTS=frozenset((FIFO,INDEX,CONTROL,*range(REPLY,REPLY+4)))
SHAPES=(((0xd84f,FIFO,4),(0xd959,CONTROL,1)),
        ((0xa23b,FIFO,0x9f),*((0xa257+2*i,INDEX,i) for i in range(4)),(0xd959,CONTROL,1)))
@dataclass(frozen=True)
class BootPioState(BusState):
    transaction:int
    position:int
    polls:int
    reply_position:int

class BootPioBus(W2StartupBus):
    """Preserve prior guard. Explicit initial idle and per-transfer poll counts.

    None means permanent busy; no inferred physical time or NOR command semantics.
    """
    def __init__(self,idle=None,busy=(0,0),reply=None):
        if idle is not None:integer(idle,255)
        if type(busy) is not tuple or len(busy)!=2:raise ValueError('two explicit poll counts')
        for n in busy:
            if n is not None:integer(n,1000000)
        if reply is not None and (type(reply) is not bytes or len(reply)!=4):
            raise ValueError('explicit four-byte response or None')
        b=prior_bus(True,(0,0,0,0))
        self.__dict__.update(b.__dict__)
        self.idle=idle;self.busy=busy;self.reply=reply
        regions=b.regions
        if idle is not None:
            regions+=(Region(FIFO,FIFO,'240B exact two FIFO sites',readable=False),
                      Region(INDEX,INDEX,'240B exact second index sites',readable=False),
                      Region(CONTROL,CONTROL,'240B explicit idle/poll state',reset=idle))
            if reply is not None:regions+=(Region(REPLY,REPLY+3,'240B explicit reply',write_mask=0),)
        Bus.__init__(self,regions)
        self.profile=hashlib.sha256(json.dumps([self.profile,idle,busy,None if reply is None else reply.hex(),'boot-pio-v1']).encode()).hexdigest()
        self.transaction=-1;self.position=0;self.polls=0;self.reply_position=0

    def deny(self,op,a,v):
        self.trace.append((self.tick,op,a,v,'denied-site-state'))
        raise BusFault('240B PIO site/state outside explicit contract')

    def read(self,a):
        if a not in PORTS or a not in self.rules:return super().read(a)
        if a==CONTROL and self._pc==0xdee1:
            if self.transaction==-1:
                v=self.idle
                if v==0:self.transaction=0
            elif self.transaction<2 and self.position==len(SHAPES[self.transaction]):
                n=self.busy[self.transaction]
                v=int(n is None or self.polls<n)
                self.polls+=1
                if v==0:
                    self.transaction+=1;self.position=0;self.polls=0
                    if self.transaction==2 and self.reply is not None:
                        for i,x in enumerate(self.reply):self.values[REPLY+i]=x
            else:return self.deny('read',a,None)
            self.values[a]=v
            return Bus.read(self,a)
        if self.transaction==2 and self.reply_position<4 and a==REPLY+self.reply_position and self._pc==0xa264+8*self.reply_position:
            self.reply_position+=1
            return Bus.read(self,a)
        return self.deny('read',a,None)

    def write(self,a,v):
        if a not in PORTS or a not in self.rules:return super().write(a,v)
        if self.transaction not in (0,1) or self.position>=len(SHAPES[self.transaction]) or (self._pc,a,v)!=SHAPES[self.transaction][self.position]:
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.position+=1

    def inject(self,values):
        if type(values) is tuple and any(a in PORTS for a,_ in values):raise ValueError('PIO inputs are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in PORTS:raise ValueError('PIO inputs are profile-only')
        return super().schedule(tick,a,v)

    def snapshot(self):
        s=super().snapshot()
        return BootPioState(s.profile,s.tick,s.values,s.pending,s.serial,s.trace,self.transaction,self.position,self.polls,self.reply_position)

    def validate(self,s):
        super().validate(s)
        if not isinstance(s,BootPioState) or any(e[2] in PORTS for e in s.pending):raise ValueError('invalid PIO state')
        if type(s.transaction) is not int or s.transaction not in (-1,0,1,2):raise ValueError('invalid transaction')
        integer(s.position,len(SHAPES[s.transaction]) if s.transaction in (0,1) else 0)
        integer(s.polls,2**63-1);integer(s.reply_position,4 if s.transaction==2 and self.reply is not None else 0)
        if s.polls and (s.transaction not in (0,1) or s.position!=len(SHAPES[s.transaction])):raise ValueError('invalid poll position')
        if s.polls and self.busy[s.transaction] is not None and s.polls>self.busy[s.transaction]:raise ValueError('poll count exceeded')
        if self.idle!=0 and s.transaction!=-1:raise ValueError('idle not observed')
        if s.transaction==2 and self.reply is not None and any(dict(s.values)[REPLY+i]!=v for i,v in enumerate(self.reply)):raise ValueError('reply mismatch')

    def restore(self,s):
        super().restore(s)
        self.transaction,self.position,self.polls,self.reply_position=s.transaction,s.position,s.polls,s.reply_position

def run_case(im,bank,idle,busy,reply):
    b=BootPioBus(idle,busy,reply)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2') as c:
        p=b.run(c,60000,stops=(0x240b,))
        assert p['stop']=='breakpoint' and p['steps']==26252
        before=c.snapshot()
        def finish():
            r=b.run(c,512,capture=True)
            events=tuple((pc,op,a,v) for pc,op,a,v,out in r['accesses'] if out=='ok' and a in PORTS)
            expected=[]
            if idle is not None:
                if idle:expected=[(0xdee1,'read',CONTROL,idle)]*len(events)
                else:
                    expected.append((0xdee1,'read',CONTROL,0))
                    for i,n in enumerate(busy):
                        expected.extend((pc,'write',a,v) for pc,a,v in SHAPES[i])
                        if n is None:
                            expected.extend([(0xdee1,'read',CONTROL,1)]*(len(events)-len(expected)));break
                        expected.extend([(0xdee1,'read',CONTROL,1)]*n+[(0xdee1,'read',CONTROL,0)])
                    else:
                        if reply is not None:expected.extend((0xa264+8*i,'read',REPLY+i,v) for i,v in enumerate(reply))
            assert events==tuple(expected)
            if idle is None:
                assert r['stop']=='trap' and (r['last']['pc'],r['last']['address'])==(0xdee1,CONTROL)
            elif idle or None in busy:
                assert r['stop']=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
            elif reply is None:
                assert r['stop']=='trap' and (r['last']['pc'],r['last']['address'])==(0xa264,REPLY)
            else:
                assert r['stop']=='trap' and r['last']['reason']=='unmodeled-sfr' and (r['last']['pc'],r['last']['address'])==(0xdcd9,0x98)
                assert (0xa281,0x2439,0x22) in r['calls']
                assert bytes(b.values[0x347a+i] for i in range(4))==reply
                assert b.tick==26343+3*sum(busy)
            assert all(t[1]!='event' for t in b.trace)
            return {'idle':idle,'busy':busy,'reply':None if reply is None else reply.hex(),'steps':b.tick,'stop':r['stop'],'pc':c.pc,
                    'transaction':b.transaction,'reply_position':b.reply_position,'access_count':len(events),'access_sha256':digest(events)}
        row=finish();end=c.snapshot();c.restore(before)
        assert finish()==row and c.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=[(None,(0,0),None),(1,(0,0),None),(255,(0,0),None),
      (0,(None,0),None),(0,(0,None),None),(0,(0,0),None)]
    cases.extend((0,busy,reply) for busy in ((0,0),(1,3),(7,1)) for reply in (bytes(4),bytes.fromhex('ff ff ff ff'),bytes.fromhex('1c 34 56 78')))
    rows=[run_case(im,b,*args) for b in (0,1) for args in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],
            'matrix_sha256':digest(rows),'hardware_validated':False,'scope':'continuous reset, exact 240B SPI sequence; UART boundary'}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('SPI startup:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
