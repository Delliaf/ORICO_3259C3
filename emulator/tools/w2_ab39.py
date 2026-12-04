"""Native W2 reset -> selector -> AB39 transfer, explicit fresh readback.

Only the observed ordered CPU sites are admitted. An eight-byte completion
observation is separate from the control-ready observation; this is not DMA
hardware, a NOR command emulator or verified physical flash contents.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.tools.w2_boot_pio import BootPioBus,BootPioState,CONTROL
from emulator.tools.w2_boot_uart import UartBoot,TARGETS,DEFAULT
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

NEW=frozenset((0x4ff8,0x7160,0x7161,0x7162,0x7163,0x7166,0x7167,0x716d,0x7142,0x7148,0x7149,0x714a))
DATA=frozenset(range(0x3600,0x3608))
def R(pc,a,v):return (pc,'r',a,v)
def W(pc,a,v):return (pc,'w',a,v)

def contract(config,busy,data,stage):
    if config is None:return ()
    e=[R(0xab3c,0x4ff8,config)]
    if config:e.append(W(0xab44,0x3480,2))
    e.extend((W(0xab49,0x347f,0),W(0xab4f,0x347e,0x18),
              *(W(0xaaf1,a,0) for a in range(0x3481,0x3484)),W(0xab5e,0x3481,8),
              W(0xd1ee,0x7162,0),W(0xd1f3,0x7161,0x36),W(0xd1f8,0x7160,0),
              R(0xc723,0x3483,0),R(0xc729,0x3482,0),R(0xc72f,0x3481,8)))
    if stage=='prefix':return tuple(e)
    e.append(W(0xd846,0x716d,0))
    if stage=='idle':return tuple(e)
    e.extend((R(0xdee1,CONTROL,0),W(0xd84f,0x7140,4),W(0xd959,CONTROL,1)))
    if busy[0] is None:return tuple(e+[(0xdee1,'wait',CONTROL,1)])
    e.extend([R(0xdee1,CONTROL,1)]*busy[0]+[R(0xdee1,CONTROL,0)])
    e.extend((R(0xc255,0x3483,0),W(0xc25a,0x7163,0),R(0xc25e,0x3482,0),W(0xc263,0x7167,0),
              R(0xc267,0x3481,8),W(0xc26c,0x7166,8),W(0xc271,0x714a,0),W(0xc276,0x7149,0),
              W(0xc27b,0x7148,8),W(0xc73e,0x7140,3),R(0xcb34,0x3480,2 if config else 0),
              W(0xcb38,0x7140,2 if config else 0),R(0xcb3c,0x347f,0),W(0xcb40,0x7140,0),
              R(0xcb44,0x347e,0x18),W(0xcb48,0x7140,0x18),W(0xd953,0x7142,0x11),
              W(0xd959,CONTROL,1)))
    if busy[1] is None:return tuple(e+[(0xdee1,'wait',CONTROL,1)])
    e.extend([R(0xdee1,CONTROL,1)]*busy[1]+[(0xdee1,'ready',CONTROL,0)])
    if data is not None:
        for i,v in enumerate(data[1:5]):
            e.extend((R(0xab68+8*i,0x3601+i,v),W(0xab6c+8*i,0x34a5+i,v)))
    return tuple(e)

@dataclass(frozen=True)
class TransferState(BootPioState):
    cursor:int
    fresh:bool
    activation_trace:int|None

class TransferBus(BootPioBus):
    def __init__(self,selector,config=None,busy=(0,0),data=None,stage='complete'):
        if config is not None:integer(config,255)
        if type(busy) is not tuple or len(busy)!=2:raise ValueError('two transfer poll counts')
        for n in busy:
            if n is not None:integer(n,1000)
        if data is not None and (type(data) is not bytes or len(data)!=8):raise ValueError('eight explicit transfer bytes')
        if stage not in ('prefix','idle','complete'):raise ValueError('explicit transfer stage')
        super().__init__(0,(0,0),selector)
        self.config,self.transfer_busy,self.data,self.stage=config,busy,data,stage
        self.contract=contract(config,busy,data,stage)
        extra=tuple(Region(a,a,'AB39 exact ordered transfer contract',reset=config if a==0x4ff8 else 0,
                           readable=a==0x4ff8,write_mask=0 if a==0x4ff8 else 255)
                    for a in sorted(NEW & {a for _,_,a,_ in self.contract}))
        assert not any(a in self.rules for a in NEW)
        old=self.profile
        Bus.__init__(self,self.regions+extra)
        self.profile=hashlib.sha256(json.dumps([old,self.profile,config,busy,None if data is None else data.hex(),stage,'ab39-v1']).encode()).hexdigest()
        self.cursor=-1;self.fresh=False;self.activation_trace=None

    def _active(self):
        return self.cursor>=0 and (self.cursor<len(self.contract) or not self.fresh)

    def read(self,a):
        if self.cursor==-1 and self._pc==0xab3c and a==0x4ff8 and self.config is not None:
            if self.transaction!=2 or self.reply_position!=4 or self.values[0x3480]!=0:
                return self.deny('read',a,None)
            # Original startup clears prior3480; do not seed a synthetic prior.
            if not any(t[1:] == ('write',0x3480,0,'ok') for t in self.trace):
                return self.deny('read',a,None)
            self.cursor=0;self.activation_trace=len(self.trace)
        if not self._active():
            if a in NEW:return self.deny('read',a,None)
            return super().read(a)
        if self.cursor==len(self.contract):return self.deny('read',a,None)
        pc,op,addr,v=self.contract[self.cursor]
        if (pc,addr)!=(self._pc,a) or op not in ('r','wait','ready'):
            return self.deny('read',a,None)
        if a==CONTROL:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        if a in DATA and not self.fresh:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.cursor+=1
        if op=='ready' and self.data is not None:
            # One explicit fresh observation, atomically at the second ready read.
            Bus.inject(self,tuple((0x3600+i,x) for i,x in enumerate(self.data)))
            self.fresh=True
        return result

    def write(self,a,v):
        if not self._active():
            if a in NEW:return self.deny('write',a,v)
            return super().write(a,v)
        if self.cursor>=len(self.contract) or self.contract[self.cursor]!=(self._pc,'w',a,v):
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.cursor+=1

    def inject(self,values):
        if type(values) is tuple and any(a in NEW|DATA for a,_ in values):raise ValueError('transfer observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in NEW|DATA:raise ValueError('transfer observations are profile-only')
        return super().schedule(tick,a,v)

    def snapshot(self):
        s=super().snapshot()
        return TransferState(s.profile,s.tick,s.values,s.pending,s.serial,s.trace,s.transaction,s.position,
                             s.polls,s.reply_position,self.cursor,self.fresh,self.activation_trace)

    def validate(self,s):
        super().validate(s)
        if not isinstance(s,TransferState) or any(e[2] in NEW|DATA for e in s.pending):raise ValueError('invalid transfer snapshot')
        if type(s.cursor) is not int or not -1<=s.cursor<=len(self.contract) or type(s.fresh) is not bool:
            raise ValueError('invalid transfer cursor')
        if s.cursor<0:
            if s.activation_trace is not None or s.fresh:raise ValueError('invalid inactive transfer')
            return
        if not self.contract or s.transaction!=2 or s.reply_position!=4:raise ValueError('invalid active transfer')
        integer(s.activation_trace,len(s.trace))
        ready=any(op=='ready' for _,op,_,_ in self.contract[:s.cursor])
        if s.fresh!=(ready and self.data is not None):raise ValueError('invalid transfer freshness')
        actual=[(op,a,v) for _,op,a,v,out in s.trace[s.activation_trace:] if out=='ok' and op in ('read','write')]
        expected=[('write' if op=='w' else 'read',a,v) for _,op,a,v in self.contract[:s.cursor]]
        if actual[:len(expected)]!=expected:raise ValueError('transfer trace prefix mismatch')
        if s.cursor<len(self.contract):
            rest=actual[len(expected):]
            if rest and not (self.contract[s.cursor][1]=='wait' and all(t==('read',CONTROL,1) for t in rest)):
                raise ValueError('transfer trace progress mismatch')
        events=[(a,v) for _,op,a,v,out in s.trace if op=='event' and out=='ok' and a in DATA]
        if events!=([] if not s.fresh else [(0x3600+i,x) for i,x in enumerate(self.data)]):
            raise ValueError('transfer event mismatch')

    def restore(self,s):
        super().restore(s)
        self.cursor,self.fresh,self.activation_trace=s.cursor,s.fresh,s.activation_trace

def run_case(im,bank,selector,config,busy,data,stage):
    b=TransferBus(selector,config,busy,data,stage)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint' and p['steps']==26343
        u=UartBoot(c,b,2);before=u.snapshot()
        def finish():
            result=u.run(2048)
            f=result['last'];target=TARGETS.get(selector[0],DEFAULT)
            assert result['jumps']==[target]
            if config is None:expected=(0xab3c,0x4ff8,False)
            elif stage=='prefix':expected=(0xd846,0x716d,True)
            elif stage=='idle':expected=(0xdee1,CONTROL,False)
            elif None in busy:
                assert result['stop']=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
                assert not b.fresh and b.cursor==len(b.contract)-1
                expected=None
            elif data is None:expected=(0xab68,0x3601,False)
            else:
                expected=(0xd74a,0x7c20,True)
                assert b.fresh and b.cursor==len(b.contract)
                assert bytes(b.values[0x34a5+i] for i in range(4))==data[1:5]
                assert c.state()['sfr'][1]==0x73
            if expected is not None:
                assert result['stop']=='trap' and f['reason']=='unmodeled-xdata'
                assert (f['pc'],f['address'],f['write'])==expected,(f,expected)
            assert len([t for t in b.trace if t[1]=='event'])==(8 if b.fresh else 0)
            return {'selector':selector.hex(),'config':config,'busy':busy,'data':None if data is None else data.hex(),
                    'stage':stage,'steps':b.tick,'stop':result['stop'],'pc':c.pc,'fault':f if expected else None,
                    'cursor':b.cursor,'fresh':b.fresh,'trace_sha256':digest(b.trace[b.activation_trace:] if b.activation_trace is not None else ()),
                    'uart_event_sha256':digest(u.events)}
        row=finish();end=u.snapshot();u.restore(before)
        assert finish()==row and u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);reply=bytes.fromhex('1c000000')
    d=bytes.fromhex('10 21 32 43 54 65 76 87')
    cases=[(reply,None,(0,0),None,'complete')]
    for config in (0,1,255):
        cases.extend((reply,config,(0,0),None,s) for s in ('prefix','idle','complete'))
        cases.extend((reply,config,busy,d,'complete') for busy in ((0,0),(1,3),(None,0),(0,None)))
    for selector in ('7f9d0000','9d007f00','c2221000','c2221100','c2221300'):
        cases.append((bytes.fromhex(selector),0,(0,0),d,'complete'))
    rows=[run_case(im,b,*args) for b in (0,1) for args in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],
            'matrix_sha256':digest(rows),'hardware_validated':False,'scope':'continuous native reset through AB39; explicit transfer completion and eight-byte data observation'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('W2 AB39:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
