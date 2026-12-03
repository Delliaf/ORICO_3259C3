"""Fifth W2 transfer DBE9/9270, original two-accumulator checksum.

Explicit verified-image observation or deliberately corrupted observation.
No original firmware bytes changed. Prior transfer epochs remain distinct.
"""
import argparse
from dataclasses import dataclass,replace
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,integer
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_fourth_config import FourthStartupBus,FourthState
from emulator.tools.w2_third_config import third_contract,DEST
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

SIZE=128
def observation(raw,kind):
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:
        raise ValueError('verified original bytes required')
    if kind not in ('exact','bad-high','bad-low','missing'):raise ValueError('explicit fifth observation')
    if kind=='missing':return None
    d=bytearray(raw[0x46000:0x46000+SIZE])
    if kind!='exact':d[4 if kind=='bad-high' else 5]^=1
    return bytes(d)

def accumulators(data):
    a=b=0
    for v in data:a=(a+v)&255;b=(b+a)&255
    return (b,a)

FIELDS=((8,0x92a2,0x92a6,0x4e17),(9,0x92aa,0x92ae,0x4e18),
        (10,0x92b2,0x92b6,0x4e19),(11,0x92ba,0x92be,0x4e1a),
        (12,0x92c2,0x92c6,0x4e1b),(16,0x92ca,0x92ce,0x4e1f),
        (17,0x92d2,0x92d6,0x4e20),(18,0x92da,0x92de,0x4e21),
        (19,0x92e2,0x92e6,0x4e22))
def consumer_contract(data):
    if data is None:return ()
    if len(data)!=SIZE:raise ValueError('exact 128-byte observation required')
    out=[R(0xd277,DEST+i,data[i]) for i in range(8,96)]
    high,low=accumulators(data[8:96])
    out.append(R(0x927c,DEST+4,data[4]))
    if data[4]!=high:return tuple(out)
    out.append(R(0x9281,DEST+5,data[5]))
    if data[5]!=low:return tuple(out)
    if data[0]!=0x57:raise ValueError('only verified bounded signature branch')
    out.append(R(0x9288,DEST,data[0]))
    for off,r,w,a in FIELDS:out.extend((R(r,DEST+off,data[off]),W(w,a,data[off])))
    return tuple(out)

def fifth_contract(busy,data):
    # Reuse the exact earlier C720 transaction sites with DBE9's observed
    # address and D833 count setup, not generalized hardware semantics.
    prev=third_contract(busy,None,False)
    assert prev[:6]==(W(0xd664,0x3480,4),W(0xd66a,0x347f,0x40),W(0xd66f,0x347e,0),
                     W(0xd827,0x3483,0),W(0xd82b,0x3482,0),W(0xd831,0x3481,88))
    body=prev[6:] if None in busy else prev[6:-2]
    body=tuple((pc,op,a,0x60 if (pc,a) in ((0xcb3c,0x347f),(0xcb40,0x7140)) else SIZE if
               (pc,a) in ((0xc72f,0x3481),(0xc267,0x3481),(0xc26c,0x7166),(0xc27b,0x7148)) else v)
               for pc,op,a,v in body)
    e=(W(0xd688,0x3480,4),W(0xd68e,0x347f,0x60),W(0xd693,0x347e,0),
       W(0xd837,0x3483,0),W(0xd83b,0x3482,0),W(0xd841,0x3481,SIZE))+body
    return e if None in busy else e+consumer_contract(data)

@dataclass(frozen=True)
class FifthState(FourthState):
    fifth_cursor:int
    fifth_trace:int|None
    fifth_fresh:bool

class FifthStartupBus(FourthStartupBus):
    def __init__(self,raw,config,kind='missing',busy=(0,0)):
        if type(busy) is not tuple or len(busy)!=2:raise ValueError('two independent poll counts')
        for n in busy:
            if n is not None:integer(n,1000)
        super().__init__(raw,config,True,True)
        self.fifth_data=observation(raw,kind)
        self.fifth_contract=fifth_contract(busy,self.fifth_data)
        self.kind,self.fifth_busy=kind,busy
        self.profile=hashlib.sha256(json.dumps([self.profile,kind,busy,
            None if self.fifth_data is None else hashlib.sha256(self.fifth_data).hexdigest(),'fifth-config-v1']).encode()).hexdigest()
        self.fifth_cursor=-1;self.fifth_trace=None;self.fifth_fresh=False

    def read(self,a):
        if self.fifth_cursor==-1:return super().read(a)
        if self.fifth_cursor>=len(self.fifth_contract):return self.deny('read',a,None)
        pc,op,addr,v=self.fifth_contract[self.fifth_cursor]
        if (self._pc,a)!=(pc,addr) or op not in ('r','wait','ready'):
            return self.deny('read',a,None)
        if a==0x714c:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        if DEST<=a<DEST+SIZE and not self.fifth_fresh:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.fifth_cursor+=1
        if op=='ready' and self.fifth_data is not None:
            Bus.inject(self,tuple((DEST+i,x) for i,x in enumerate(self.fifth_data)))
            self.fifth_fresh=True
        return result

    def write(self,a,v):
        if self.fifth_cursor==-1:
            if (self._pc,a,v)==(0xd688,0x3480,4) and self.fourth_cursor==len(self.fourth_contract) and self.fourth_fresh:
                if self.values[0x714c]!=0:return self.deny('write',a,v)
                self.fifth_cursor=0;self.fifth_trace=len(self.trace)
            else:return super().write(a,v)
        if self.fifth_cursor>=len(self.fifth_contract) or self.fifth_contract[self.fifth_cursor]!=(self._pc,'w',a,v):
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.fifth_cursor+=1

    def snapshot(self):
        s=super().snapshot()
        return FifthState(**vars(s),fifth_cursor=self.fifth_cursor,fifth_trace=self.fifth_trace,fifth_fresh=self.fifth_fresh)

    def validate(self,s):
        if not isinstance(s,FifthState) or type(s.fifth_cursor) is not int or not -1<=s.fifth_cursor<=len(self.fifth_contract) or type(s.fifth_fresh) is not bool:
            raise ValueError('invalid fifth transfer state')
        if s.fifth_cursor==-1:
            if s.fifth_trace is not None or s.fifth_fresh:raise ValueError('invalid inactive fifth state')
            super().validate(s);return
        integer(s.fifth_trace,len(s.trace))
        if not s.fourth_fresh or s.fourth_cursor!=len(self.fourth_contract) or s.fourth_trace is None or s.fifth_trace<s.fourth_trace:
            raise ValueError('fifth transfer requires complete previous consumer')
        prefix=s.trace[:s.fifth_trace];tail=s.trace[s.fifth_trace:]
        prior=dict(s.values)
        if s.fifth_fresh:
            earlier=self.fourth_data+self.block_data[len(self.fourth_data):SIZE]
            assert len(earlier)==SIZE
            for i,v in enumerate(earlier):prior[DEST+i]=v
        super().validate(replace(s,trace=prefix,values=tuple(sorted(prior.items()))))
        expected=[('write' if op=='w' else 'read',a,v) for _,op,a,v in self.fifth_contract[:s.fifth_cursor]]
        actual=[(op,a,v) for _,op,a,v,out in tail if out=='ok' and op in ('read','write')]
        if actual[:len(expected)]!=expected:raise ValueError('fifth trace prefix mismatch')
        rest=actual[len(expected):]
        if rest and not (s.fifth_cursor<len(self.fifth_contract) and self.fifth_contract[s.fifth_cursor][1]=='wait' and all(t==('read',0x714c,1) for t in rest)):
            raise ValueError('invalid fifth transfer progress')
        ready=next((i for i,(_,op,_,_) in enumerate(self.fifth_contract[:s.fifth_cursor]) if op=='ready'),None)
        if s.fifth_fresh!=(ready is not None and self.fifth_data is not None):raise ValueError('invalid fifth freshness')
        events=[(i,t) for i,t in enumerate(tail) if t[1]=='event']
        if s.fifth_fresh:
            if len(events)!=SIZE:raise ValueError('invalid fifth event length')
            first=events[0][0]
            if first==0 or tail[first-1][1:]!=('read',0x714c,0,'ok'):
                raise ValueError('fifth event not after ready')
            if sum(t[1] in ('read','write') and t[4]=='ok' for t in tail[:first])!=ready+1:
                raise ValueError('fifth ready position mismatch')
            tick=tail[first-1][0]
            if events!=[(first+i,(tick,'event',DEST+i,v,'ok')) for i,v in enumerate(self.fifth_data)]:
                raise ValueError('fifth event mismatch')
            vals=dict(s.values)
            if bytes(vals[DEST+i] for i in range(SIZE))!=self.fifth_data:raise ValueError('fifth data mismatch')
        elif events:raise ValueError('unexpected fifth event')

    def restore(self,s):
        super().restore(s)
        self.fifth_cursor,self.fifth_trace,self.fifth_fresh=s.fifth_cursor,s.fifth_trace,s.fifth_fresh

def run_case(raw,im,bank,config,kind,busy):
    b=FifthStartupBus(raw,config,kind,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-copy') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(15000):
            if c.pc==0x7997:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original fifth entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(2048 if None not in busy else 512):
                if c.pc==0x799d:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:stop='budget'
            if None in busy:
                assert stop=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
                assert not b.fifth_fresh and b.fifth_cursor==len(b.fifth_contract)-1
            else:
                assert b.fifth_cursor==len(b.fifth_contract)
                assert (0xc745,0x799a,0x22) in calls
                if kind=='missing':
                    assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0xd277,0x3608,False)
                else:
                    assert stop=='breakpoint' and (0x92e7,0x799d,0x22) in calls
                    assert (0xd282,0x9279,0x22) in calls
                    assert c.state()['sfr'][6]==0 and c.state()['sfr'][1]==0x71
                    writes=[(a,v) for _,op,a,v,out in b.trace[b.fifth_trace:] if op=='write' and 0x4e17<=a<=0x4e22 and out=='ok']
                    assert writes==([(a,b.fifth_data[off]) for off,_,_,a in FIELDS] if kind=='exact' else [])
                    if kind=='exact':assert all(b.values[a]==b.fifth_data[off] for off,_,_,a in FIELDS)
                assert b.fifth_fresh==(kind!='missing')
            assert len([t for t in b.trace if t[1]=='event'])==8+1024+88+88+(SIZE if b.fifth_fresh else 0)
            return {'config':config,'kind':kind,'busy':busy,'steps':b.tick,'additional_steps':b.tick-start,
                    'stop':stop,'pc':c.pc,'fault':f if stop=='trap' else None,'access_count':b.fifth_cursor,'fresh':b.fifth_fresh,
                    'configuration_writes':9 if kind=='exact' and stop=='breakpoint' else 0,
                    'image_sha256':None if b.fifth_data is None else hashlib.sha256(b.fifth_data).hexdigest(),
                    'trace_sha256':digest(b.trace[b.fifth_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        if b.fifth_fresh:
            bs=end.cpu.bus;vals=dict(bs.values);vals[DEST]^=1
            for bad in (replace(bs,fifth_fresh=False),replace(bs,values=tuple(sorted(vals.items()))),replace(bs,fifth_cursor=0)):
                try:u.restore(replace(end,cpu=replace(end.cpu,bus=bad)))
                except ValueError:pass
                else:raise AssertionError('forged fifth snapshot accepted')
                assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,'missing',(0,0)),(0,'exact',(0,0)),(0,'bad-high',(0,0)),
        (0,'bad-low',(0,0)),(1,'exact',(1,3)),(0,'exact',(None,0)),(1,'exact',(0,None)))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through fifth explicit transfer and original 9270 two-accumulator checksum'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 fifth config:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
