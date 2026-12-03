"""Fourth W2 image readback, original DE1C/6B44 configuration consumer.

Conditional verified-image slice and feed-only prior7033=0 branch. No
hardware checksum, power timer timing, NOR or DMA semantics assumed.
"""
import argparse
from dataclasses import dataclass,replace
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,integer
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_third_config import ThirdStartupBus,ThirdState,third_contract,feed,DEST,SIZE
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

def observation(raw):
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:
        raise ValueError('verified original bytes required')
    return raw[0x45000:0x45000+SIZE]

def consumer_contract(data,consume):
    out=[W(0x6b49,0x3460,10)]
    if not consume:return tuple(out)
    if data is None:return tuple(out+[W(0xc22c,0x70ad,208),R(0xc233,0x3460,10)])
    if len(data)!=SIZE or data[0]!=0x49 or data[7]!=12 or int.from_bytes(data[20:24],'big')<600:
        raise ValueError('only verified bounded 6B44 branch')
    out.extend(feed(data,0,10))
    out.extend((R(0x6b54,0x7033,0),R(0x6b79,DEST,data[0]),R(0x6b93,DEST+7,data[7]),
                W(0x6b97,0x3460,data[7])))
    out.extend(feed(data,12,data[7]))
    out.append(R(0x6ba2,0x7033,0))
    for off,r,w,a in ((16,0x6bc1,0x6bc5,0x4e06),(20,0x6bc9,0x6bcd,0x4e0a),
                       (21,0x6bd1,0x6bd5,0x4e0b),(22,0x6bd9,0x6bdd,0x4e0c),(23,0x6be1,0x6be5,0x4e0d)):
        out.extend((R(r,DEST+off,data[off]),W(w,a,data[off])))
    out.extend(R(pc,0x4e0a+i,data[20+i]) for i,pc in enumerate((0x6bf0,0x6bf3,0x6bf6,0x6bf9)))
    return tuple(out)

def fourth_contract(busy,data,consume):
    # Reuse the already qualified exact D1E3/C720 shape, changing only
    # DE1C's three entry writes and observed address byte 50.
    prev=third_contract(busy,None,False)
    assert prev[:3]==(W(0xd664,0x3480,4),W(0xd66a,0x347f,0x40),W(0xd66f,0x347e,0))
    body=prev[3:] if None in busy else prev[3:-2]
    body=tuple((pc,op,a,0x50 if (pc,a) in ((0xcb3c,0x347f),(0xcb40,0x7140)) else v) for pc,op,a,v in body)
    e=(W(0xd676,0x3480,4),W(0xd67c,0x347f,0x50),W(0xd681,0x347e,0))+body
    return e if None in busy else e+consumer_contract(data,consume)

@dataclass(frozen=True)
class FourthState(ThirdState):
    fourth_cursor:int
    fourth_trace:int|None
    fourth_fresh:bool

class FourthStartupBus(ThirdStartupBus):
    def __init__(self,raw,config,deliver=False,consume=False,busy=(0,0)):
        if type(deliver) is not bool or type(consume) is not bool:raise ValueError('explicit fourth transfer selections')
        if type(busy) is not tuple or len(busy)!=2:raise ValueError('two independent poll counts')
        for n in busy:
            if n is not None:integer(n,1000)
        super().__init__(raw,config,True,True)
        self.fourth_data=observation(raw) if deliver else None
        self.fourth_contract=fourth_contract(busy,self.fourth_data,consume)
        self.fourth_busy,self.consume=busy,consume
        self.profile=hashlib.sha256(json.dumps([self.profile,deliver,consume,busy,
            None if self.fourth_data is None else hashlib.sha256(self.fourth_data).hexdigest(),'fourth-config-v1']).encode()).hexdigest()
        self.fourth_cursor=-1;self.fourth_trace=None;self.fourth_fresh=False

    def read(self,a):
        if self.fourth_cursor==-1:return super().read(a)
        if self.fourth_cursor>=len(self.fourth_contract):return self.deny('read',a,None)
        pc,op,addr,v=self.fourth_contract[self.fourth_cursor]
        if (self._pc,a)!=(pc,addr) or op not in ('r','wait','ready'):
            return self.deny('read',a,None)
        if a==0x714c:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        if DEST<=a<DEST+SIZE and not self.fourth_fresh:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.fourth_cursor+=1
        if op=='ready' and self.fourth_data is not None:
            Bus.inject(self,tuple((DEST+i,x) for i,x in enumerate(self.fourth_data)))
            self.fourth_fresh=True
        return result

    def write(self,a,v):
        if self.fourth_cursor==-1:
            if (self._pc,a,v)==(0xd676,0x3480,4) and self.third_cursor==len(self.third_contract) and self.third_fresh:
                if self.values[0x714c]!=0:return self.deny('write',a,v)
                self.fourth_cursor=0;self.fourth_trace=len(self.trace)
            else:return super().write(a,v)
        if self.fourth_cursor>=len(self.fourth_contract) or self.fourth_contract[self.fourth_cursor]!=(self._pc,'w',a,v):
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.fourth_cursor+=1

    def snapshot(self):
        s=super().snapshot()
        return FourthState(**vars(s),fourth_cursor=self.fourth_cursor,fourth_trace=self.fourth_trace,fourth_fresh=self.fourth_fresh)

    def validate(self,s):
        if not isinstance(s,FourthState) or type(s.fourth_cursor) is not int or not -1<=s.fourth_cursor<=len(self.fourth_contract) or type(s.fourth_fresh) is not bool:
            raise ValueError('invalid fourth transfer state')
        if s.fourth_cursor==-1:
            if s.fourth_trace is not None or s.fourth_fresh:raise ValueError('invalid inactive fourth state')
            super().validate(s);return
        integer(s.fourth_trace,len(s.trace))
        if not s.third_fresh or s.third_cursor!=len(self.third_contract) or s.third_trace is None or s.fourth_trace<s.third_trace:
            raise ValueError('fourth transfer requires complete previous consumer')
        prefix=s.trace[:s.fourth_trace];tail=s.trace[s.fourth_trace:]
        prior=dict(s.values)
        if s.fourth_fresh:
            for i,v in enumerate(self.third_data):prior[DEST+i]=v
        super().validate(replace(s,trace=prefix,values=tuple(sorted(prior.items()))))
        expected=[('write' if op=='w' else 'read',a,v) for _,op,a,v in self.fourth_contract[:s.fourth_cursor]]
        actual=[(op,a,v) for _,op,a,v,out in tail if out=='ok' and op in ('read','write')]
        if actual[:len(expected)]!=expected:raise ValueError('fourth trace prefix mismatch')
        rest=actual[len(expected):]
        if rest and not (s.fourth_cursor<len(self.fourth_contract) and self.fourth_contract[s.fourth_cursor][1]=='wait' and all(t==('read',0x714c,1) for t in rest)):
            raise ValueError('invalid fourth transfer progress')
        ready=next((i for i,(_,op,_,_) in enumerate(self.fourth_contract[:s.fourth_cursor]) if op=='ready'),None)
        if s.fourth_fresh!=(ready is not None and self.fourth_data is not None):raise ValueError('invalid fourth freshness')
        events=[(i,t) for i,t in enumerate(tail) if t[1]=='event']
        if s.fourth_fresh:
            if len(events)!=SIZE:raise ValueError('invalid fourth event length')
            first=events[0][0]
            if first==0 or tail[first-1][1:]!=('read',0x714c,0,'ok'):
                raise ValueError('fourth event not after ready')
            if sum(t[1] in ('read','write') and t[4]=='ok' for t in tail[:first])!=ready+1:
                raise ValueError('fourth ready position mismatch')
            tick=tail[first-1][0]
            if events!=[(first+i,(tick,'event',DEST+i,v,'ok')) for i,v in enumerate(self.fourth_data)]:
                raise ValueError('fourth event mismatch')
            vals=dict(s.values)
            if bytes(vals[DEST+i] for i in range(SIZE))!=self.fourth_data:raise ValueError('fourth data mismatch')
        elif events:raise ValueError('unexpected fourth event')

    def restore(self,s):
        super().restore(s)
        self.fourth_cursor,self.fourth_trace,self.fourth_fresh=s.fourth_cursor,s.fourth_trace,s.fourth_fresh

def run_case(raw,im,bank,config,deliver,consume,busy):
    b=FourthStartupBus(raw,config,deliver,consume,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-copy') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(12000):
            if c.pc==0x7991:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original fourth entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(2048 if None not in busy else 512):
                if c.pc==0x7997:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:stop='budget'
            if None in busy:
                assert stop=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
                assert not b.fourth_fresh and b.fourth_cursor==len(b.fourth_contract)-1
            else:
                assert b.fourth_cursor==len(b.fourth_contract)
                assert (0xc745,0x7994,0x22) in calls
                if not consume:
                    assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0xc22c,0x70ad,True)
                elif not deliver:
                    assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0x59fe,0x3600,False)
                else:
                    assert stop=='breakpoint' and (0x6c0b,0x7997,0x22) in calls
                    assert c.state()['sfr'][6]==0 and c.state()['sfr'][1]==0x71
                    assert b.values[0x4e06]==1
                    assert int.from_bytes(bytes(b.values[a] for a in range(0x4e0a,0x4e0e)),'big')==6000
                    assert b.values[0x34f5]==13 and b.values[0x34ab]==1
                assert b.fourth_fresh==deliver
            assert len([t for t in b.trace if t[1]=='event'])==8+1024+SIZE+(SIZE if b.fourth_fresh else 0)
            return {'config':config,'deliver':deliver,'consume':consume,'busy':busy,'steps':b.tick,'additional_steps':b.tick-start,
                    'stop':stop,'pc':c.pc,'fault':f if stop=='trap' else None,'access_count':b.fourth_cursor,'fresh':b.fourth_fresh,
                    'image_sha256':None if b.fourth_data is None else hashlib.sha256(b.fourth_data).hexdigest(),
                    'trace_sha256':digest(b.trace[b.fourth_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        if b.fourth_fresh:
            bs=end.cpu.bus;vals=dict(bs.values);vals[DEST]^=1
            for bad in (replace(bs,fourth_fresh=False),replace(bs,values=tuple(sorted(vals.items()))),replace(bs,fourth_cursor=0)):
                try:u.restore(replace(end,cpu=replace(end.cpu,bus=bad)))
                except ValueError:pass
                else:raise AssertionError('forged fourth snapshot accepted')
                assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False,True,(0,0)),(0,True,False,(0,0)),(0,True,True,(0,0)),
        (1,True,True,(1,3)),(0,True,True,(None,0)),(1,True,True,(0,None)))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through fourth verified-image readback and original 6B44 conditional power configuration consumer'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 fourth config:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
