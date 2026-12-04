"""Original DE13 and 7160 configuration consumer, third distinct readback.

Only verified-image slice under the observed address/count hypothesis. In the
prior explicit 7033=0 branch original code feeds 70AD/AC but does not read
checksum results. No checksum engine semantics or physical validation inferred.
"""
import argparse
from dataclasses import dataclass,replace
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_second_block import BlockState
from emulator.tools.w2_config_copy import CopyStartupBus
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

SIZE=0x58
DEST=0x3600
PORTS=frozenset((0x70ac,0x70ad))
def observation(raw):
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:
        raise ValueError('verified original bytes required')
    return raw[0x44000:0x44000+SIZE]

def feed(data,start,n):
    out=[W(0xc22c,0x70ad,0xd0)]
    for i in range(n):
        v=data[start+i]
        out.extend((R(0xc233,0x3460,n),R(0x59fe,DEST+start+i,v),W(0xc24c,0x70ac,v)))
    out.append(R(0xc233,0x3460,n))
    return out

def consumer_contract(data,consumer):
    out=[W(0x7164,0x34ab,0),W(0x716a,0x3460,10)]
    if not consumer:return tuple(out)
    if data is None:return tuple(out+[W(0xc22c,0x70ad,0xd0),R(0xc233,0x3460,10)])
    if len(data)!=SIZE or data[0]!=0x49 or data[7]!=73:
        raise ValueError('only verified bounded 7160 signature/length branch')
    out.extend(feed(data,0,10))
    out.extend((R(0x7175,0x7033,0),R(0x719a,DEST,data[0]),R(0x71b4,DEST+7,data[7]),
                W(0x71b8,0x3460,data[7])))
    out.extend(feed(data,12,data[7]))
    out.extend((R(0x71c3,0x7033,0),W(0x71e4,0x34ab,1)))
    for off,dst,n in ((12,0x34ac,4),(16,0x34b0,69)):
        for i in range(n):
            v=data[off+i]
            out.extend((R(0xab11,DEST+off+i,v),W(0xab15,dst+i,v)))
    out.extend((W(0x7209,0x34f5,20),W(0x720c,0x34f6,0)))
    # Exact baseline branch: printable prefix then only spaces.
    fields=data[64:84]
    first=fields.index(32)
    if first==0 or any(not 33<=v<=126 for v in fields[:first]) or any(v!=32 for v in fields[first:]):
        raise ValueError('only verified bounded printable/space-tail branch')
    for i,v in enumerate(fields[:first]):
        out.extend((R(0x59fe,0x34e0+i,v),R(0x59fe,0x34e0+i,v)))
    out.extend((R(0x59fe,0x34e0+first,32),W(0x89d5,0x34f5,first)))
    out.extend(R(0x59fe,0x34e0+i,32) for i in range(first+1,len(fields)))
    return tuple(out)

def third_contract(busy,data,consumer):
    e=[W(0xd664,0x3480,4),W(0xd66a,0x347f,0x40),W(0xd66f,0x347e,0),
       W(0xd827,0x3483,0),W(0xd82b,0x3482,0),W(0xd831,0x3481,SIZE),
       W(0xd1ee,0x7162,0),W(0xd1f3,0x7161,0x36),W(0xd1f8,0x7160,0),
       R(0xc723,0x3483,0),R(0xc729,0x3482,0),R(0xc72f,0x3481,SIZE),
       W(0xd846,0x716d,0),R(0xdee1,0x714c,0),W(0xd84f,0x7140,4),W(0xd959,0x714c,1)]
    if busy[0] is None:return tuple(e+[(0xdee1,'wait',0x714c,1)])
    e.extend([R(0xdee1,0x714c,1)]*busy[0]+[R(0xdee1,0x714c,0)])
    e.extend((R(0xc255,0x3483,0),W(0xc25a,0x7163,0),R(0xc25e,0x3482,0),W(0xc263,0x7167,0),
              R(0xc267,0x3481,SIZE),W(0xc26c,0x7166,SIZE),W(0xc271,0x714a,0),W(0xc276,0x7149,0),
              W(0xc27b,0x7148,SIZE),W(0xc73e,0x7140,3),R(0xcb34,0x3480,4),W(0xcb38,0x7140,4),
              R(0xcb3c,0x347f,0x40),W(0xcb40,0x7140,0x40),R(0xcb44,0x347e,0),W(0xcb48,0x7140,0),
              W(0xd953,0x7142,0x11),W(0xd959,0x714c,1)))
    if busy[1] is None:return tuple(e+[(0xdee1,'wait',0x714c,1)])
    e.extend([R(0xdee1,0x714c,1)]*busy[1]+[(0xdee1,'ready',0x714c,0)])
    return tuple(e)+consumer_contract(data,consumer)

@dataclass(frozen=True)
class ThirdState(BlockState):
    third_cursor:int
    third_trace:int|None
    third_fresh:bool

class ThirdStartupBus(CopyStartupBus):
    def __init__(self,raw,config,deliver=False,consumer=False,busy=(0,0)):
        if type(deliver) is not bool or type(consumer) is not bool:raise ValueError('explicit third transfer selections')
        if type(busy) is not tuple or len(busy)!=2:raise ValueError('two independent poll counts')
        for n in busy:
            if n is not None:integer(n,1000)
        super().__init__(raw,config,not config)
        self.third_data=observation(raw) if deliver else None
        self.third_contract=third_contract(busy,self.third_data,consumer)
        self.third_busy,self.consumer=busy,consumer
        old=self.profile
        if consumer:
            assert not any(a in self.rules for a in PORTS)
            Bus.__init__(self,self.regions+(Region(0x70ac,0x70ad,'7160 exact feed writes only',readable=False),))
        self.profile=hashlib.sha256(json.dumps([old,self.profile,deliver,consumer,busy,
            None if self.third_data is None else hashlib.sha256(self.third_data).hexdigest(),'third-config-v1']).encode()).hexdigest()
        self.third_cursor=-1;self.third_trace=None;self.third_fresh=False

    def read(self,a):
        if self.third_cursor==-1:
            if a in PORTS:return self.deny('read',a,None)
            return super().read(a)
        if self.third_cursor>=len(self.third_contract):return self.deny('read',a,None)
        pc,op,addr,v=self.third_contract[self.third_cursor]
        if (self._pc,a)!=(pc,addr) or op not in ('r','wait','ready'):
            return self.deny('read',a,None)
        if a==0x714c:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        if DEST<=a<DEST+SIZE and not self.third_fresh:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.third_cursor+=1
        if op=='ready' and self.third_data is not None:
            Bus.inject(self,tuple((DEST+i,x) for i,x in enumerate(self.third_data)))
            self.third_fresh=True
        return result

    def write(self,a,v):
        if self.third_cursor==-1:
            if (self._pc,a,v)==(0xd664,0x3480,4) and self.block_cursor==len(self.block_contract) and self.block_fresh:
                if self.values[0x714c]!=0:return self.deny('write',a,v)
                self.third_cursor=0;self.third_trace=len(self.trace)
            elif a in PORTS:return self.deny('write',a,v)
            else:return super().write(a,v)
        if self.third_cursor>=len(self.third_contract) or self.third_contract[self.third_cursor]!=(self._pc,'w',a,v):
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.third_cursor+=1

    def inject(self,values):
        if type(values) is tuple and any(a in PORTS for a,_ in values):raise ValueError('feed port observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in PORTS:raise ValueError('feed port observations are profile-only')
        return super().schedule(tick,a,v)

    def snapshot(self):
        s=super().snapshot()
        return ThirdState(**vars(s),third_cursor=self.third_cursor,third_trace=self.third_trace,third_fresh=self.third_fresh)

    def validate(self,s):
        if not isinstance(s,ThirdState) or type(s.third_cursor) is not int or not -1<=s.third_cursor<=len(self.third_contract) or type(s.third_fresh) is not bool:
            raise ValueError('invalid third transfer state')
        if any(e[2] in PORTS for e in s.pending):raise ValueError('invalid feed port event')
        if s.third_cursor==-1:
            if s.third_trace is not None or s.third_fresh:raise ValueError('invalid inactive third state')
            super().validate(s);return
        integer(s.third_trace,len(s.trace))
        if not s.block_fresh or s.block_cursor!=len(self.block_contract) or s.block_trace is None or s.third_trace<s.block_trace:
            raise ValueError('third transfer requires complete previous consumer')
        prefix=s.trace[:s.third_trace];tail=s.trace[s.third_trace:]
        # Prior validation owns its event and data. Reconstruct only bytes later
        # overwritten by this independently validated third event.
        prior=dict(s.values)
        if s.third_fresh:
            for i,v in enumerate(self.block_data[:SIZE]):prior[DEST+i]=v
        super().validate(replace(s,trace=prefix,values=tuple(sorted(prior.items()))))
        expected=[('write' if op=='w' else 'read',a,v) for _,op,a,v in self.third_contract[:s.third_cursor]]
        actual=[(op,a,v) for _,op,a,v,out in tail if out=='ok' and op in ('read','write')]
        if actual[:len(expected)]!=expected:raise ValueError('third transfer trace prefix mismatch')
        rest=actual[len(expected):]
        if rest and not (s.third_cursor<len(self.third_contract) and self.third_contract[s.third_cursor][1]=='wait' and all(t==('read',0x714c,1) for t in rest)):
            raise ValueError('invalid third transfer progress')
        ready=next((i for i,(_,op,_,_) in enumerate(self.third_contract[:s.third_cursor]) if op=='ready'),None)
        if s.third_fresh!=(ready is not None and self.third_data is not None):raise ValueError('invalid third freshness')
        events=[(i,t) for i,t in enumerate(tail) if t[1]=='event']
        if s.third_fresh:
            if len(events)!=SIZE:raise ValueError('invalid third event length')
            first=events[0][0]
            if first==0 or tail[first-1][1:]!=('read',0x714c,0,'ok'):
                raise ValueError('third event not after ready')
            if sum(t[1] in ('read','write') and t[4]=='ok' for t in tail[:first])!=ready+1:
                raise ValueError('third ready position mismatch')
            tick=tail[first-1][0]
            if events!=[(first+i,(tick,'event',DEST+i,v,'ok')) for i,v in enumerate(self.third_data)]:
                raise ValueError('third event mismatch')
            vals=dict(s.values)
            if bytes(vals[DEST+i] for i in range(SIZE))!=self.third_data:
                raise ValueError('third data mismatch')
        elif events:raise ValueError('unexpected third event')

    def restore(self,s):
        super().restore(s)
        self.third_cursor,self.third_trace,self.third_fresh=s.third_cursor,s.third_trace,s.third_fresh

def run_case(raw,im,bank,config,deliver,consumer,busy):
    b=ThirdStartupBus(raw,config,deliver,consumer,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-copy') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(6000):
            if c.pc==0x798b:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original third entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(6000 if None not in busy else 512):
                if c.pc==0x7991:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:stop='budget'
            if None in busy:
                assert stop=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
                assert not b.third_fresh and b.third_cursor==len(b.third_contract)-1
            else:
                assert b.third_cursor==len(b.third_contract)
                assert (0xc745,0x798e,0x22) in calls
                if not consumer:
                    assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0xc22c,0x70ad,True)
                elif not deliver:
                    assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0x59fe,0x3600,False)
                else:
                    assert stop=='breakpoint' and (0x721c,0x7991,0x22) in calls
                    assert (0x0042,0x71f5,0x22) in calls
                    assert c.state()['sfr'][6]==0 and c.state()['sfr'][1]==0x71
                    assert bytes(b.values[a] for a in range(0x34ac,0x34f5))==b.third_data[12:85]
                    assert [b.values[a] for a in (0x34ab,0x34f5,0x34f6)]==[1,13,0]
                assert b.third_fresh==deliver
            assert len([t for t in b.trace if t[1]=='event'])==8+1024+(SIZE if b.third_fresh else 0)
            return {'config':config,'deliver':deliver,'consumer':consumer,'busy':busy,'steps':b.tick,'additional_steps':b.tick-start,
                    'stop':stop,'pc':c.pc,'fault':f if stop=='trap' else None,'access_count':b.third_cursor,'fresh':b.third_fresh,
                    'image_sha256':None if b.third_data is None else hashlib.sha256(b.third_data).hexdigest(),
                    'trace_sha256':digest(b.trace[b.third_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        if b.third_fresh:
            bs=end.cpu.bus
            vals=dict(bs.values);vals[DEST]^=1
            invalid=(replace(bs,third_fresh=False),replace(bs,values=tuple(sorted(vals.items()))),
                     replace(bs,third_cursor=0))
            for bad in invalid:
                try:u.restore(replace(end,cpu=replace(end.cpu,bus=bad)))
                except ValueError:pass
                else:raise AssertionError('forged third snapshot accepted')
                assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False,True,(0,0)),(0,True,False,(0,0)),(0,True,True,(0,0)),
        (1,True,True,(1,3)),(0,True,True,(None,0)),(1,True,True,(0,None)))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through third verified-image readback and original 7160 conditional configuration consumer'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 third config:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
