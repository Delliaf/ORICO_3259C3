"""Second W2 startup transfer and 96FA consumer prefix.

A distinct, explicit 1024-byte image-slice observation under the original
D3E2 address/count hypothesis. 716F status is independent of data freshness.
Not generic NOR/DMA hardware; do not infer completion from an idle bit.
"""
import argparse
from dataclasses import dataclass,replace
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.tools.w2_ab39 import TransferState,R,W
from emulator.tools.w2_repeat_init import RepeatInitBus
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

BLOCK_START=0x3600
BLOCK_SIZE=0x400
BLOCK=frozenset(range(BLOCK_START,BLOCK_START+BLOCK_SIZE))
STATUS=0x716f

def block_observation(raw,config):
    integer(config,255)
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:
        raise ValueError('verified original bytes required')
    off=(0x20000 if config else 0)+0x400
    return raw[off:off+BLOCK_SIZE]

def block_contract(config,busy,data,status):
    e=[R(0xd3e5,0x4ff8,config)]
    if config:e.append(W(0xd3ed,0x3480,2))
    e.extend((W(0xc89f,0x347f,4),W(0xc8a4,0x347e,0),W(0xc8a9,0x3483,0),
              W(0xc8af,0x3482,4),W(0xc8b4,0x3481,0),
              W(0xd1ee,0x7162,0),W(0xd1f3,0x7161,0x36),W(0xd1f8,0x7160,0),
              R(0xc723,0x3483,0),R(0xc729,0x3482,4),W(0xd846,0x716d,0),
              R(0xdee1,0x714c,0),W(0xd84f,0x7140,4),W(0xd959,0x714c,1)))
    if busy[0] is None:return tuple(e+[(0xdee1,'wait',0x714c,1)])
    e.extend([R(0xdee1,0x714c,1)]*busy[0]+[R(0xdee1,0x714c,0)])
    e.extend((R(0xc255,0x3483,0),W(0xc25a,0x7163,0),R(0xc25e,0x3482,4),W(0xc263,0x7167,4),
              R(0xc267,0x3481,0),W(0xc26c,0x7166,0),W(0xc271,0x714a,0),W(0xc276,0x7149,4),
              W(0xc27b,0x7148,0),W(0xc73e,0x7140,3),R(0xcb34,0x3480,2 if config else 0),
              W(0xcb38,0x7140,2 if config else 0),R(0xcb3c,0x347f,4),W(0xcb40,0x7140,4),
              R(0xcb44,0x347e,0),W(0xcb48,0x7140,0),W(0xd953,0x7142,0x11),W(0xd959,0x714c,1)))
    if busy[1] is None:return tuple(e+[(0xdee1,'wait',0x714c,1)])
    e.extend([R(0xdee1,0x714c,1)]*busy[1]+[(0xdee1,'ready',0x714c,0)])
    e.extend((W(0x96fe,0x34aa,0),W(0x9702,0x34f7,0),W(0x9706,0x34a9,0)))
    if status is None:return tuple(e)
    e.append(R(0xdf1e,STATUS,status))
    if status&1:
        e.append(W(0x9711,0x34aa,1))
        if data is None:return tuple(e)
        flag=data[0x200]
        e.extend((R(0x9715,0x3800,flag),W(0x9719,0x34a9,flag)))
        if flag&1:
            e.append(W(0x9722,0x34f7,1)) # next strict DPS at AB08
        else:e.append(R(0x974b,0x34a9,flag))
    return tuple(e)

@dataclass(frozen=True)
class BlockState(TransferState):
    block_cursor:int
    block_trace:int|None
    block_fresh:bool

class BlockStartupBus(RepeatInitBus):
    def __init__(self,raw,config,deliver=False,status=None,block_busy=(0,0)):
        if type(deliver) is not bool:raise ValueError('explicit block delivery selection')
        if status is not None:integer(status,255)
        if type(block_busy) is not tuple or len(block_busy)!=2:raise ValueError('two independent poll counts')
        for n in block_busy:
            if n is not None:integer(n,1000)
        super().__init__(raw,config,True)
        self.block_data=block_observation(raw,config) if deliver else None
        self.block_busy,self.status=block_busy,status
        self.block_contract=block_contract(config,block_busy,self.block_data,status)
        old=self.profile
        if status is not None:
            assert STATUS not in self.rules
            Bus.__init__(self,self.regions+(Region(STATUS,STATUS,'explicit second transfer status',reset=status,write_mask=0),))
        self.profile=hashlib.sha256(json.dumps([old,self.profile,deliver,status,block_busy,
            None if self.block_data is None else hashlib.sha256(self.block_data).hexdigest(),'second-block-v1']).encode()).hexdigest()
        self.block_cursor=-1;self.block_trace=None;self.block_fresh=False

    def read(self,a):
        if self.block_cursor==-1:
            if (self._pc,a)==(0xd3e5,0x4ff8) and self.cursor==len(self.contract) and self.fresh:
                if self.values[a]!=self.config or self.values[0x714c]!=0:return self.deny('read',a,None)
                if not any(t[1:]==('read',a,self.config,'ok') for t in self.trace):return self.deny('read',a,None)
                self.block_cursor=0;self.block_trace=len(self.trace)
            elif a==STATUS:return self.deny('read',a,None)
            else:return super().read(a)
        if self.block_cursor>=len(self.block_contract):return self.deny('read',a,None)
        pc,op,addr,v=self.block_contract[self.block_cursor]
        if (self._pc,a)!=(pc,addr) or op not in ('r','wait','ready'):
            return self.deny('read',a,None)
        if a==0x714c:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        if a in BLOCK and not self.block_fresh:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.block_cursor+=1
        if op=='ready' and self.block_data is not None:
            Bus.inject(self,tuple((BLOCK_START+i,x) for i,x in enumerate(self.block_data)))
            self.block_fresh=True
        return result

    def write(self,a,v):
        if self.block_cursor==-1:
            if a==STATUS:return self.deny('write',a,v)
            return super().write(a,v)
        if self.block_cursor>=len(self.block_contract) or self.block_contract[self.block_cursor]!=(self._pc,'w',a,v):
            return self.deny('write',a,v)
        Bus.write(self,a,v);self.block_cursor+=1

    def inject(self,values):
        if type(values) is tuple and any(a in BLOCK or a==STATUS for a,_ in values):
            raise ValueError('second block observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in BLOCK or a==STATUS:raise ValueError('second block observations are profile-only')
        return super().schedule(tick,a,v)

    def snapshot(self):
        s=super().snapshot()
        return BlockState(**vars(s),block_cursor=self.block_cursor,block_trace=self.block_trace,block_fresh=self.block_fresh)

    def validate(self,s):
        if not isinstance(s,BlockState) or type(s.block_cursor) is not int or not -1<=s.block_cursor<=len(self.block_contract) or type(s.block_fresh) is not bool:
            raise ValueError('invalid second block snapshot')
        if any(e[2] in BLOCK or e[2]==STATUS for e in s.pending):raise ValueError('invalid second block pending event')
        if s.block_cursor==-1:
            if s.block_trace is not None or s.block_fresh:raise ValueError('invalid inactive second block')
            super().validate(s);return
        integer(s.block_trace,len(s.trace))
        if not s.fresh or s.cursor!=len(self.contract) or s.activation_trace is None or s.block_trace<s.activation_trace:
            raise ValueError('second block requires completed header/initialization')
        prefix=s.trace[:s.block_trace];tail=s.trace[s.block_trace:]
        # Keep prior snapshot validation intact; it owns the initial 8 events.
        super().validate(replace(s,trace=prefix))
        expected=[('write' if op=='w' else 'read',a,v) for _,op,a,v in self.block_contract[:s.block_cursor]]
        actual=[(op,a,v) for _,op,a,v,out in tail if out=='ok' and op in ('read','write')]
        if actual[:len(expected)]!=expected:raise ValueError('second block trace prefix mismatch')
        rest=actual[len(expected):]
        if rest and not (s.block_cursor<len(self.block_contract) and self.block_contract[s.block_cursor][1]=='wait' and all(t==('read',0x714c,1) for t in rest)):
            raise ValueError('invalid second block progress')
        ready=next((i for i,(_,op,_,_) in enumerate(self.block_contract[:s.block_cursor]) if op=='ready'),None)
        if s.block_fresh!=(ready is not None and self.block_data is not None):
            raise ValueError('invalid second block freshness')
        events=[(i,t) for i,t in enumerate(tail) if t[1]=='event']
        if s.block_fresh:
            if len(events)!=BLOCK_SIZE:raise ValueError('invalid second block event length')
            first=events[0][0]
            if first==0 or tail[first-1][1:]!=('read',0x714c,0,'ok'):
                raise ValueError('second block event not after ready')
            if sum(t[1] in ('read','write') and t[4]=='ok' for t in tail[:first])!=ready+1:
                raise ValueError('second block ready position mismatch')
            tick=tail[first-1][0]
            if events!=[(first+i,(tick,'event',BLOCK_START+i,v,'ok')) for i,v in enumerate(self.block_data)]:
                raise ValueError('second block event mismatch')
            vals=dict(s.values)
            if bytes(vals[BLOCK_START+i] for i in range(BLOCK_SIZE))!=self.block_data:
                raise ValueError('second block data mismatch')
        elif events:raise ValueError('unexpected second block event')

    def restore(self,s):
        super().restore(s)
        self.block_cursor,self.block_trace,self.block_fresh=s.block_cursor,s.block_trace,s.block_fresh

def run_case(raw,im,bank,config,deliver,status,busy):
    b=BlockStartupBus(raw,config,deliver,status,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(4096):
            if c.pc==0x7985:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(512):
                if c.pc==0x798b:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:stop='budget'
            if None in busy:
                assert stop=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
                assert not b.block_fresh and b.block_cursor==len(b.block_contract)-1
            else:
                assert b.block_cursor==len(b.block_contract)
                assert (0xc745,0x7988,0x22) in calls
                if status is None:
                    assert stop=='trap' and (f['pc'],f['address'],f['reason'])==(0xdf1e,STATUS,'unmodeled-xdata')
                elif status&1 and not deliver:
                    assert stop=='trap' and (f['pc'],f['address'],f['reason'])==(0x9715,0x3800,'unmodeled-xdata')
                elif status&1 and b.block_data[0x200]&1:
                    assert stop=='trap' and (f['pc'],f['address'],f['reason'])==(0xab08,0x85,'unmodeled-sfr')
                else:
                    assert stop=='breakpoint' and (0x9769,0x798b,0x22) in calls
                assert b.block_fresh==deliver
            assert len([t for t in b.trace if t[1]=='event'])==8+(BLOCK_SIZE if b.block_fresh else 0)
            assert bytes(b.values[a] for a in range(0x34a5,0x34a9))==bytes.fromhex('69010007')
            return {'config':config,'deliver':deliver,'status':status,'busy':busy,'steps':b.tick,'additional_steps':b.tick-start,
                    'stop':stop,'pc':c.pc,'fault':f if stop=='trap' else None,'block_cursor':b.block_cursor,
                    'fresh':b.block_fresh,'block_sha256':None if b.block_data is None else hashlib.sha256(b.block_data).hexdigest(),
                    'trace_sha256':digest(b.trace[b.block_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False,None,(0,0)),(0,False,1,(0,0)),(0,True,0,(0,0)),
        (0,True,1,(1,3)),(1,True,1,(7,1)),(0,True,1,(None,0)),(1,True,1,(0,None)),
        (0,False,0,(0,0)))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through second image-slice transfer and 96FA consumer prefix'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 second block:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
