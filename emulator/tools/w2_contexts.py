"""Original DBD1/5EA0 for both contexts, independent delivery epochs."""
from dataclasses import dataclass,replace
import argparse,hashlib,json
from pathlib import Path
from emulator.tools.w2_fifth_config import FifthStartupBus,FifthState,fifth_contract,SIZE,DEST
from emulator.tools.w2_third_config import feed
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,integer

def observations(raw):
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:raise ValueError('verified original required')
    return tuple(raw[a:a+SIZE] for a in (0x41000,0x43000))

def context_contract(i,data,busy):
    c=fifth_contract(busy,None)
    assert c[:3]==(W(0xd688,0x3480,4),W(0xd68e,0x347f,0x60),W(0xd693,0x347e,0))
    hi=0x10+0x20*i
    out=[W(0xcc81 if i==0 else 0xcc77,0x3480,4),W(0xcc87,0x347f,hi),W(0xcc8c,0x347e,0)]
    out.extend((pc,op,a,hi if (pc,a) in ((0xcb3c,0x347f),(0xcb40,0x7140)) else v) for pc,op,a,v in c[3:])
    if None in busy:return tuple(out)
    out.extend((W(0x5ea4,0x3517,i),R(0x5ea5,0x3517,i),W(0x5eb0,0x4c13+i,0),W(0x5eb6,0x3460,10)))
    if data is None:return tuple(out+[W(0xc22c,0x70ad,208),R(0xc233,0x3460,10)])
    if len(data)!=SIZE or data[0]!=0x49 or data[7]!=108:raise ValueError('bounded original signature and length required')
    out.extend(feed(data,0,10))
    out.extend((R(0x5ec1,0x7033,0),R(0x5ee6,DEST,data[0]),R(0x5f03,DEST+7,data[7]),W(0x5f07,0x3460,108)))
    out.extend(feed(data,12,108))
    out.extend((R(0x5f12,0x7033,0),R(0x5f31,0x3517,i),W(0x5f3e,0x4c13+i,1),
                R(0x5f42,DEST+12,data[12]),W(0x5f54,0x4c9a+120*i,data[12]),
                R(0x5f58,DEST+13,data[13]),R(0x5f5d,0x3517,i),W(0x5f6e,0x4c9b+120*i,data[13])))
    for j in range(8):out.extend((R(0xab11,DEST+112+j,data[112+j]),W(0xab15,0x4cfe+120*i+j,data[112+j])))
    return tuple(out)

@dataclass(frozen=True)
class ContextState(FifthState):
    contexts_cursor:int
    contexts_trace:int|None

class ContextStartupBus(FifthStartupBus):
    def __init__(self,raw,config,deliver=(True,True),busy=((0,0),(0,0))):
        if type(deliver) is not tuple or len(deliver)!=2 or any(type(v) is not bool for v in deliver):raise ValueError('two independent deliveries required')
        if type(busy) is not tuple or len(busy)!=2 or any(type(v) is not tuple or len(v)!=2 for v in busy):raise ValueError('two poll schedules required')
        for v in busy:
            for n in v:
                if n is not None:integer(n,1000)
        super().__init__(raw,config,'exact')
        self.context_data=tuple(d if yes else None for d,yes in zip(observations(raw),deliver))
        c0=context_contract(0,self.context_data[0],busy[0])
        self.split=len(c0)
        self.contexts_contract=c0
        if deliver[0] and None not in busy[0]:self.contexts_contract+=context_contract(1,self.context_data[1],busy[1])
        self.contexts_cursor=-1;self.contexts_trace=None
        self.profile=hashlib.sha256(json.dumps([self.profile,deliver,busy,'two-context-v1']).encode()).hexdigest()

    def epoch(self,cursor):return int(cursor>=self.split)
    def read(self,a):
        if self.contexts_cursor==-1:return super().read(a)
        k=self.contexts_cursor
        if k>=len(self.contexts_contract):return self.deny('read',a,None)
        pc,op,addr,v=self.contexts_contract[k]
        if (self._pc,a)!=(pc,addr) or op not in ('r','ready','wait'):return self.deny('read',a,None)
        if a==0x714c:self.values[a]=v
        if a not in self.rules or self.values[a]!=v:return self.deny('read',a,None)
        data=self.context_data[self.epoch(k)]
        if DEST<=a<DEST+SIZE and data is None:return self.deny('read',a,None)
        result=Bus.read(self,a)
        if op!='wait':self.contexts_cursor+=1
        if op=='ready' and data is not None:Bus.inject(self,tuple((DEST+i,x) for i,x in enumerate(data)))
        return result

    def write(self,a,v):
        if self.contexts_cursor==-1:
            if (self._pc,a,v)==(0xcc81,0x3480,4) and self.fifth_cursor==len(self.fifth_contract) and self.fifth_fresh:
                if self.values[0x714c]!=0:return self.deny('write',a,v)
                self.contexts_cursor=0;self.contexts_trace=len(self.trace)
            else:return super().write(a,v)
        k=self.contexts_cursor
        if k>=len(self.contexts_contract) or self.contexts_contract[k]!=(self._pc,'w',a,v):return self.deny('write',a,v)
        Bus.write(self,a,v);self.contexts_cursor+=1

    def snapshot(self):
        return ContextState(**vars(super().snapshot()),contexts_cursor=self.contexts_cursor,contexts_trace=self.contexts_trace)

    def validate(self,s):
        if not isinstance(s,ContextState) or type(s.contexts_cursor) is not int or not -1<=s.contexts_cursor<=len(self.contexts_contract):raise ValueError('invalid context state')
        k=s.contexts_cursor
        if k==-1:
            if s.contexts_trace is not None:raise ValueError('invalid inactive contexts')
            return super().validate(s)
        integer(s.contexts_trace,len(s.trace))
        if not s.fifth_fresh or s.fifth_cursor!=len(self.fifth_contract) or s.contexts_trace<s.fifth_trace:raise ValueError('prior epoch incomplete')
        prior=dict(s.values);tail=s.trace[s.contexts_trace:]
        for j,v in enumerate(self.fifth_data):prior[DEST+j]=v
        super().validate(replace(s,trace=s.trace[:s.contexts_trace],values=tuple(sorted(prior.items()))))
        # Replay the exact per-access contract including completion events.
        pos=0;last=None
        for j,(_,op,a,v) in enumerate(self.contexts_contract[:k]):
            if pos>=len(tail) or tail[pos][1:]!=('write' if op=='w' else 'read',a,v,'ok'):raise ValueError('context access mismatch')
            tick=tail[pos][0];pos+=1
            if op=='ready':
                data=self.context_data[self.epoch(j)]
                if data is not None:
                    if tail[pos:pos+SIZE]!=tuple((tick,'event',DEST+i,x,'ok') for i,x in enumerate(data)):raise ValueError('context delivery mismatch')
                    pos+=SIZE;last=data
        rest=tail[pos:]
        for t in rest:
            if t[4]!='ok':continue
            if k>=len(self.contexts_contract) or self.contexts_contract[k][1]!='wait' or t[1:]!=('read',0x714c,1,'ok'):raise ValueError('unexpected context access')
        if last is None:last=self.fifth_data
        vals=dict(s.values)
        if bytes(vals[DEST+i] for i in range(SIZE))!=last:raise ValueError('context data mismatch')
    def restore(self,s):
        super().restore(s);self.contexts_cursor,self.contexts_trace=s.contexts_cursor,s.contexts_trace

def run_case(raw,im,bank,config,deliver,busy):
    b=ContextStartupBus(raw,config,deliver,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-copy') as c:
        b.run(c,60000,stops=(0xdcd9,));u=UartBoot(c,b,2)
        for _ in range(16000):
            if c.pc==0x799d:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no contexts entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick;mid=None
            for _ in range(12000):
                if c.pc==0x79b1:stop='breakpoint';break
                if c.pc==0x79a7 and mid is None:mid=u.snapshot()
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode']==0x22:calls.append((f['pc'],f['next_pc']))
            else:stop='budget'
            first_done=deliver[0] and None not in busy[0]
            complete=first_done and deliver[1] and None not in busy[1]
            if complete:
                assert stop=='breakpoint' and (0x5f88,0x79a7) in calls and (0x5f88,0x79b1) in calls
                assert c.state()['sfr'][1]==0x71 and c.state()['sfr'][6]==0
            elif (None in busy[0]) or (first_done and None in busy[1]):
                assert stop=='budget' and c.pc in (0xdede,0xdee1,0xdee2)
            else:assert stop=='trap' and (f['pc'],f['address'])==(0x59fe,DEST),f
            assert b.values[0x4c13]==int(first_done) and b.values[0x4c14]==int(complete)
            n=int(first_done)+int(complete)
            assert len([t for t in b.trace[b.contexts_trace:] if t[1]=='event'])==SIZE*n
            if complete:
                for i,data in enumerate(b.context_data):
                    assert bytes(b.values[0x4cfe+120*i+j] for j in range(8))==data[112:120]
            return {'config':config,'deliver':deliver,'busy':busy,'steps':b.tick,'stop':stop,'pc':c.pc,'epochs':n,'contexts':n,'fault':f if stop=='trap' else None,'trace_sha256':digest(b.trace[b.contexts_trace:])},mid
        row,mid=finish();end=u.snapshot();u.restore(before);again,mid2=finish();assert row==again and mid==mid2 and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        if mid is not None:
            u.restore(mid);assert u.snapshot()==mid
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,(True,True),((0,0),(0,0))),(1,(True,True),((1,2),(2,1))),
        (0,(False,True),((0,0),(0,0))),(0,(True,False),((0,0),(0,0))),
        (0,(True,True),((None,0),(0,0))),(1,(True,True),((0,0),(0,None))))
    rows=[run_case(raw,im,b,*p) for b in (0,1) for p in cases];assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 contexts:',r['cases'],'cases /',r['replays'],'replays')
if __name__=='__main__':main()
