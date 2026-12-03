"""Bounded original foreground loop after continuous native reset.

The historical Phase16 site set constrains accesses. Actual prior boot
values are retained; no additional read observations are added. No synthetic callback entry, external ready transition or IRQ.
"""
import argparse
from collections import Counter
from dataclasses import dataclass,replace
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_contexts import ContextState
from emulator.tools.w2_continuous import ContinuousBus
from emulator.tools.w2_loop_reference import SITES

WRITABLE=frozenset(a for _,op,a in SITES if op=='w')
# Earlier AB39 treats the selector as read-only. Only the two historical
# foreground producer sites may change it after the qualified transition.
SELECTOR_WRITES=frozenset(((0x8633,0x4ff8),(0x863b,0x4ff8)))
OMIT_READ=(0x862b,0x7058)


@dataclass(frozen=True)
class LoopState(ContextState):
    loop_trace:int|None
    loop_values:tuple
    loop_sites:tuple


class LoopBus(ContinuousBus):
    def __init__(self,raw,config,status,x2,omit_read=False):
        if type(omit_read) is not bool:raise ValueError('explicit omission selection required')
        integer(x2,255)
        super().__init__(raw,config,status,True,x2)
        self.omit_read=omit_read
        self.loop_regions={a:0 for a in WRITABLE if a not in self.rules}
        old=self.profile
        Bus.__init__(self,self.regions+tuple(Region(a,a,'bounded foreground observation/write',reset=v) for a,v in sorted(self.loop_regions.items())))
        self.profile=digest((old,self.profile,omit_read,sorted(SITES),'continuous-loop-v2'))
        self.loop_trace=None
        self.loop_values=()
        self.loop_sites=[]
        self.known=set()

    def initial_known(self,trace,values):
        # A previous CPU read/write or explicit event is provenance in this
        # model. Previously unobserved values remain unavailable.
        return {a for _,op,a,v,out in trace if out=='ok' and op in ('read','write','event')} & values.keys()

    def step(self,cpu):
        f=super().step(cpu)
        if self.loop_trace is None and f['reason']=='ok' and f['pc']==0x5aeb:
            if cpu.pc!=self.target or self.contexts_cursor!=len(self.contexts_contract):
                raise RuntimeError('invalid foreground transition')
            self.loop_trace=len(self.trace)
            self.loop_values=tuple(sorted(self.values.items()))
            self.known=self.initial_known(self.trace,self.values)
        return f

    def readable(self,pc,a):
        return not (self.omit_read and (pc,a)==OMIT_READ)

    def read(self,a):
        if self.loop_trace is None:return super().read(a)
        self.loop_sites.append(self._pc)
        if (self._pc,'r',a) not in SITES or a not in self.known or a not in self.rules or not self.readable(self._pc,a):
            return self.deny('read',a,None)
        # Explicit site-specific readback hypothesis for prior writes. Earlier
        # write-only profiles remain unchanged, and no physical claim follows.
        v=self.values[a]
        self.trace.append((self.tick,'read',a,v,'ok'))
        return v

    def writable(self,pc,a):
        return a in self.rules and (self.rules[a].write_mask==255 or (pc,a) in SELECTOR_WRITES)

    def write(self,a,v):
        if self.loop_trace is None:return super().write(a,v)
        self.loop_sites.append(self._pc)
        if (self._pc,'w',a) not in SITES or not self.writable(self._pc,a):
            return self.deny('write',a,v)
        integer(v,255)
        if (self._pc,a) in SELECTOR_WRITES:
            self.values[a]=v
            self.trace.append((self.tick,'write',a,v,'ok'))
        else:Bus.write(self,a,v)
        self.known.add(a)

    def inject(self,values):
        if self.loop_trace is not None or (type(values) is tuple and any(a in self.loop_regions for a,_ in values)):
            raise ValueError('no external foreground transitions')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if self.loop_trace is not None or a in self.loop_regions:
            raise ValueError('no scheduled foreground transitions')
        return super().schedule(tick,a,v)

    def snapshot(self):
        return LoopState(**vars(super().snapshot()),loop_trace=self.loop_trace,loop_values=self.loop_values,loop_sites=tuple(self.loop_sites))

    def validate(self,s):
        if not isinstance(s,LoopState):raise ValueError('invalid loop state')
        if s.loop_trace is None:
            super().validate(s)
            if s.loop_values or s.loop_sites:raise ValueError('inactive loop state')
            if any(dict(s.values)[a]!=v for a,v in self.loop_regions.items()):raise ValueError('premature loop byte')
            return
        integer(s.loop_trace,len(s.trace))
        if s.contexts_cursor!=len(self.contexts_contract) or s.pending:
            raise ValueError('incomplete foreground boundary')
        super().validate(replace(s,trace=s.trace[:s.loop_trace],values=s.loop_values))
        values=dict(s.loop_values)
        if any(values[a]!=v for a,v in self.loop_regions.items()):raise ValueError('premature loop byte')
        known=self.initial_known(s.trace[:s.loop_trace],values)
        tail=s.trace[s.loop_trace:]
        if len(tail)!=len(s.loop_sites):raise ValueError('loop site count')
        last=-1
        for pc,(tick,op,a,v,out) in zip(s.loop_sites,tail):
            integer(pc,65535);integer(a,65535);integer(tick,s.tick)
            if tick<last:raise ValueError('loop trace time order')
            last=tick
            if op not in ('read','write') or out not in ('ok','denied-site-state'):
                raise ValueError('invalid loop trace')
            allowed=(pc,'r' if op=='read' else 'w',a) in SITES and a in self.rules
            allowed=allowed and ((a in known and self.readable(pc,a)) if op=='read' else self.writable(pc,a))
            if (out=='ok')!=allowed:raise ValueError('loop permission mismatch')
            if op=='write':
                integer(v,255)
                if allowed:values[a]=v;known.add(a)
            elif allowed:
                if v!=values[a]:raise ValueError('loop readback mismatch')
            elif v is not None:raise ValueError('invalid denied read')
        if values!=dict(s.values):raise ValueError('loop state/trace mismatch')

    def restore(self,s):
        super().restore(s)
        self.loop_trace=s.loop_trace;self.loop_values=s.loop_values;self.loop_sites=list(s.loop_sites)
        self.known=self.initial_known(s.trace[:s.loop_trace],dict(s.loop_values)) if s.loop_trace is not None else set()
        if s.loop_trace is not None:
            self.known.update(a for _,op,a,v,out in s.trace[s.loop_trace:] if op=='write' and out=='ok')


def run_case(raw,im,bank,config,status,x2,turns,omit_read=False):
    integer(turns,64)
    if turns<1:raise ValueError('at least one turn')
    b=LoopBus(raw,config,status,x2,omit_read)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-return') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(23000):
            if c.pc==0x7c5c:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no caller entry')
        assert b.contexts_cursor==b.caller_start and b.values[0x7054]==0xfb and b.values[0x7058]==4
        before=u.snapshot();start=b.tick
        def finish():
            roots=[];calls=[];returns=[];stack=[];fault=None;stop='budget'
            for _ in range(16000):
                if c.pc==0x7c6f:
                    st=c.state();i=st['iram'];r=st['sfr']
                    assert r[1]==0x6f and r[6]==0 and not stack
                    roots.append((i[0x68]*256+i[0x69],i[0x6c]*256+i[0x6d]))
                    if len(roots)==turns+1:stop='turns';break
                f=u.step()
                if f['reason']!='ok':
                    stop='missing';fault=(f['pc'],f['address'],f['reason']);break
                if f['pc']==0x5aeb:
                    st=c.state();i=st['iram'];r=st['sfr'];sp=r[1]
                    ret=i[sp]*256+i[sp-1]
                    assert sp==0x71 and ret in (0x7cdd,0x7ced)
                    stack.append(ret);calls.append((ret,c.pc))
                if c.pc in (0x7cdd,0x7ced):
                    assert stack and c.pc==stack.pop() and c.state()['sfr'][1]==0x6f
                    returns.append(c.pc)
            if omit_read:
                assert stop=='missing' and fault==(*OMIT_READ,'unmodeled-xdata'),(stop,fault,roots)
                assert calls==[(0x7cdd,0xc6ac),(0x7ced,0x8618)] and returns==[0x7cdd]
            else:
                assert stop=='turns' and len(calls)==len(returns)==2*turns,(stop,fault,roots)
                assert roots==[(0xc6ac,0x8618)]+[(0xc6ac,0x7f5d)]*turns
                assert calls==[(0x7cdd,0xc6ac),(0x7ced,0x8618)]+[(0x7cdd,0xc6ac),(0x7ced,0x7f5d)]*(turns-1)
                assert returns==[0x7cdd,0x7ced]*turns
            return {'config':config,'status':status,'x2':x2,'stop':stop,'pc':c.pc,'fault':fault,
                    'entry_tick':start,'steps':b.tick,'loop_steps':b.tick-start,
                    'turns':max(0,len(roots)-1),'omit_read':omit_read,'initial_pair':roots[0],'final_pair':roots[-1],
                    'root_sha256':digest(roots),'calls':len(calls),'returns':len(returns),
                    'trace_sha256':digest(b.trace),'uart_sha256':digest(u.events)}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        # Structural negative controls, not authentication of arbitrary snapshots.
        bs=end.cpu.bus
        malformed=(replace(bs,loop_sites=bs.loop_sites[:-1]),
                   replace(bs,loop_trace=None),
                   replace(bs,values=tuple((a,v^1 if a==2 else v) for a,v in bs.values)))
        for bad in malformed:
            try:u.restore(replace(end,cpu=replace(end.cpu,bus=bad)))
            except ValueError:pass
            else:raise AssertionError('malformed foreground snapshot accepted')
            assert u.snapshot()==end
        return row


def compare(raw):
    im=parse(raw,BASELINE)
    cases=((0,0,0,64),(0,3,16,64),(1,0,0,64),(1,3,16,64),
           (0,0,0,64,True),(1,3,16,64,True))
    rows=[[run_case(raw,im,b,*p) for p in cases] for b in (0,1)]
    assert rows[0]==rows[1]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':2*len(cases),'replays':2*len(cases),
            'outcomes':dict(Counter(r['stop'] for bank in rows for r in bank)),
            'matrix_sha256':digest(rows),'rows':rows[0],'hardware_validated':False,
            'turns':sum(r['turns'] for bank in rows for r in bank),
            'complete_callback_returns':sum(r['returns'] for bank in rows for r in bank if r['stop']=='turns'),
            'additional_read_observations':0,'snapshot_negative_controls':6*len(cases),
            'scope':'continuous native original bounded foreground; prior boot observations only after first callback, no CPU reseed or external ready transition'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 loop:',r['cases'],'cases /',r['replays'],'replays',r['outcomes'])


if __name__=='__main__':main()

