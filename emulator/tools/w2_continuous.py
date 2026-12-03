"""Continuous original W2 reset through first callback, bounded observations.

No caller PC/SP/IRAM/SFR initialization. Prior startup byte values are
retained. Only the previously missing 0002 observation is explicit.
This is a storage-controller boot experiment, not physical validation.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_b575_return import ReturnStartupBus
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_caller_reference import PREFIX,contract


class ContinuousBus(ReturnStartupBus):
    def __init__(self,raw,config,status,readback,x2):
        integer(status,255)
        if type(readback) is not bool:raise ValueError('explicit readback required')
        if x2 is not None:integer(x2,255)
        super().__init__(raw,config,status)
        self.caller_start=len(self.contexts_contract)
        # Prior boot already produces these two values under its fixed profile.
        # They are checked against actual state at the caller boundary.
        suffix,self.missing,self.target=contract(readback,x2,0xfb,4,False,2)
        self.caller_contract=tuple(suffix)
        self.contexts_contract+=self.caller_contract
        self.extra={a:0 for _,op,a,_ in suffix if op=='w' and a not in self.rules}
        if x2 is not None:self.extra[2]=x2
        if set(self.extra)&self.rules.keys():raise ValueError('overlapping observations')
        self.x2=x2
        old=self.profile
        Bus.__init__(self,self.regions+tuple(Region(a,a,'explicit continuous caller byte',reset=v,write_mask=0 if a==2 else 255) for a,v in sorted(self.extra.items())))
        self.profile=digest((old,self.profile,readback,x2,'continuous-caller-v1'))

    def inject(self,values):
        if type(values) is tuple and any(a in self.extra for a,_ in values):
            raise ValueError('caller observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in self.extra:raise ValueError('caller observations are profile-only')
        return super().schedule(tick,a,v)

    def validate(self,s):
        super().validate(s)
        if any(e[2] in self.extra for e in s.pending):raise ValueError('pending caller event')
        values=dict(s.values)
        if self.x2 is not None and values[2]!=self.x2:raise ValueError('caller input mismatch')
        # All new bytes are bound to their last actual CPU write or initial
        # explicit seed. Parent validates ordered context trace and cursor.
        extra=dict(self.extra)
        for _,op,a,v,out in s.trace:
            if a in extra and out=='ok':
                if op=='event':raise ValueError('unexpected caller event')
                if op=='write':extra[a]=v
        if any(values[a]!=v for a,v in extra.items()):raise ValueError('caller byte mismatch')


def run_case(raw,im,bank,config,status,readback,x2):
    b=ContinuousBus(raw,config,status,readback,x2)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-return') as c:
        p=b.run(c,60000,stops=(0xdcd9,))
        assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(23000):
            if c.pc==0x7c5c:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original caller entry')
        assert b.contexts_cursor==b.caller_start
        s=c.state();i=s['iram'];r=s['sfr']
        assert r[1]==0x6f and r[6]==0 and r[0x28]==4
        assert not i[0x20]&0x80 and b.values[0x7054]==0xfb and b.values[0x7058]==4
        start=b.tick;n=len(b.trace);tx_start=len(u.events)
        before=u.snapshot()
        def finish():
            root=False;fault=None;stop='budget'
            for _ in range(512):
                if c.pc==0x7c6f and not root:
                    root=True;st=c.state();i=st['iram'];r=st['sfr']
                    assert b.contexts_cursor==b.caller_start+len(PREFIX)
                    assert r[1]==0x6f
                    assert tuple(i[a] for a in (0x68,0x69,0x6c,0x6d))==(0xc6,0xac,0x86,0x18)
                f=u.step()
                if f['reason']!='ok':
                    stop='missing';fault=(f['pc'],f['address'],f['reason']);break
                if f['pc']==0x5aeb:
                    stop='callback';break
            assert root and b.contexts_cursor==len(b.contexts_contract)
            if b.missing is not None:
                assert stop=='missing' and fault==(*b.missing,'unmodeled-xdata'),(fault,b.missing)
            else:
                st=c.state();i=st['iram'];r=st['sfr']
                assert stop=='callback' and c.pc==b.target and r[1]==0x71 and tuple(i[0x70:0x72])==(0xdd,0x7c)
                assert r[6]==0 and r[0x28]==4
            assert not any(e[0]=='tx' for e in u.events[tx_start:])
            assert u.pending is None
            return {'config':config,'status':status,'readback':readback,'x2':x2,'stop':stop,'pc':c.pc,
                    'entry_tick':start,'steps':b.tick,'caller_steps':b.tick-start,
                    'trace_sha256':digest(b.trace[n:]),'uart_sha256':digest(u.events),
                    'fault':fault,'entry_pending':before.pending is not None}
        row=finish();end=u.snapshot()
        u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        return row


def compare(raw):
    im=parse(raw,BASELINE)
    cases=((0,0,False,None),(0,0,True,None),(0,0,True,0),(0,0,True,16),
           (0,3,True,255),(1,0,True,0),(1,3,True,16))
    rows=[[run_case(raw,im,b,*p) for p in cases] for b in (0,1)]
    assert rows[0]==rows[1]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':2*len(cases),'replays':2*len(cases),
            'outcomes':dict(Counter(r['stop'] for bank in rows for r in bank)),
            'matrix_sha256':digest(rows),'rows':rows[0],'hardware_validated':False,
            'scope':'continuous native original reset to first callback or missing observation; no CPU reseed'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 continuous:',r['cases'],'cases /',r['replays'],'replays')


if __name__=='__main__':main()

