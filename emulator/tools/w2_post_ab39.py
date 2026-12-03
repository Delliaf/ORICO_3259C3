"""Extend native AB39 with exact D746/B93E original continuation.

7033 and 70F5 are explicit observations, not inferred physical reset state.
Older TransferBus and prior profiles unchanged.
"""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.tools.w2_ab39 import TransferBus,R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

NEW=frozenset((0x7033,0x70fd,0x7cf5,0x7cf6,0x7cf7,0x70f5))

def post_contract(x,y):
    e=[W(0xd74a,0x7c20,0),W(0xd750,0x7c0d,13),W(0xd755,0x7c0f,12),
       W(0xb942,0x3461,0)]
    if x is None:return tuple(e)
    e.extend((R(0xb946,0x7033,x),W(0xb950 if x==2 else 0xb95d,0x70fd,15),
              W(0xb963,0x7cf5,0x79 if x==2 else 0x49),W(0xb967,0x7cf6,0x53),W(0xb96b,0x7cf7,0x16)))
    if y is None:return tuple(e)
    e.extend((R(0xb96f,0x70f5,y),W(0xb972,0x70f5,y&127),
              R(0x791f,1,0),W(0x7922,1,0xc8)))
    return tuple(e)

class PostTransferBus(TransferBus):
    def __init__(self,x=None,y=None):
        for v in (x,y):
            if v is not None:integer(v,255)
        if x is None and y is not None:raise ValueError('7033 observation required before70F5')
        super().__init__(bytes.fromhex('1c000000'),0,(0,0),bytes(range(8)))
        self.x,self.y=x,y
        self.post_start=len(self.contract);self.contract+=post_contract(x,y)
        extra=tuple(Region(a,a,'exact D746/B93E continuation',reset=x if a==0x7033 else y if a==0x70f5 else 0,
                           readable=a in (0x7033,0x70f5),write_mask=0 if a==0x7033 else 255)
                    for a in sorted(NEW & {a for _,_,a,_ in self.contract}))
        assert not any(a in self.rules for a in NEW)
        old=self.profile;Bus.__init__(self,self.regions+extra)
        self.profile=hashlib.sha256(json.dumps([old,self.profile,x,y,'post-ab39-v1']).encode()).hexdigest()

    def read(self,a):
        if a in NEW and not (self.cursor>=self.post_start and self.cursor<len(self.contract) and self.fresh):
            return self.deny('read',a,None)
        return super().read(a)

    def write(self,a,v):
        if a in NEW and not (self.cursor>=self.post_start and self.cursor<len(self.contract) and self.fresh):
            return self.deny('write',a,v)
        return super().write(a,v)

    def inject(self,values):
        if type(values) is tuple and any(a in NEW for a,_ in values):raise ValueError('post transfer observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in NEW:raise ValueError('post transfer observations are profile-only')
        return super().schedule(tick,a,v)

    def validate(self,s):
        super().validate(s)
        if any(e[2] in NEW for e in s.pending):raise ValueError('invalid post-transfer event')
        if s.cursor>=self.post_start and not s.fresh:raise ValueError('post transfer requires fresh prior data')

def run_case(im,bank,x,y):
    b=PostTransferBus(x,y)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint' and p['steps']==26343
        u=UartBoot(c,b,2);before=u.snapshot()
        def finish():
            r=u.run(2048);f=r['last']
            expected=(0xb946,0x7033) if x is None else (0xb96f,0x70f5) if y is None else (0x7926,0x5084)
            assert r['stop']=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
            assert (f['pc'],f['address'])==expected,(f,expected)
            assert b.fresh and b.cursor==len(b.contract) and r['jumps']==[0x2498]
            assert (b.values[0x7c20],b.values[0x7c0d],b.values[0x7c0f])==(0,13,12)
            if x is not None:
                assert [b.values[a] for a in (0x70fd,0x7cf5,0x7cf6,0x7cf7)]==[15,0x79 if x==2 else 0x49,0x53,0x16]
            if y is not None:
                assert b.values[0x70f5]==y&127 and b.values[1]==0xc8
                assert c.state()['sfr'][1]==0x71
            return {'x7033':x,'x70f5':y,'steps':b.tick,'fault':f,'post_count':len(b.contract)-b.post_start,
                    'trace_sha256':digest(b.trace[b.activation_trace:]),'uart_sha256':digest(u.events)}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((None,None),(0,None),(2,None),(0,0),(2,255),(255,128))
    rows=[run_case(im,b,*args) for b in (0,1) for args in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],
            'matrix_sha256':digest(rows),'hardware_validated':False,'scope':'continuous reset through AB39 and D746/B93E'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('W2 post AB39:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
