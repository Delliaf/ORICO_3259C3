"""DIAG-backed W2 startup through CAE6 and original RAM clears.

The verified image header supplies an explicit transfer observation under the
AB39 address hypothesis. No generic flash or DMA semantics, no reset seeding
from host diagnostics. Prior original writes establish 3471..73,5082,4C77.
"""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.hardware.bus import Bus,Region,integer
from emulator.tools.w2_ab39 import TransferBus,R,W
from emulator.tools.w2_post_ab39 import PostTransferBus,post_contract,NEW as POST_NEW
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

DIAG_COMMIT='e7605462ce355e5038b5c2c521b64942fba7634e'
SELECTOR=bytes.fromhex('a14013a1')
CACHE=bytes.fromhex('0c000100c7d820029f00a14013a1')
VERSION=bytes.fromhex('69010007')
REGS=(0x5084,0x5085,0x5089,0x5087,0x5088)
SITES=((0x7926,0x7929),(0x792b,0x792e),(0x7932,0x7935),(0x7939,0x793c),(0x793e,0x7941))
MASKS=(8,4,0x11,0x40,0x80)
CLEAR=((0x4e0f,0x60),(0x4df6,0x18),(0x4c8e,0x68),(0x4c5f,0x1a),(0x4c13,3))

def header_observation(raw,config):
    integer(config,255)
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=BASELINE:
        raise ValueError('verified original baseline bytes required')
    off=(0x20000 if config else 0)+0x18
    data=raw[off:off+8]
    if data[1:5]!=VERSION:raise ValueError('DIAG version correspondence changed')
    return data

def rmw_contract(observations):
    if type(observations) is not tuple or len(observations)!=5:
        raise ValueError('five explicit observations, None for omitted suffix')
    e=[];missing=False
    for a,(r,w),m,v in zip(REGS,SITES,MASKS,observations):
        if v is None:missing=True;continue
        if missing:raise ValueError('explicit observation after missing predecessor')
        integer(v,255)
        e.extend((R(r,a,v),W(w,a,v|m)))
    if missing:return tuple(e)
    # These are actual reset-origin RAM/latch values, not DIAG samples.
    e.extend((R(0x7945,0x5082,0x40),W(0x7948,0x5082,0x48),
              R(0xcae9,0x4c77,0),R(0xcafc,0x5082,0x48),W(0xcaff,0x5082,0x4e),
              R(0xcb03,0x5089,observations[2]|0x11),W(0xcb06,0x5089,observations[2]|0x13)))
    for a,n in CLEAR:e.extend(W(0xaaf1,a+i,0) for i in range(n))
    return tuple(e)

class DiagStartupBus(PostTransferBus):
    """Fixed DIAG reply + explicit header readback, site-scoped RMW suffix."""
    def __init__(self,raw,config,observations,x=0,y=0,busy=(0,0)):
        for v in (x,y):integer(v,255)
        data=header_observation(raw,config)
        suffix=rmw_contract(observations)
        TransferBus.__init__(self,SELECTOR,config,busy,data)
        self.x,self.y=x,y
        self.post_start=len(self.contract);self.contract+=post_contract(x,y)
        self.rmw_start=len(self.contract);self.contract+=suffix
        extra=tuple(Region(a,a,'DIAG profile exact post-transfer sites',reset=x if a==0x7033 else y if a==0x70f5 else 0,
                           readable=a in (0x7033,0x70f5),write_mask=0 if a==0x7033 else 255) for a in sorted(POST_NEW))
        extra+=tuple(Region(a,a,'DIAG profile explicit RMW observation',reset=v) for a,v in zip(REGS,observations) if v is not None)
        assert not any(a in self.rules for a in POST_NEW|set(REGS))
        old=self.profile;Bus.__init__(self,self.regions+extra)
        self.profile=hashlib.sha256(json.dumps([old,self.profile,config,x,y,observations,DIAG_COMMIT,'diag-rmw-v1']).encode()).hexdigest()
        self.observations=observations

    def _rmw_allowed(self,a):
        return a not in REGS or (self.fresh and self.rmw_start<=self.cursor<len(self.contract))

    def read(self,a):
        if not self._rmw_allowed(a):return self.deny('read',a,None)
        if self._pc==0x7945 and a==0x5082:
            if not any(t[1:]==('write',a,0x40,'ok') for t in self.trace):
                return self.deny('read',a,None)
        if self._pc==0xcae9 and a==0x4c77:
            if not any(t[1:]==('write',a,0,'ok') for t in self.trace):
                return self.deny('read',a,None)
        return super().read(a)

    def write(self,a,v):
        if not self._rmw_allowed(a):return self.deny('write',a,v)
        return super().write(a,v)

    def inject(self,values):
        if type(values) is tuple and any(a in REGS for a,_ in values):raise ValueError('RMW observations are profile-only')
        return super().inject(values)

    def schedule(self,tick,a,v):
        if a in REGS:raise ValueError('RMW observations are profile-only')
        return super().schedule(tick,a,v)

    def validate(self,s):
        super().validate(s)
        if any(e[2] in REGS for e in s.pending):raise ValueError('invalid RMW pending event')

def run_case(raw,im,bank,config,obs,x,y,busy):
    b=DiagStartupBus(raw,config,obs,x,y,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint' and p['steps']==26343
        u=UartBoot(c,b,2);before=u.snapshot()
        def finish():
            jumps=[];calls=[];start=b.tick
            for _ in range(4096):
                if c.pc==0x797f:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode']==0x73 and f['pc']==0x5aad:jumps.append(f['next_pc'])
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:raise AssertionError('budget exhausted')
            assert jumps==[0x252b] and b.fresh and b.cursor==len(b.contract)
            assert bytes(b.values[a] for a in range(0x3470,0x347e))==CACHE
            assert bytes(b.values[a] for a in range(0x34a5,0x34a9))==VERSION
            assert all(any(t[1:]==('write',a,v,'ok') for t in b.trace[:b.activation_trace])
                       for a,v in zip(range(0x3471,0x3474),CACHE[1:4]))
            assert (0xab85,0x7916,0x22) in calls
            if None in obs:
                i=obs.index(None);assert stop=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
                assert (f['pc'],f['address'])==(SITES[i][0],REGS[i]),f
            else:
                assert stop=='breakpoint' and c.state()['sfr'][1]==0x71
                assert (0xcb07,0x794c,0x22) in calls
                assert (0xdf54,0x794f,0x22) in calls and (0xdf55,0x7952,0x22) in calls
                assert b.values[0x5082]==0x4e and b.values[0x5089]==obs[2]|0x13
                assert all(b.values[a+i]==0 for a,n in CLEAR for i in range(n))
                assert sum(n for _,n in CLEAR)==253
            return {'config':config,'obs':obs,'x7033':x,'x70f5':y,'busy':busy,'steps':b.tick,'stop':stop,'pc':c.pc,
                    'fault':f if stop=='trap' else None,'rmw_accesses':b.cursor-b.rmw_start,
                    'trace_sha256':digest(b.trace[b.activation_trace:]),'uart_sha256':digest(u.events),
                    'cache_match':True,'version_match':True}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE)
    cases=[(0,(0,)*i+(None,)*(5-i),0,0,(0,0)) for i in range(5)]
    cases.extend(((0,(0,)*5,0,0,(0,0)),(1,(255,)*5,2,255,(1,3)),
                  (255,(0x55,0xaa,0x11,0x80,0x40),255,128,(7,1))))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'diag_commit':DIAG_COMMIT,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through DIAG-corresponding SPI ID/header, explicit RMW and original CAE6/clear loops'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 DIAG startup:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
