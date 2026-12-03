"""Original CB6B and second DE01/CB08/C86E, following DIAG startup.

Readbacks are an explicit same-byte-latch hypothesis. No automatic hardware
readiness or physical MMIO semantics; previous actual writes are required.
"""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.tools.w2_diag_startup import DiagStartupBus,CACHE,VERSION
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

CB6B=(W(0xcb6f,0x4e17,0),W(0xcb72,0x4e18,1),W(0xcb74,0x4e19,1),W(0xcb76,0x4e1a,1),
      W(0xcb7a,0x4e06,1),*(W(0x5a86,0x4e0a+i,v) for i,v in enumerate((0,0,0x17,0x70))),
      W(0xcb8a,0x4e03,255))
PREFIX=CB6B+(R(0xde04,0x7c20,0),W(0xcb0d,0x7c02,0x42),W(0xcb13,0x7c0d,0x4d),
             W(0xcb19,0x7c0f,0x4f),W(0xcb1c,0x7c10,0x50),W(0xcb22,0x7c12,0x52))
REPEAT=(R(0xc871,0x7054,251),W(0xc874,0x7054,251),
        R(0xc876,0x7055,95),W(0xc879,0x7055,95),
        R(0xc87b,0x7056,251),W(0xc87e,0x7056,251),
        R(0xc87f,0x7056,251),W(0xc882,0x7056,251),
        R(0xc886,0x7059,0),W(0xc889,0x7059,0),
        R(0xc88d,0x7058,4),W(0xc890,0x7058,4),
        R(0xd591,0x4ff9,0),R(0xd597,0x705a,0),W(0xd59a,0x705a,0))

class RepeatInitBus(DiagStartupBus):
    def __init__(self,raw,config,repeat_readback=False,x=0,y=0,busy=(0,0)):
        if type(repeat_readback) is not bool:raise ValueError('explicit repeat readback selection')
        super().__init__(raw,config,(0,)*5,x,y,busy)
        self.repeat_start=len(self.contract)
        self.contract+=PREFIX+(REPEAT if repeat_readback else ())
        self.repeat_readback=repeat_readback
        self.profile=hashlib.sha256(json.dumps([self.profile,repeat_readback,'repeat-init-v1']).encode()).hexdigest()

    def read(self,a):
        if self.repeat_start<=self.cursor<len(self.contract):
            pc,op,addr,v=self.contract[self.cursor]
            if (self._pc,a)==(pc,addr) and op=='r':
                # Require previous successful original write, not reset default,
                # except 4FF9 which was an explicit earlier config observation.
                if a!=0x4ff9:
                    prior=[t[3] for t in self.trace if t[1]=='write' and t[2]==a and t[4]=='ok']
                    if not prior or prior[-1]!=v:return self.deny('read',a,None)
        return super().read(a)

def run_case(raw,im,bank,config,repeat,x,y,busy):
    b=RepeatInitBus(raw,config,repeat,x,y,busy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-uart') as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(4096):
            if c.pc==0x797f:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original entry')
        assert b.cursor==b.repeat_start and b.fresh
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(512):
                if c.pc==0x7985:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode'] in (0x12,0x22):calls.append((f['pc'],f['next_pc'],f['opcode']))
            else:raise AssertionError('budget exhausted')
            assert b.cursor==len(b.contract)
            assert (0xcb8b,0x7982,0x22) in calls
            assert bytes(b.values[a] for a in range(0x4e0a,0x4e0e))==bytes.fromhex('00001770')
            assert b.values[0x4e03]==255 and b.values[0x4e06]==1
            if repeat:
                assert stop=='breakpoint' and (0xd59b,0x7985,0x22) in calls
                assert c.state()['sfr'][1]==0x71
                assert [b.values[a] for a in (0x7054,0x7055,0x7056,0x7058,0x7059,0x705a)]==[251,95,251,4,0,0]
            else:
                assert stop=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
                assert (f['pc'],f['address'])==(0xc871,0x7054)
            assert bytes(b.values[a] for a in range(0x3470,0x347e))==CACHE
            assert bytes(b.values[a] for a in range(0x34a5,0x34a9))==VERSION
            return {'config':config,'repeat_readback':repeat,'x7033':x,'x70f5':y,'busy':busy,
                    'steps':b.tick,'additional_steps':b.tick-start,'stop':stop,'pc':c.pc,
                    'fault':f if stop=='trap' else None,'access_count':b.cursor-b.repeat_start,
                    'trace_sha256':digest(b.trace[b.activation_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False,0,0,(0,0)),(0,True,0,0,(0,0)),
                                 (1,True,2,255,(1,3)),(255,True,255,128,(7,1)))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through second CB6B/DE01/CB08/C86E/D58E, explicit repeat readback'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 repeat init:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
