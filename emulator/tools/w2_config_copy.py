"""Original 96FA configuration consumer with bounded AB00 copy profile.

The source bytes belong to the independently delivered image-slice observation.
Only actual original copy sites, exact order and destination addresses admitted.
"""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.tools.w2_second_block import BlockStartupBus
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

COPIES=((0x3810,0x3e38,24),(0x3810,0x3e50,24),(0x3810,0x3e68,24),
        (0x3828,0x4a80,32),(0x3848,0x4aa0,32))

def copy_contract(data):
    if data is None or data[0x200]!=3:raise ValueError('verified flags03 observation required')
    out=[]
    for i,(src,dst,n) in enumerate(COPIES):
        if i==3:out.append(R(0x974b,0x34a9,3))
        for j in range(n):
            v=data[src-0x3600+j]
            out.extend((R(0xab11,src+j,v),W(0xab15,dst+j,v)))
    return tuple(out)

class CopyStartupBus(BlockStartupBus):
    def __init__(self,raw,config,permit_copy=False):
        if type(permit_copy) is not bool:raise ValueError('explicit copy permission required')
        super().__init__(raw,config,True,1,(0,0))
        self.copy_start=len(self.block_contract)
        if permit_copy:
            self.block_contract+=copy_contract(self.block_data)
        self.permit_copy=permit_copy
        self.profile=hashlib.sha256(json.dumps([self.profile,permit_copy,'config-copy-v1']).encode()).hexdigest()

def run_case(raw,im,bank,config,permit_copy,mode):
    b=CopyStartupBus(raw,config,permit_copy)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches=mode) as c:
        p=b.run(c,60000,stops=(0xdcd9,));assert p['stop']=='breakpoint'
        u=UartBoot(c,b,2)
        for _ in range(4096):
            if c.pc==0x7988:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original consumer')
        before=u.snapshot()
        def finish():
            calls=[];returns=[];enter=None;mid=None;start=b.tick
            for _ in range(4096):
                if c.pc==0x798b:stop='breakpoint';break
                if c.pc==0xab00:
                    s=c.state();bank=(s['sfr'][0x50]>>3)&3;r=s['iram'][8*bank:8*bank+8]
                    enter=(r[6]*256+r[7],r[4]*256+r[5],r[3],s['sfr'][1],s['sfr'][0x28]&0x80)
                    calls.append(enter[:3])
                    assert s['sfr'][6]==0
                if c.pc==0xab11 and mid is None:
                    mid=u.snapshot();assert mid.cpu.sfr[6]==1
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['pc']==0xab1b:
                    assert enter is not None
                    src,dst,n,sp,ea=enter;s=c.state();sr=s['sfr']
                    assert sr[6]==0 and sr[1]==sp-2 and (sr[0x28]&0x80)==ea
                    assert sr[2]+256*sr[3]==dst+n and sr[4]+256*sr[5]==src+n
                    returns.append(f['next_pc']);enter=None
            else:raise AssertionError('budget exhausted')
            assert b.block_cursor==len(b.block_contract)
            if config:
                assert stop=='breakpoint' and not calls and not returns and mid is None
            elif permit_copy:
                assert stop=='breakpoint' and calls==list(COPIES)
                assert returns==[0x973f]*3+[0x975c,0x9769]
                assert c.state()['sfr'][6]==0 and c.state()['sfr'][1]==0x71
                for src,dst,n in COPIES:
                    assert bytes(b.values[dst+j] for j in range(n))==b.block_data[src-0x3600:src-0x3600+n]
            else:
                assert stop=='trap'
                wanted=(0xab08,0x85,'unmodeled-sfr') if mode=='w2-uart' else (0xab11,0x3810,'unmodeled-xdata')
                assert (f['pc'],f['address'],f['reason'])==wanted
            row={'config':config,'permit_copy':permit_copy,'mode':mode,'steps':b.tick,'additional_steps':b.tick-start,
                 'stop':stop,'pc':c.pc,'fault':f if stop=='trap' else None,'calls':calls,'returns':returns,
                 'copy_accesses':b.block_cursor-b.copy_start,'copied_bytes':sum(n for _,_,n in COPIES) if permit_copy else 0,
                 'trace_sha256':digest(b.trace[b.block_trace:])}
            return row,mid
        row,mid=finish();end=u.snapshot();u.restore(before);again,mid2=finish()
        assert again==row and mid2==mid and u.snapshot()==end
        if mid is not None:
            u.restore(mid);assert u.snapshot()==mid
            for _ in range(4096):
                if c.pc==row['pc'] and b.tick==row['steps']:break
                f=u.step();assert f['reason']=='ok',f
            else:raise AssertionError('mid-copy replay exhausted')
            if row['stop']=='trap':assert u.step()==row['fault']
            assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False,'w2-uart'),(0,False,'w2-copy'),(0,True,'w2-copy'),(1,False,'w2-copy'))
    rows=[run_case(raw,im,b,*case) for b in (0,1) for case in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'midcopy_replays':sum(r['mode']=='w2-copy' and r['config']==0 for r in rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'native reset through original 96FA/AB00 with bounded dual-DPTR profile'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 config copy:',r['cases'],'cases /',r['replays'],'replays /',r['midcopy_replays'],'mid-copy replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
