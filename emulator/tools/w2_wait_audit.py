"""Read-only W2 waiting-condition provenance, actual logical reset.

Do not force a readiness bit or supply new peripheral events. Record the
observed producer and consumers while executing the verified original.
"""
import argparse
from pathlib import Path
import json
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_continuous_loop import LoopBus

def run_case(raw,im,bank,config,status,x2,turns=16):
    code=im.code(bank,2)
    op,bit=code[0xc6ac:0xc6ae]
    assert op==0x20 and bit<128
    addr=0x20+(bit>>3);mask=1<<(bit&7)
    b=LoopBus(raw,config,status,x2)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-return') as c:
        def observed():
            return int(bool(c.state()['iram'][addr]&mask))
        initial=observed();previous=initial
        changes=[];guards=[];roots=0;returns=0;entry=None;u=None
        for _ in range(60000):
            if c.pc==0xdcd9 and u is None:u=UartBoot(c,b,2)
            if c.pc==0x7c6f:
                roots+=1
                if roots==turns+1:break
            pc=c.pc;start=b.tick;n=len(b.trace)
            f=b.step(c) if u is None else u.step()
            assert f['reason']=='ok',f
            current=observed()
            if current!=previous:
                changes.append((b.tick,pc,previous,current));previous=current
            if f['pc']==0x5aeb and c.pc==0xc6ac:
                entry=(b.tick,len(b.trace))
            if pc==0xc6ac:
                assert entry is not None
                guards.append((b.tick,current,c.pc))
            if entry is not None and c.pc==0x7cdd:
                assert b.tick-entry[0]==2 and len(b.trace)==entry[1]
                assert c.state()['sfr'][1]==0x6f
                returns+=1;entry=None
        else:raise AssertionError('bounded loop not reached')
        assert initial==0 and len(changes)==1 and changes[0][1:]==(0xb3b8,0,1)
        assert len(guards)==returns==turns
        assert all(g[1:]==(1,0xc6d2) for g in guards)
        return {'config':config,'status':status,'x2':x2,'turns':turns,
                'steps':b.tick,'initial_guard':initial,'guard_changes':changes,
                'guard_branches':len(guards),'early_returns':returns,
                'guard_trace_sha256':digest(guards),
                'trace_sha256':digest(b.trace)}

def compare(raw):
    im=parse(raw,BASELINE)
    cases=((0,0,0),(0,3,16),(1,0,0),(1,3,16))
    rows=[[run_case(raw,im,b,*p) for p in cases] for b in (0,1)]
    assert rows[0]==rows[1]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':2*len(cases),
            'early_returns':2*sum(r['early_returns'] for r in rows[0]),
            'matrix_sha256':digest(rows),'rows':rows[0],
            'hardware_validated':False,'scope':'observed internal waiting branch and producer; no forced readiness or physical semantics'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 waiting audit:',r['cases'],'cases;',r['early_returns'],'early returns')

if __name__=='__main__':main()

