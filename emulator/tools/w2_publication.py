"""Actual W2 startup configuration publication and original B575 entry."""
import argparse,hashlib,json
from pathlib import Path
from emulator.tools.w2_contexts import ContextStartupBus
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

def publication_contract(contexts,power,fields):
    d0,d1=contexts
    if any(len(d)!=128 for d in contexts) or len(power)!=88 or len(fields)!=128:raise ValueError('bounded observations required')
    out=[W(0xd74a,0x7c20,0),W(0xd750,0x7c0d,13),W(0xd755,0x7c0f,12)]
    def copy(dst,src,values):
        for i,v in enumerate(values):out.extend((R(0xab11,src+i,v),W(0xab15,dst+i,v)))
    copy(0x4c5f,0x4cfe,d0[112:118]);copy(0x4c66,0x4d76,d1[112:118])
    out.extend((R(0xaf94,0x4c9a,d0[12]),W(0xaf98,0x4c65,d0[12]),
                R(0xaf9c,0x4d12,d1[12]),W(0xafa0,0x4c6c,d1[12])))
    copy(0x4c79,0x4c5f,d0[112:118]+d0[12:13]+d1[112:118]+d1[12:13])
    out.extend((R(0x8b31,0x4e06,power[16]),W(0x8b35,0x4c6d,power[16])))
    copy(0x4c6e,0x4e0a,power[20:24])
    out.extend((R(0x8b48,0x4e03,255),W(0x8b4c,0x4c74,255),R(0x8b50,0x4e04,0),W(0x8b54,0x4c75,0),
                R(0x8b58,0x4c77,0),W(0x8b5b,0x4c77,0)))
    v=0
    for r,pc,w,a,off,mask in ((0x8b5c,0x8b61,0x8b6f,0x4e17,8,0x10),(0x8b70,0x8b75,0x8b83,0x4e18,9,2),
                            (0x8b84,0x8b89,0x8b97,0x4e19,10,1),(0x8b98,0x8b9d,0x8bab,0x4e1a,11,0x20)):
        out.extend((R(r,0x4c77,v),R(pc,a,fields[off])));v|=mask if fields[off] else 0
        out.append(W(w,0x4c77,v))
    out.append(R(0xb002,0x34ab,1))
    return tuple(out)

class PublicationBus(ContextStartupBus):
    def __init__(self,raw,config,publish=True):
        if type(publish) is not bool:raise ValueError('explicit publication selection')
        super().__init__(raw,config)
        self.publication_start=len(self.contexts_contract)
        if publish:self.contexts_contract+=publication_contract(self.context_data,self.fourth_data,self.fifth_data)
        self.profile=hashlib.sha256(json.dumps([self.profile,publish,'publication-v1']).encode()).hexdigest()

def run_case(raw,im,bank,config,publish):
    b=PublicationBus(raw,config,publish)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2-copy') as c:
        b.run(c,60000,stops=(0xdcd9,));u=UartBoot(c,b,2)
        for _ in range(22000):
            if c.pc==0x79b1:break
            f=u.step();assert f['reason']=='ok',f
        else:raise AssertionError('no publication entry')
        before=u.snapshot()
        def finish():
            calls=[];start=b.tick
            for _ in range(1024):
                if c.pc==0xb575:stop='breakpoint';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['opcode']==0x22:calls.append((f['pc'],f['next_pc']))
            else:raise AssertionError('budget exhausted')
            assert b.contexts_cursor==len(b.contexts_contract)
            if publish:
                assert stop=='breakpoint' and (f['pc'],f['opcode'],f['next_pc'])==(0x79ba,2,0xb575)
                assert (0x8bac,0x79b7) in calls and (0xb041,0x79ba) in calls
                s=c.state();sp=s['sfr'][1]
                assert sp==0x71 and s['iram'][sp]*256+s['iram'][sp-1]==0x7c5c
                assert s['sfr'][6]==0
                assert bytes(b.values[a] for a in range(0x4c6d,0x4c72))==bytes.fromhex('0100001770')
                assert b.values[0x4c77]==0x23 and b.values[0x4c13]==b.values[0x4c14]==1
                assert bytes(b.values[a] for a in range(0x4c79,0x4c87))==bytes(b.values[a] for a in range(0x4c5f,0x4c6d))
            else:assert stop=='trap' and (f['pc'],f['address'],f['write'])==(0xd74a,0x7c20,True)
            return {'config':config,'publish':publish,'steps':b.tick,'additional_steps':b.tick-start,'stop':stop,'pc':c.pc,
                    'publication_accesses':b.contexts_cursor-b.publication_start,'fault':f if stop=='trap' else None,
                    'trace_sha256':digest(b.trace[b.contexts_trace:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE);cases=((0,False),(0,True),(1,True))
    rows=[run_case(raw,im,b,*p) for b in (0,1) for p in cases];assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 publication:',r['cases'],'cases /',r['replays'],'replays')
if __name__=='__main__':main()
