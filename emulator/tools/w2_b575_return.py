"""Staged original B575 return adapter; reset-origin qualification pending.

Status7CFF is explicitly supplied; never infer physical link/mode from it.
The reference matrix w2_b575_reference independently checks the original branch.
"""
import argparse,hashlib,json
from pathlib import Path
from emulator.tools.w2_publication import PublicationBus
from emulator.tools.w2_ab39 import R,W
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,integer

STATUS=0x7cff
def return_contract(status):
    if status is None:return ()
    integer(status,255)
    return (R(0xb582,STATUS,status),)+((W(0xb5a8,0x3515,1),) if status&3==3 else ())

class ReturnStartupBus(PublicationBus):
    def __init__(self,raw,config,status=None):
        suffix=return_contract(status)
        super().__init__(raw,config)
        self.return_start=len(self.contexts_contract)
        self.contexts_contract+=suffix
        old=self.profile
        if status is not None:
            assert STATUS not in self.rules
            Bus.__init__(self,self.regions+(Region(STATUS,STATUS,'explicit B575 status observation',reset=status,write_mask=0),))
        self.status=status
        self.profile=hashlib.sha256(json.dumps([old,self.profile,status,'b575-return-v1']).encode()).hexdigest()
    def read(self,a):
        if a==STATUS and not (self.contexts_cursor==self.return_start and self._pc==0xb582 and self.status is not None):
            return self.deny('read',a,None)
        return super().read(a)
    def write(self,a,v):
        if a==STATUS:return self.deny('write',a,v)
        return super().write(a,v)
    def inject(self,values):
        if type(values) is tuple and any(a==STATUS for a,_ in values):raise ValueError('status is profile-only')
        return super().inject(values)
    def schedule(self,tick,a,v):
        if a==STATUS:raise ValueError('status is profile-only')
        return super().schedule(tick,a,v)
    def validate(self,s):
        super().validate(s)
        if any(e[2]==STATUS for e in s.pending):raise ValueError('invalid pending status event')
        if self.status is not None and dict(s.values)[STATUS]!=self.status:raise ValueError('status mismatch')

def run_case(raw,im,bank,config,status,delay,mode):
    b=ReturnStartupBus(raw,config,status)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches=mode) as c:
        b.run(c,60000,stops=(0xdcd9,));boot=UartBoot(c,b,2)
        for _ in range(22000):
            if c.pc==0xb575:break
            f=boot.step();assert f['reason']=='ok',f
        else:raise AssertionError('no original B575 entry')
        assert boot.pending is None
        boot_hash=digest(boot.events);initial=b.values[0x3515]
        start=b.tick;n=len(b.trace);u=UartBoot(c,b,delay)
        before=u.snapshot()
        def finish():
            tx=[];calls=[]
            for _ in range(512):
                if c.pc==0x7c5c:stop='return';break
                f=u.step()
                if f['reason']!='ok':stop='trap';break
                if f['pc'] in (0xdce1,0xdcf7):tx.append(c.state()['sfr'][0x19])
                if f['opcode']==0x22:calls.append((f['pc'],f['next_pc']))
            else:stop='wait'
            if mode=='w2-copy':
                assert stop=='trap' and (f['pc'],f['address'],f['reason'])==(0xdcef,0x98,'unmodeled-sfr')
                assert not tx and len(b.trace)==n
            elif delay is None:
                assert stop=='wait' and c.pc in (0xdcd9,0xdcdb) and tx==[0x35] and len(b.trace)==n
            elif status is None:
                assert stop=='trap' and (f['pc'],f['address'],f['reason'])==(0xb582,STATUS,'unmodeled-xdata')
                assert tx==[0x35,0x36]
            else:
                k=status&3
                assert stop=='return' and c.state()['sfr'][1]==0x6f and c.state()['sfr'][6]==0
                assert tx==[0x35,0x36,(0x33,0x31,0x32,0x35)[k]]
                assert calls[-1]==(0xb5a9 if k==3 else 0xb5af,0x7c5c)
                assert b.contexts_cursor==len(b.contexts_contract)
                assert b.values[0x3515]==(1 if k==3 else initial)
            return {'config':config,'status':status,'delay':delay,'mode':mode,'steps':b.tick,'additional_steps':b.tick-start,
                    'stop':stop,'pc':c.pc,'tx_count':len(tx),'pending':u.pending,
                    'fault':f if stop=='trap' else None,'boot_uart_sha256':boot_hash,
                    'tail_uart_sha256':digest(u.events),'trace_sha256':digest(b.trace[n:])}
        row=finish();end=u.snapshot();u.restore(before);assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE)
    cases=((0,None,2,'w2-copy'),(0,None,2,'w2-return'),(0,0,None,'w2-return'))
    cases+=tuple((0,v,2,'w2-return') for v in (0,1,2,3,0xfc,0xfd,0xfe,0xff))
    cases+=tuple((1,v,9,'w2-return') for v in range(4))
    rows=[run_case(raw,im,b,*p) for b in (0,1) for p in cases];assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('W2 B575 return:',r['cases'],'cases /',r['replays'],'replays')
if __name__=='__main__':main()
