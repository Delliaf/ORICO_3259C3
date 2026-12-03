"""Joint native logical boot plus an isolated virtual HDD power oracle.

Original CPUs remain observationally independent of the model storage.
No new physical register/IRQ routing, original wait release or hardware
power behavior is asserted. Run on a verified private original image.
"""
import argparse
from dataclasses import replace
from itertools import product
import json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.tools.joint_boot_lab import JointForeground,JointState,LOOP,ROOT_W2
from emulator.storage.power_queue import PowerQueue,PowerPolicy,PowerState,DriveState
from emulator.storage.scheduler import QueueRejected
from emulator.storage.scsi import GOOD
from emulator.storage.media import ZERO

class JointPowerLab(JointForeground):
    def __init__(self,raw,im,bank,config,status,x2,reverse,policies):
        super().__init__(raw,im,bank,config,status,x2,reverse)
        try:
            self.host=PowerQueue(self.host,policies)
            self.identity=(*self.identity,self.host.identity)
        except Exception:
            self.close()
            raise

    def _validate(self,s):
        if not isinstance(s,JointState) or not isinstance(s.host,PowerState):
            raise ValueError('joint power state required')
        super()._validate(replace(s,host=s.host.host))
        self.host._validate(s.host)

def run_case(raw,im,bank,auto):
    peer=1-auto
    policies=tuple(PowerPolicy(4,3) if i==auto else PowerPolicy() for i in (0,1))
    with JointPowerLab(raw,im,bank,auto,3 if auto else 0,16 if auto else 0,bool(auto),policies) as j:
        q=j.host
        initial=j.snapshot()
        def advance(n):
            roots=[0,0]
            for _ in range(n):
                j.step()
                if j.w1.cpu.pc==LOOP:
                    assert j.w1.cpu.state()['sfr'][1]==0x5f
                    roots[0]+=1
                if j.w2.pc==ROOT_W2:
                    assert j.w2.state()['sfr'][1]==0x6f
                    roots[1]+=1
            return roots
        reference_roots=advance(512)
        idle=j.snapshot()
        j.restore(initial)
        def exercise():
            roots=[0,0]
            def tick(n):
                for i,v in enumerate(advance(n)):roots[i]+=v
            data=bytes((0x60+auto,))*512
            other=bytes((0x70+peer,))*512
            a=q.submit(1,auto,'write',lba=2,count=1,data=data,latency=3)
            b=q.submit(2,peer,'write',lba=2,count=1,data=other,fua=True)
            tick(10)
            assert q.drives[auto]==DriveState()
            assert q.take(a).status==GOOD and q.take(b).status==GOOD
            assert q.media[auto].snapshot().dirty
            tick(4)
            assert q.drives[auto].phase=='standby' and not q.media[auto].snapshot().dirty
            assert q.drives[peer]==DriveState()
            def refuse(fn,*args,**kw):
                before=j.snapshot()
                try:fn(*args,**kw)
                except QueueRejected:pass
                else:raise AssertionError('unexpected admission')
                assert j.snapshot()==before
            refuse(q.submit,1,auto,'read',lba=2,count=1)
            q.wake(auto);tick(2)
            refuse(q.submit,1,auto,'read',lba=2,count=1)
            tick(1)
            a=q.submit(1,auto,'read',lba=2,count=1)
            tick(1);assert q.take(a).data==data
            a=q.submit(1,auto,'write',lba=3,count=1,data=b'X'*512,fua=True,latency=None,timeout=100)
            b=q.submit(2,peer,'write',lba=3,count=1,data=other,fua=True,latency=2)
            tick(1);q.reset_lun(auto)
            r=q.take(a);assert r.status is None and r.detail=='port-reset'
            tick(1);assert q.take(b).status==GOOD
            tick(4);assert q.drives[auto].phase=='standby'
            q.disconnect(auto,power_loss=True)
            q.reconnect(auto,power_on=True)
            a=q.submit(1,auto,'read',lba=2,count=1)
            tick(1);assert q.take(a).data==data
            assert q.media[auto].read(3)==ZERO
            assert q.media[peer].read(2,2)==other*2
            tick(512-j.rounds)
            end=j.snapshot()
            assert end.w1==idle.w1 and end.w2==idle.w2 and roots==reference_roots
            assert q.drives[auto].phase=='standby' and q.drives[peer]==DriveState()
            return end,roots
        end,roots=exercise()
        j.restore(initial)
        assert exercise()==(end,roots)
        for bad in (replace(end,rounds=end.rounds+1),replace(end,host=replace(end.host,drives=(DriveState('waking'),end.host.drives[1])))):
            try:j.restore(bad)
            except ValueError:pass
            else:raise AssertionError('malformed joint power checkpoint')
            assert j.snapshot()==end
        return {'bank':bank,'automatic_lun':auto,'rounds':j.rounds,'w1_turns':roots[0],'w2_turns':roots[1],
                'virtual_host_requests':6,'firmware_origin_requests':0,'explicit_wake':1,
                'standby_readmission_refusals':2,'reset_canceled_write':1,'replay':True,
                'malformed_snapshot_refusals':2,'firmware_state_matches_idle_control':True,
                'cached_write_retained':True,'peer_durable':True}

def compare(raw):
    im=parse(raw,BASELINE)
    rows=[run_case(raw,im,b,a) for b,a in product((0,1),(0,1))]
    assert [{k:v for k,v in x.items() if k!='bank'} for x in rows[:2]]==[{k:v for k,v in x.items() if k!='bank'} for x in rows[2:]]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'rows':rows,
            'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'original logical joint foreground plus isolated virtual power policy; no actual firmware-controlled power or handover'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    if a.out.exists():p.error('new report required')
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Joint power witness:',r['cases'],'cases;',r['matrix_sha256'])
if __name__=='__main__':main()

