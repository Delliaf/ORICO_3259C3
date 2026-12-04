"""Joint laboratory schedule for actual W1/W2 boot and virtual media.

Both logical CODE views execute original reset and foreground instructions.
Peripherals are explicit host-side model work, never presented as requests
issued by either firmware. No inter-window shared-address or IRQ assumption.
"""
import argparse
from dataclasses import dataclass,replace
import itertools
import json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.startup import W1Boot,BootObservations,LOOP
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.storage.ata import AtaDevice,DualPorts
from emulator.storage.media import Media,ZERO
from emulator.storage.scheduler import Scheduler
from emulator.storage.dma import DmaAdapter
from emulator.storage.host_queue import HostQueue
from emulator.storage.scsi import GOOD

ROOT_W2=0x7c6f

@dataclass(frozen=True)
class JointState:
    identity:tuple
    w1:object
    w2:object
    host:object
    rounds:int

class JointForeground:
    """One deterministic round retires each CPU then advances model time.

    No hardware clock ratios or physical inter-CPU links are implied.
    Boot barrier freezes the earlier-arriving context without resetting it.
    """
    def __init__(self,raw,im,bank,config,status,x2,reverse=False):
        if type(reverse) is not bool:raise ValueError('explicit schedule order required')
        self.reverse=reverse
        self.w1=W1Boot(raw,BootObservations(config='original-page',uart_ticks=1))
        try:
            self.w2_bus=LoopBus(raw,config,status,x2)
            self.w2=CpuSession(CodeMap.image_view(im,bank,2),bus=self.w2_bus,ie_map=(),startup_latches='w2-return')
        except Exception:
            self.w1.close();raise
        try:
            self.uart=None;self.boot_rounds=0
            for _ in range(60000):
                if self.w1.cpu.pc==LOOP and self.w2.pc==ROOT_W2:break
                for actor in ((1,0) if reverse else (0,1)):
                    if actor==0 and self.w1.cpu.pc!=LOOP:
                        f=self.w1.step();assert f['reason']=='ok',f
                    if actor==1 and self.w2.pc!=ROOT_W2:
                        if self.w2.pc==0xdcd9 and self.uart is None:
                            self.uart=UartBoot(self.w2,self.w2_bus,2)
                        f=self.w2_bus.step(self.w2) if self.uart is None else self.uart.step()
                        assert f['reason']=='ok',f
                self.boot_rounds+=1
            else:raise AssertionError('boot barrier not reached')
            assert self.w1.cpu.state()['sfr'][1]==0x5f
            assert self.w2.state()['sfr'][1]==0x6f
            assert self.w1.transferred and self.w1.pending_tx is None
            self.media=tuple(Media(32,name=f'joint-disk-{i}') for i in range(2))
            self.host=HostQueue(DmaAdapter(Scheduler(DualPorts(*(AtaDevice(m,rpm=5400) for m in self.media))),memory_size=4096))
            self.start_ticks=(self.w1.instructions,self.w2_bus.tick)
            self.rounds=0
            self.identity=(BASELINE,bank,config,status,x2,reverse,self.w1.identity,self.w2_bus.profile,self.host.identity)
            self.stopped=False
        except Exception:
            self.close();raise

    def close(self):
        self.w1.close();self.w2.close()
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()

    def step(self):
        if self.stopped:raise RuntimeError('joint schedule stopped; no further steps')
        for actor in ((1,0) if self.reverse else (0,1)):
            f=self.w1.step() if actor==0 else self.uart.step()
            if f['reason']!='ok':
                self.stopped=True
                raise RuntimeError(('foreground boundary',actor,f))
        self.host.advance(1)
        self.rounds+=1

    def snapshot(self):
        s=JointState(self.identity,self.w1.snapshot(),self.uart.snapshot(),self.host.snapshot(),self.rounds)
        self._validate(s);return s

    def _validate(self,s):
        if not isinstance(s,JointState) or s.identity!=self.identity or type(s.rounds) is not int or s.rounds<0:
            raise ValueError('invalid joint state')
        if (s.w1.instructions,s.w2.cpu.bus.tick)!=(self.start_ticks[0]+s.rounds,self.start_ticks[1]+s.rounds):
            raise ValueError('joint CPU clock mismatch')
        if s.host.dma.scheduler.tick!=s.rounds:
            raise ValueError('joint peripheral clock mismatch')

    def restore(self,s):
        if self.stopped:raise RuntimeError('stopped joint schedule is diagnostic-only')
        self._validate(s)
        before=self.snapshot()
        try:
            self.w1.restore(s.w1);self.uart.restore(s.w2);self.host.restore(s.host)
        except Exception:
            self.w1.restore(before.w1);self.uart.restore(before.w2);self.host.restore(before.host)
            raise
        self.rounds=s.rounds

def run_case(raw,im,bank,config,status,x2,reverse,victim):
    with JointForeground(raw,im,bank,config,status,x2,reverse) as j:
        start=j.snapshot()
        def advance(n):
            roots=[0,0]
            for _ in range(n):
                j.step()
                if j.w1.cpu.pc==LOOP:
                    assert j.w1.cpu.state()['sfr'][1]==0x5f;roots[0]+=1
                if j.w2.pc==ROOT_W2:
                    assert j.w2.state()['sfr'][1]==0x6f;roots[1]+=1
            return roots
        # A no-request control establishes that storage workload does not
        # fabricate IRQs, alter either CPU, or unblock the actual waiting gate.
        control_roots=advance(512)
        control=j.snapshot();j.restore(start)
        peer=1-victim
        payload=bytes((0x61+peer,))*512
        def exercise():
            pending=j.host.submit(1,victim,'write',lba=2,count=1,data=b'X'*512,fua=True,latency=None,timeout=100)
            durable=j.host.submit(2,peer,'write',lba=2,count=1,data=payload,fua=True,latency=3)
            reader=j.host.submit(3,peer,'read',lba=2,count=1,latency=4)
            roots1=advance(2)
            j.host.disconnect(victim,power_loss=True)
            roots2=advance(10)
            r=j.host.take(pending)
            assert r.status is None and r.detail=='disconnected' and r.data==b'' and r.residual==512
            assert j.host.take(durable).status==GOOD
            assert j.host.take(reader).data==payload
            j.host.reconnect(victim,power_on=True)
            assert j.media[victim].read(2)==ZERO
            assert j.media[peer].read(2)==payload
            # Verify committed overlay across a modeled power loss.
            j.media[peer].power_loss();j.media[peer].power_on()
            assert j.media[peer].read(2)==payload
            roots3=advance(500)
            roots=[sum(t) for t in zip(roots1,roots2,roots3)]
            end=j.snapshot()
            assert roots==control_roots and min(roots)>0
            assert end.w1==control.w1 and end.w2==control.w2
            return end,roots
        end,roots=exercise();j.restore(start)
        assert exercise()==(end,roots)
        for bad in (replace(end,identity=()),replace(end,rounds=end.rounds+1),
                    replace(end,w1=replace(end.w1,instructions=end.w1.instructions+1)),
                    replace(end,host=replace(end.host,dma=replace(end.host.dma,scheduler=replace(end.host.dma.scheduler,tick=end.rounds+1))))):
            try:j.restore(bad)
            except ValueError:pass
            else:raise AssertionError('malformed joint checkpoint accepted')
            assert j.snapshot()==end
        # Compare state only in-process. Publish aggregate counts, no raw bytes.
        return {'bank':bank,'config':config,'reverse':reverse,'victim':victim,
                'boot_rounds':j.boot_rounds,'boot_ticks':j.start_ticks,
                'rounds':j.rounds,'w1_turns':roots[0],'w2_turns':roots[1],
                'firmware_state_matches_idle_control':True,'peer_durable':True,
                'aborted_write_absent':True,'exact_joint_replay':True,
                'actual_firmware_requests':0,'virtual_host_requests':3,'snapshot_negative_controls':4}

def compare(raw):
    im=parse(raw,BASELINE)
    cases=tuple((*boot,reverse,victim) for boot,reverse,victim in itertools.product(((0,0,0),(1,3,16)),(False,True),(0,1)))
    rows=[run_case(raw,im,b,*p) for b in (0,1) for p in cases]
    assert [{k:v for k,v in r.items() if k!='bank'} for r in rows[:len(cases)]]==[{k:v for k,v in r.items() if k!='bank'} for r in rows[len(cases):]]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'virtual_host_requests':sum(r['virtual_host_requests'] for r in rows),
            'actual_firmware_requests':0,'snapshot_negative_controls':sum(r['snapshot_negative_controls'] for r in rows),'rows':rows,
            'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'joint original boot and foreground schedule with isolated virtual host/storage workload; no discovered firmware ingress or physical link'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Joint boot lab:',r['cases'],'cases;',r['virtual_host_requests'],'virtual requests; no physical routing')

if __name__=='__main__':main()

