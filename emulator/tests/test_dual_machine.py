"""Source-only native dual-context command roundtrip and fault tests."""
from dataclasses import replace
import itertools
import unittest
from emulator.hardware.dual_machine import DualMachine,Plan,CLIENT_BASES,SUBMIT,ACK
from emulator.storage.ata import Request,FLUSH_EXT,UNC
from emulator.storage.dma import Span
from emulator.storage.scheduler import READ_FPDMA,WRITE_FPDMA
from emulator.tests.test_device_machine import program
from emulator.tests.test_dma_replay import fixture,block


def write(a,v=1):
    return bytes((0x90,a>>8,a&255,0x74,v,0xf0))


def client_program(repetitions=1,ack=True):
    code=bytearray()
    for _ in range(repetitions):
        for a in CLIENT_BASES:code.extend(write(a+SUBMIT))
        for p,a in enumerate(CLIENT_BASES):
            code.extend((0x90,a>>8,a&255))
            # Poll phase 2 (completed) or 3 (rejected).
            code.extend(bytes.fromhex('e0 b4 02 02 80 03 b4 03 f7'))
            code.extend((0xf5,0x40+p,0xa3,0xe0,0xf5,0x42+p,
                         0xa3,0xe0,0xf5,0x44+p,
                         0xa3,0xa3,0xe0,0xf5,0x46+p))
            if ack:code.extend(write(a+ACK))
    code.extend(bytes.fromhex('80 fe'))
    return bytes(code)


def drive(m,n):
    rows=[]
    for _ in range(n):
        r=m.step()
        if r['cpu']['reason']!='ok':raise AssertionError(r)
        rows.append(r)
    return rows


def collect(rows,key):
    return [v for r in rows for v in r[key]]


class DualMachineTests(unittest.TestCase):
    def test_disconnect_roundtrip_replay(self):
        for victim,power_loss,latency in itertools.product((0,1),(False,True),(1,4,8)):
            with self.subTest(victim=victim,power_loss=power_loss,latency=latency):
                dma,media=fixture();good=1-victim
                dma.write_memory(victim*512,block(0xaa))
                dma.write_memory(good*512,block(0xbb))
                plans=tuple(Plan(0,Request(WRITE_FPDMA if p==victim else READ_FPDMA,3 if p==victim else 0),
                                 (Span(p*512,512),),100 if p==victim else latency,
                                 150,p==victim) for p in (0,1))
                with DualMachine(program(),client_program(),dma,plans,device_pc=0x100) as m:
                    issued=[]
                    for _ in range(40):
                        issued.extend(drive(m,1)[0]['issued'])
                        if len(issued)==2:break
                    self.assertEqual(issued,[(0,0),(1,1)])
                    start=m.snapshot()

                    def finish():
                        m.disconnect(victim,power_loss=power_loss)
                        rows=drive(m,220)
                        released=collect(rows,'released')
                        self.assertEqual([p for p,t in released],[0,1])
                        self.assertFalse(any(m.tickets))
                        self.assertFalse(m.device.irq.active or m.device.irq.pending)
                        self.assertEqual(m.client.state()['iram'][0x40:0x42],bytes((2,2)))
                        self.assertEqual(m.client.state()['iram'][0x42+victim],255)
                        self.assertEqual(m.client.state()['iram'][0x42+good],0x50)
                        self.assertEqual(m.client.state()['iram'][0x46:0x48],bytes((0,1)))
                        self.assertEqual(released[victim][1].completion.result.detail,'disconnected')
                        self.assertTrue(released[good][1].completion.result.ok)
                        self.assertEqual(m.read_memory(victim*512,512),block(0xaa))
                        self.assertEqual(m.read_memory(good*512,512),block(0x10+good))
                        m.reconnect(victim,power_on=power_loss)
                        self.assertEqual(media[victim].read(3),bytes(512))
                        self.assertEqual(media[victim].read(1),bytes(512) if power_loss else block(0x20+victim))
                        self.assertEqual(m.device.cpu.state()['sfr'][1],7)
                        return rows,m.snapshot()

                    end=finish();m.restore(start);self.assertEqual(finish(),end)

    def test_repeated_commands_and_ack_order(self):
        for latency in (1,4,8,16):
            dma,media=fixture();dma.write_memory(512,block(0x9a))
            plans=(Plan(5,Request(READ_FPDMA),(Span(0,128),Span(128,384)),latency),
                   Plan(5,Request(WRITE_FPDMA,3),(Span(512,512),),latency,fua=True))
            with DualMachine(program(),client_program(2),dma,plans,device_pc=0x100) as m:
                start=m.snapshot();rows=drive(m,420);end=m.snapshot()
                self.assertEqual(collect(rows,'issued'),[(0,0),(1,1),(0,2),(1,3)])
                self.assertEqual([(p,t.serial) for p,t in collect(rows,'released')],[(0,0),(1,1),(0,2),(1,3)])
                self.assertEqual(sorted(c.serial for c in collect(rows,'received')),[0,1,2,3])
                self.assertEqual(m.client.state()['iram'][0x46:0x48],bytes((2,3)))
                self.assertEqual(m.read_memory(0,512),block(0x10))
                self.assertEqual(media[1].read(3),block(0x9a))
                self.assertEqual(m.device.cpu.state()['iram'][0x32:0x34],bytes((2,2)))
                self.assertEqual(m.device.cpu.state()['sfr'][1],7)
                m.restore(start);self.assertEqual(drive(m,420),rows);self.assertEqual(m.snapshot(),end)

    def test_rejection_unc_and_timeout_are_distinct(self):
        for failure,victim in itertools.product(('offline','unc','timeout'),(0,1)):
            dma,media=fixture();dma.write_memory(victim*512,block(0xaa))
            if failure=='unc':media[victim].fail_next('read','uncorrectable')
            plans=tuple(Plan(0,Request(READ_FPDMA),(Span(p*512,512),),
                             None if p==victim and failure=='timeout' else 1,3) for p in (0,1))
            with DualMachine(program(),client_program(),dma,plans,device_pc=0x100) as m:
                if failure=='offline':m.disconnect(victim)
                start=m.snapshot();rows=drive(m,240);end=m.snapshot()
                released=dict(collect(rows,'released'));bad=released[victim]
                self.assertTrue(released[1-victim].completion.result.ok)
                self.assertEqual(m.client.state()['iram'][0x40+victim],3 if failure=='offline' else 2)
                if failure=='offline':
                    self.assertEqual((bad.serial,bad.completion,bad.rejected),(None,None,'offline'))
                    self.assertEqual(collect(rows,'rejected'),[(victim,'offline')])
                    self.assertEqual(m.device.dma.scheduler.serial,1)
                else:
                    self.assertIsNone(bad.rejected)
                    self.assertFalse(bad.completion.result.ok)
                    self.assertEqual((bad.completion.result.status,bad.completion.result.error),
                                     (0x51,UNC) if failure=='unc' else (None,None))
                self.assertEqual(m.client.state()['iram'][0x42+victim],0x51 if failure=='unc' else 255)
                self.assertEqual(m.client.state()['iram'][0x44+victim],UNC if failure=='unc' else 255)
                self.assertEqual(m.read_memory(victim*512,512),block(0xaa))
                m.restore(start);self.assertEqual(drive(m,240),rows);self.assertEqual(m.snapshot(),end)

    def test_withheld_device_ack_and_client_ack(self):
        plans=tuple(Plan(0,Request(FLUSH_EXT)) for _ in (0,1))
        for device_ack,client_ack in ((False,True),(True,False)):
            dma,_=fixture()
            with DualMachine(program(ack=device_ack),client_program(ack=client_ack),dma,plans,device_pc=0x100) as m:
                rows=drive(m,240);s=m.snapshot()
                self.assertEqual(len(collect(rows,'issued')),2)
                self.assertEqual(len(collect(rows,'received')),2 if device_ack else 0)
                self.assertFalse(collect(rows,'released'))
                self.assertEqual([m.bus.values[a] for a in CLIENT_BASES],[2,2] if device_ack else [1,1])
                self.assertTrue(all(m.tickets))
                rows=drive(m,40);end=m.snapshot()
                self.assertFalse(collect(rows,'issued') or collect(rows,'received'))
                m.restore(s);self.assertEqual(drive(m,40),rows);self.assertEqual(m.snapshot(),end)

    def test_invalid_transitions_and_snapshot_atomicity(self):
        plans=tuple(Plan(0,Request(FLUSH_EXT)) for _ in (0,1))
        for code in (write(CLIENT_BASES[0]+ACK),write(CLIENT_BASES[0]+SUBMIT)*2,
                     write(CLIENT_BASES[0]+SUBMIT,2)):
            dma,_=fixture()
            with DualMachine(program(ack=False),code,dma,plans,device_pc=0x100) as m:
                for _ in range(40):
                    before=m.snapshot()
                    r=m.step()
                    if r['cpu']['reason']!='ok':break
                else:self.fail('illegal client transition accepted')
                self.assertEqual(r['actor'],1)
                self.assertEqual(r['cpu']['reason'],'unmodeled-xdata')
                self.assertEqual(m.turn,1)
                self.assertEqual(m.device.snapshot(),before.device)
                self.assertEqual(m.client.pc,before.client.pc)
                self.assertEqual(m.bus.tick,before.client.bus.tick)
                self.assertEqual(tuple(m.tickets),before.tickets)
        dma,_=fixture()
        with DualMachine(program(),client_program(ack=False),dma,plans,device_pc=0x100) as m:
            prior=m.snapshot();drive(m,200);s=m.snapshot()
            self.assertTrue(all(t.completion for t in s.tickets))
            a,b=s.tickets
            for bad in (
                replace(s,turn=True),replace(s,rounds=s.rounds+1),
                replace(s,plans=(plans[1],replace(plans[0],tag=1))),
                replace(s,tickets=(None,b)),
                replace(s,tickets=(replace(a,completion=None),b)),
                replace(s,tickets=(a,a)),
                replace(s,tickets=(replace(a,completion=replace(a.completion,port=1)),b)),
                replace(s,client=replace(s.client,code_sha256='wrong')),
                replace(prior,client=replace(prior.client,code_sha256='wrong')),
                replace(s,client=replace(s.client,bus=replace(s.client.bus,values=()))),
            ):
                with self.assertRaises(ValueError):m.restore(bad)
                self.assertEqual(m.snapshot(),s)

    def test_plan_overlap_rejected(self):
        dma,_=fixture();p=Plan(0,Request(READ_FPDMA),(Span(0,512),))
        before=dma.snapshot()
        with self.assertRaises(ValueError):DualMachine(program(),client_program(),dma,(p,p),device_pc=0x100)
        self.assertEqual(dma.snapshot(),before)

    def test_every_boundary_replay_and_pending_timing(self):
        dma,_=fixture()
        plans=tuple(Plan(0,Request(READ_FPDMA),(Span(p*512,512),),
                         20+p*3,timeout=100) for p in (0,1))
        with DualMachine(program(),client_program(),dma,plans,device_pc=0x100) as m:
            states=set();retired=[0,0];tested=0
            for _ in range(220):
                before=m.snapshot()
                row=m.step()
                self.assertEqual(row['cpu']['reason'],'ok')
                after=m.snapshot()
                self.assertEqual(after.turn,1-before.turn)
                self.assertEqual(after.rounds,before.rounds+before.turn)
                retired[before.turn]+=int(row['cpu'].get('event')!='irq-entry')
                self.assertEqual((after.device.cpu.bus.tick,after.client.bus.tick),tuple(retired))
                states.update(m.bus.values[a] for a in CLIENT_BASES)
                m.restore(before)
                self.assertEqual(m.step(),row)
                self.assertEqual(m.snapshot(),after)
                if len(after.device.dma.scheduler.pending)==2 and not tested:
                    q=after.device.dma.scheduler
                    e=q.pending[0]
                    for changed in (replace(e,ready=e.ready+1),
                                    replace(e,deadline=e.deadline+1)):
                        bad=replace(after,device=replace(after.device,dma=replace(
                            after.device.dma,scheduler=replace(q,pending=(changed,q.pending[1])))))
                        with self.assertRaises(ValueError):m.restore(bad)
                        self.assertEqual(m.snapshot(),after)
                        tested+=1
            self.assertEqual(tested,2)
            self.assertEqual(states,{0,1,2})
            self.assertFalse(any(m.tickets))
            self.assertEqual(m.client.state()['iram'][0x42:0x44],bytes((0x50,0x50)))
