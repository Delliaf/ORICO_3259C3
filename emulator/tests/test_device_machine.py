"""Actual native 8051 with synthetic completion/IRQ/dual-drive composition."""
from dataclasses import replace
import itertools
import unittest
from emulator.hardware.device_machine import DeviceMachine,BASES,VECTORS,ACK
from emulator.storage.ata import Request,FLUSH_EXT,UNC
from emulator.storage.dma import Span
from emulator.storage.scheduler import QueueRejected,READ_FPDMA,WRITE_FPDMA
from emulator.tests.test_dma_replay import fixture,block


def program(ack=True,enabled=True):
    # Synthetic main and handlers, not firmware bytes. Preserve ACC/DPTR
    # across nested IRQ, read status, count and acknowledge matching mailbox.
    code=bytearray(0x108)
    code[0x100:0x105]=bytes((0x75,0xa8,0x83 if enabled else 0x03,0x80,0xfe))
    for p,(a,v) in enumerate(zip(BASES,VECTORS)):
        body=bytearray.fromhex('c0 e0 c0 82 c0 83')
        body.extend((0x90,a>>8,(a+1)&255,0xe0,0xf5,0x30+p,0x05,0x32+p))
        if ack:
            body.extend((0x90,a>>8,(a+ACK)&255,0x74,1,0xf0))
        body.extend(bytes.fromhex('d0 83 d0 82 d0 e0 32'))
        code[v:v+len(body)]=body
    return bytes(code)


def drive(m,n):
    reports=[]
    for _ in range(n):
        r=m.step()
        if r['cpu']['reason']!='ok':
            raise AssertionError(r)
        reports.append(r)
    return reports


class DeviceMachineTests(unittest.TestCase):
    def test_native_dual_port_and_replay(self):
        for victim,power_loss,delay in itertools.product((0,1),(False,True),(1,4,8)):
            with self.subTest(victim=victim,power_loss=power_loss,delay=delay):
                dma,media=fixture();good=1-victim
                with DeviceMachine(program(),dma,0x100) as m:
                    m.write_memory(0,block(0xaa))
                    m.write_memory(512,block(0xbb))
                    m.write_memory(1024,block(0xcc))
                    v=m.submit(victim,0,Request(WRITE_FPDMA,3),(Span(0,512),),latency=100,fua=True)
                    r=m.submit(good,0,Request(READ_FPDMA),(Span(512,512),),latency=1)
                    w=m.submit(good,1,Request(WRITE_FPDMA,3),(Span(1024,512),),latency=delay,fua=True)
                    f=m.submit(good,2,Request(FLUSH_EXT),latency=1)
                    first=drive(m,1)
                    self.assertEqual(len(first[0]['published']),1)
                    start=m.snapshot()

                    def finish():
                        with self.assertRaises(QueueRejected):
                            m.submit(good,0,Request(FLUSH_EXT))
                        m.disconnect(victim,power_loss=power_loss)
                        reports=drive(m,150)
                        pubs=[c for row in reports for c in row['published']]
                        acks=[c for row in reports for c in row['acknowledged']]
                        self.assertEqual({c.serial for c in pubs},{v,w,f})
                        self.assertEqual({c.serial for c in acks},{v,r,w,f})
                        self.assertEqual(len(acks),4)
                        self.assertEqual(next(c for c in acks if c.serial==v).result.detail,'disconnected')
                        self.assertTrue(all(c.result.ok for c in acks if c.serial!=v))
                        self.assertEqual(m.cpu.state()['iram'][0x30+victim],255)
                        self.assertEqual(m.cpu.state()['iram'][0x30+good],0x50)
                        self.assertEqual(m.cpu.state()['iram'][0x32+victim],1)
                        self.assertEqual(m.cpu.state()['iram'][0x32+good],3)
                        self.assertEqual(m.cpu.state()['sfr'][1],7)
                        self.assertEqual(m.cpu.pc,0x103)
                        self.assertFalse(m.irq.active or m.irq.pending or any(m.slots))
                        self.assertEqual(m.bus.tick,m.dma.scheduler.tick)
                        self.assertEqual(m.read_memory(512,512),block(0x10+good))
                        m.reconnect(victim,power_on=power_loss)
                        self.assertEqual(media[victim].read(3),bytes(512))
                        self.assertEqual(media[victim].read(1),bytes(512) if power_loss else block(0x20+victim))
                        self.assertEqual(media[good].read(3),block(0xcc))
                        media[good].power_loss();media[good].power_on()
                        self.assertEqual(media[good].read(1),block(0x20+good))
                        return reports,m.snapshot()

                    reports,end=finish()
                    m.restore(start)
                    self.assertEqual(finish(),(reports,end))

    def test_nested_irq_and_inflight_replay(self):
        dma,_=fixture()
        with DeviceMachine(program(),dma,0x100) as m:
            m.submit(0,0,Request(READ_FPDMA),(Span(0,512),),latency=1)
            m.submit(1,0,Request(READ_FPDMA),(Span(512,512),),latency=4)
            for _ in range(20):
                before=m.bus.tick
                r=m.step()['cpu']
                self.assertEqual(r['reason'],'ok')
                if r.get('event')=='irq-entry':
                    self.assertEqual(m.bus.tick,before)
                if m.irq.active==['disk0','disk1']:break
            else:self.fail('nested interrupt not reached')
            start=m.snapshot()
            self.assertEqual(m.cpu.state()['sfr'][1],14)  # two IRQ frames + three saved registers
            reports=drive(m,80);end=m.snapshot()
            self.assertEqual([r['cpu']['irq'] for r in reports if r['cpu'].get('event')=='irq-return'],['disk1','disk0'])
            self.assertEqual(m.cpu.state()['iram'][0x32:0x34],bytes((1,1)))
            self.assertEqual(m.cpu.state()['sfr'][1],7)
            m.restore(start);self.assertEqual(drive(m,80),reports);self.assertEqual(m.snapshot(),end)

    def test_withheld_enable_and_backpressure(self):
        dma,_=fixture()
        with DeviceMachine(program(enabled=False),dma,0x100) as m:
            for tag in range(2):
                m.submit(0,tag,Request(READ_FPDMA),(Span(tag*512,512),),latency=1)
            reports=drive(m,32)
            self.assertEqual(sum(len(x['published']) for x in reports),1)
            self.assertEqual(m.irq.pending,{'disk0'})
            self.assertEqual(len(m.dma.scheduler.completions()),1)
            self.assertEqual(m.read_memory(512,512),bytes(512))
            with self.assertRaises(QueueRejected):m.write_memory(512,b'x')
            start=m.snapshot()
            reports=drive(m,32);end=m.snapshot()
            self.assertEqual(sum(len(x['published'])+len(x['acknowledged']) for x in reports),0)
            m.restore(start);self.assertEqual(drive(m,32),reports);self.assertEqual(m.snapshot(),end)

    def test_missing_ack_retains_exact_notification(self):
        dma,_=fixture()
        with DeviceMachine(program(ack=False),dma,0x100) as m:
            m.submit(0,0,Request(READ_FPDMA),(Span(0,512),))
            reports=drive(m,80)
            self.assertEqual(sum(len(x['published']) for x in reports),1)
            self.assertEqual(sum(len(x['acknowledged']) for x in reports),0)
            self.assertGreater(m.cpu.state()['iram'][0x32],1)
            self.assertEqual(m.slots[0].serial,0)
            self.assertEqual(m.read_memory(0,512),block(0x10))
            self.assertFalse(m.dma.scheduler.completions())
            m.snapshot()

    def test_invalid_snapshots_and_denied_ack(self):
        dma,_=fixture()
        with DeviceMachine(program(),dma,0x100) as m:
            m.submit(0,0,Request(READ_FPDMA),(Span(0,512),))
            prior=m.snapshot()
            drive(m,1);s=m.snapshot()
            self.assertNotEqual(prior.dma,s.dma)
            values=dict(s.cpu.bus.values);values[BASES[0]+1]=0x51
            for bad in (
                replace(s,slots=(None,None)),
                replace(s,slots=(replace(s.slots[0],serial=99),None)),
                replace(s,cpu=replace(s.cpu,irq=replace(s.cpu.irq,pending=()))),
                replace(s,cpu=replace(s.cpu,bus=replace(s.cpu.bus,values=tuple(sorted(values.items()))))),
                replace(s,cpu=replace(s.cpu,bus=replace(s.cpu.bus,tick=s.cpu.bus.tick+1))),
                replace(s,cpu=replace(s.cpu,code_sha256='wrong')),
                replace(prior,cpu=replace(prior.cpu,code_sha256='wrong')),
                replace(s,dma=replace(s.dma,scheduler=replace(s.dma.scheduler,identity=()))),
            ):
                with self.assertRaises(ValueError):m.restore(bad)
                self.assertEqual(m.snapshot(),s)
        # Foreground synthetic invalid ack; native bus fault, no retired tick.
        code=bytes.fromhex('90 10 0c 74 01 f0')
        dma,_=fixture()
        with DeviceMachine(code,dma) as m:
            drive(m,2);before=m.snapshot()
            r=m.step()['cpu']
            self.assertEqual(r['reason'],'unmodeled-xdata')
            self.assertEqual(m.bus.tick,before.cpu.bus.tick)
            self.assertEqual(m.dma.snapshot(),before.dma)
            self.assertEqual(m.cpu.pc,before.cpu.pc)
            self.assertEqual(m.bus.trace[-1][-1],'denied')

    def test_device_error_and_timeout_are_not_success(self):
        for victim,timeout in itertools.product((0,1),(False,True)):
            with self.subTest(victim=victim,timeout=timeout):
                dma,media=fixture();good=1-victim
                with DeviceMachine(program(),dma,0x100) as m:
                    m.write_memory(0,block(0xaa))
                    m.write_memory(512,block(0xbb))
                    if not timeout:
                        media[victim].fail_next('read','uncorrectable')
                    v=m.submit(victim,0,Request(READ_FPDMA),(Span(0,512),),
                               latency=None if timeout else 1,timeout=3)
                    w=m.submit(good,0,Request(WRITE_FPDMA,3),(Span(512,512),),latency=2,fua=True)
                    start=m.snapshot()

                    def finish():
                        seen=[]
                        for _ in range(100):
                            row=m.step()
                            self.assertEqual(row['cpu']['reason'],'ok')
                            for c in row['published']:
                                a=BASES[c.port]
                                self.assertEqual(m.bus.values[a],1)
                                self.assertEqual(m.bus.values[a+1],255 if c.result.status is None else c.result.status)
                                self.assertEqual(m.bus.values[a+2],255 if c.result.error is None else c.result.error)
                            seen.extend(row['acknowledged'])
                        self.assertEqual(len(seen),2)
                        bad=next(c for c in seen if c.serial==v)
                        ok=next(c for c in seen if c.serial==w)
                        self.assertFalse(bad.result.ok)
                        self.assertTrue(ok.result.ok)
                        if timeout:self.assertEqual((bad.result.status,bad.result.detail),(None,'timeout'))
                        else:self.assertEqual((bad.result.status,bad.result.error),(0x51,UNC))
                        self.assertEqual(m.cpu.state()['iram'][0x30+victim],255 if timeout else 0x51)
                        self.assertEqual(m.cpu.state()['iram'][0x30+good],0x50)
                        self.assertEqual(m.read_memory(0,512),block(0xaa))
                        self.assertEqual(media[victim].read(3),bytes(512))
                        self.assertEqual(media[good].read(3),block(0xbb))
                        self.assertFalse(m.irq.active or m.irq.pending or any(m.slots))
                        return seen,m.snapshot()

                    end=finish()
                    m.restore(start)
                    self.assertEqual(finish(),end)
