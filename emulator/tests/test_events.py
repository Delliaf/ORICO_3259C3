import unittest
from dataclasses import replace
from emulator.hardware.bus import Bus,Region
from emulator.hardware.events import Route,PeripheralLab
from emulator.hardware.irq import IRQ,Interrupts
from emulator.runner import CpuSession
from emulator.storage.ata import Request,IDENTIFY,WRITE_DMA_FUA_EXT,READ_EXT,UNC
from emulator.storage.scheduler import QueueRejected
from emulator.tests.test_scheduler import lab,block

# Synthetic main loop, two independent RETI vectors. No real address mapping.
def setup():
    sched,a,b=lab()
    irq=Interrupts([IRQ(16,0,'p0'),IRQ(32,0,'p1')])
    bus=Bus([Region(0x7000,0x7000,'fixture',write_mask=0),
             Region(0x5004,0x5004,'fixture',write_mask=0)])
    code=bytes.fromhex('75 a8 83 80 fe').ljust(16,b'\0')+b'\x32'+bytes(15)+b'\x32'
    cpu=CpuSession(code,bus=bus,irq=irq,ie_map=(('p0',0),('p1',1)))
    routes=(Route(0,'p0',((0x7000,0),),((0x7000,1),),((0x7000,128),)),
            Route(1,'p1',((0x5004,0),),((0x5004,1),),((0x5004,128),)))
    return PeripheralLab(cpu,sched,routes),a,b

class EventTests(unittest.TestCase):
    def test_irq_gating_and_completion(self):
        e,a,b=setup()
        with e.cpu:
            t=e.submit(0,0,Request(WRITE_DMA_FUA_EXT,data=block(5)))
            e.advance()
            self.assertIn('p0',e.cpu.irq.pending)
            self.assertEqual(e.cpu.pc,0)
            self.assertEqual(a.read(0),block(5))
            with self.assertRaises(QueueRejected):e.take(0,0,t)
            e.step()
            self.assertEqual(e.cpu.pc,3)
            self.assertEqual(e.step()['event'],'irq-entry')
            self.assertEqual(e.scheduler.tick,2)
            self.assertEqual(e.step()['event'],'irq-return')
            self.assertTrue(e.take(0,0,t).result.ok)
            self.assertEqual(b.read(0),bytes(512))
    def test_multiple_completions_and_no_overwrite(self):
        e,a,b=setup()
        with e.cpu:
            a.fail_next('read','uncorrectable')
            t=e.submit(0,0,Request(READ_EXT))
            u=e.submit(0,1,Request(READ_EXT))
            v=e.submit(1,0,Request(IDENTIFY))
            e.advance()
            self.assertEqual(e.cpu.bus.values[0x7000],1)
            e.step()
            self.assertEqual(e.step()['irq'],'p0')
            self.assertEqual(e.cpu.bus.values[0x7000],1)
            self.assertEqual(e.step()['event'],'irq-return')
            self.assertEqual(e.cpu.bus.values[0x7000],0)
            self.assertEqual(e.take(0,0,t).result.error,UNC)
            self.assertEqual(e.step()['irq'],'p0')
            e.step()
            self.assertTrue(e.take(0,1,u).result.ok)
            self.assertEqual(e.step()['irq'],'p1')
            e.step()
            self.assertTrue(e.take(1,0,v).result.ok)
            self.assertEqual(len([x for x in e.events if x[0]=='publish']),3)
    def test_snapshot_replay_and_reject_bad_joint_state(self):
        e,a,b=setup()
        with e.cpu:
            e.submit(0,0,Request(WRITE_DMA_FUA_EXT,data=block(7)),latency=3)
            e.submit(1,0,Request(READ_EXT),latency=2)
            before=e.snapshot()
            for _ in range(10):e.step()
            final=e.snapshot()
            e.restore(before)
            for _ in range(10):e.step()
            self.assertEqual(e.snapshot(),final)
            with self.assertRaises(ValueError):e.restore(replace(final,retired=(9999,)))
            self.assertEqual(e.snapshot(),final)
            with self.assertRaises(ValueError):e.restore(replace(before,cpu=replace(before.cpu,pc=-1)))
            self.assertEqual(e.snapshot(),final)
    def test_timeout_preserved(self):
        e,a,b=setup()
        with e.cpu:
            t=e.submit(0,0,Request(WRITE_DMA_FUA_EXT,data=block(4)),latency=None,timeout=2)
            u=e.submit(1,0,Request(WRITE_DMA_FUA_EXT,data=block(8)),latency=3)
            e.advance(3)
            self.assertEqual(e.cpu.bus.values[0x7000],128)
            for _ in range(5):e.step()
            self.assertIsNone(e.take(0,0,t).result.status)
            self.assertTrue(e.take(1,0,u).result.ok)
            self.assertEqual(a.read(0),bytes(512))
            self.assertEqual(b.read(0),block(8))
    def test_atomic_bus_event(self):
        bus=Bus([Region(1,2,'fixture',write_mask=0)])
        before=bus.snapshot()
        for values in (((1,4),(3,7)),((1,4),(1,7)),((1,4),(2,256))):
            with self.assertRaises(ValueError):bus.inject(values)
            self.assertEqual(bus.snapshot(),before)
        bus.schedule(1,2,7)
        before=bus.snapshot()
        with self.assertRaises(ValueError):bus.inject(((1,9),(2,8)))
        self.assertEqual(bus.snapshot(),before)
        bus.inject(((1,9),))
        self.assertEqual(bus.read(1),9)
        self.assertEqual(bus.tick,0)

    def test_route_validation_and_active_snapshot(self):
        for args in (
            (0,'p0',((1,0),(2,0)),((2,0),(1,0)),((1,1),(2,1))),
            (0,'p0',((1,0),),((2,1),),((1,2),)),
            (0,'p0',((1,0),(1,1)),((1,2),),((1,3),)),
        ):
            with self.assertRaises(ValueError):Route(*args)
        e,a,b=setup()
        with e.cpu:
            t=e.submit(0,0,Request(IDENTIFY))
            e.step();e.step()
            self.assertEqual(e.cpu.irq.active,['p0'])
            active=e.snapshot()
            e.step();final=e.snapshot()
            e.restore(active);e.step()
            self.assertEqual(e.snapshot(),final)
            self.assertTrue(e.take(0,0,t).result.ok)
