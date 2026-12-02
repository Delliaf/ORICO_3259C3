"""Explicit IE latch and interrupt gates; not silicon interrupt timing."""
import unittest
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.reset import COLD
from emulator.hardware.bus import Bus

class IETests(unittest.TestCase):
    def test_strict_and_latch(self):
        code=bytes.fromhex('75 a8 01 d2 af e5 a8 c2 a8 00')
        with CpuSession(code) as cpu:
            before=cpu.snapshot()
            self.assertEqual(cpu.step()['reason'],'unmodeled-sfr')
            self.assertEqual(cpu.snapshot(),before)
        with CpuSession(code,ie_map=()) as cpu:
            self.assertEqual(cpu.step()['ie_access'],{'read':False,'write':True,'value_after':1})
            self.assertEqual(cpu.step()['ie_access'],{'read':True,'write':True,'value_after':129})
            self.assertEqual(cpu.step()['ie_access'],{'read':True,'write':False,'value_after':129})
            self.assertEqual(cpu.state()['sfr'][0x60],129)
            self.assertEqual(cpu.step()['ie_access']['value_after'],128)
            self.assertNotIn('ie_access',cpu.step())
    def test_firmware_controls_irq(self):
        # MOV IE,#01; SETB EA; NOP; CLR EA; NOP. ISR at 0x10: RETI.
        code=bytes.fromhex('75 a8 01 d2 af 00 c2 af 00').ljust(16,b'\0')+b'\x32'
        irq=Interrupts([IRQ(16,0,'test')])
        with CpuSession(code,ie_map=(('test',0),),irq=irq,bus=Bus()) as cpu:
            irq.request('test')
            cpu.step();self.assertEqual(cpu.pc,3)
            cpu.step();self.assertEqual(cpu.pc,5)
            before=cpu.snapshot()
            self.assertEqual(cpu.step()['event'],'irq-entry')
            self.assertEqual(cpu.pc,16);self.assertEqual(cpu.bus.tick,2)
            self.assertEqual(cpu.step()['event'],'irq-return')
            self.assertEqual(cpu.pc,5)
            after=cpu.snapshot()
            cpu.restore(before);cpu.step();cpu.step();self.assertEqual(cpu.snapshot(),after)
            cpu.step();cpu.step()
            irq.request('test')
            self.assertEqual(cpu.step()['reason'],'ok')
            self.assertEqual(cpu.pc,9)
            self.assertIn('test',irq.pending)
            cpu.reset(COLD)
            self.assertEqual(cpu.state()['sfr'][0x28],0)
            self.assertFalse(irq.pending)
    def test_priority_and_mask(self):
        # Both enabled, but high priority starts first. External masks still veto.
        code=bytes.fromhex('75 a8 83 00').ljust(16,b'\0')+b'\x32'+bytes(15)+b'\x32'
        irq=Interrupts([IRQ(16,0,'low'),IRQ(32,1,'high')])
        with CpuSession(code,irq=irq,ie_map=(('low',0),('high',1))) as cpu:
            irq.request('low');irq.request('high')
            cpu.step()
            self.assertEqual(cpu.step()['irq'],'high')
            cpu.step()
            irq.masked.add('low')
            self.assertEqual(cpu.step()['reason'],'ok')
            self.assertEqual(cpu.pc,4)
            irq.masked.clear()
            self.assertEqual(cpu.step()['irq'],'low')
    def test_identity_validation_and_fault(self):
        irq=Interrupts([IRQ(10,0,'x')])
        for mapping in ((('x',7),),(),(('other',0),),(('x',0),('x',1))):
            with self.assertRaises(ValueError):CpuSession(b'\0',irq=irq,ie_map=mapping)
        with CpuSession(b'\x75\xa8',ie_map=()) as a,CpuSession(b'\x75\xa8') as b:
            before=a.snapshot()
            r=a.step();self.assertEqual(r['reason'],'unmapped-code')
            self.assertNotIn('ie_access',r);self.assertEqual(a.snapshot(),before)
            with self.assertRaises(ValueError):b.restore(before)
    def test_unknown_sfr_stays_strict(self):
        with CpuSession(bytes.fromhex('75 b8 01'),ie_map=()) as cpu:
            self.assertEqual(cpu.step()['reason'],'unmodeled-sfr')
