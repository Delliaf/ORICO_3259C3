from dataclasses import replace
import unittest
from emulator.hardware.reset import COLD,WARM,ResetPolicy
from emulator.hardware.bus import Bus,Region
from emulator.hardware.irq import IRQ,Interrupts
from emulator.runner import CpuSession

class ResetTests(unittest.TestCase):
    def test_retention_and_reset_replay(self):
        bus=Bus([Region(1,1,'fixture',reset=7)])
        irq=Interrupts([IRQ(4,1,'fixture')])
        with CpuSession(bytes.fromhex('75 20 55 00 32'),bus=bus,irq=irq) as cpu:
            cpu.step()
            bus.write(1,99);bus.schedule(5,1,88)
            irq.enabled=True;irq.request('fixture');cpu.step()
            before=cpu.snapshot()
            cpu.reset(WARM)
            warm=cpu.snapshot()
            self.assertEqual((cpu.pc,warm.iram[0x20],warm.sfr[1]),(0,0x55,7))
            self.assertEqual(bus.values[1],99)
            self.assertEqual((bus.tick,bus.pending,irq.active,irq.pending),(1,[],[],set()))
            self.assertFalse(irq.enabled)
            cpu.restore(before);cpu.reset(WARM)
            self.assertEqual(cpu.snapshot(),warm)
            cpu.restore(before);cpu.reset(COLD)
            cold=cpu.snapshot()
            self.assertEqual(cold.iram,bytes(256))
            self.assertEqual(bus.values[1],7)
            self.assertEqual(cold.code_sha256,before.code_sha256)
            self.assertEqual(bus.trace[-1],(1,'reset',None,None,'synthetic-cold'))
    def test_invalid_policy_atomic(self):
        with CpuSession(b'\0',profile='dual-dptr-experimental') as cpu:
            before=cpu.snapshot()
            with self.assertRaises(ValueError):
                cpu.reset(ResetPolicy('invalid',sfr_values=((0x86,2),)))
            self.assertEqual(cpu.snapshot(),before)
            cpu.reset(ResetPolicy('explicit',pc=3,sfr_values=((0xe0,7),(0x86,1))))
            self.assertEqual((cpu.pc,cpu.state()['sfr'][0x50]&1),(3,1))
            self.assertEqual(cpu.step()['reason'],'unmapped-code')
    def test_invalid_fields(self):
        for args in (('',),('x',65536),('x',0,1),('x',0,False,False,((0x20,0),)),('x',0,False,False,((0x81,1),(0x81,2)))):
            with self.assertRaises(ValueError):
                ResetPolicy(*args)
