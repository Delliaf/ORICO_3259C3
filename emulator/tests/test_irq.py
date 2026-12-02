"""Synthetic controller contract tests. No physical IRQ map implied."""
from dataclasses import replace
import unittest
from emulator.hardware.irq import IRQ, Interrupts
from emulator.hardware.bus import Bus, Region
from emulator.runner import CpuSession

def controller():
    irq=Interrupts([IRQ(0x10,0,'low'), IRQ(0x20,1,'high'), IRQ(0x30,0,'peer')])
    irq.enabled=True
    return irq

def program():
    code=bytearray(0x40)
    code[0:3]=bytes.fromhex('74 01 00')
    code[0x10:0x13]=bytes.fromhex('04 04 32')
    code[0x20:0x23]=bytes.fromhex('04 04 32')
    code[0x30]=0x32
    return bytes(code)

class IRQTests(unittest.TestCase):
    def test_nesting_replay_and_bus_tick(self):
        irq=controller()
        bus=Bus([Region(1,1,'synthetic')])
        bus.schedule(2,1,42)
        with CpuSession(program(),irq=irq,bus=bus) as cpu:
            cpu.step()
            irq.request('low')
            self.assertEqual(cpu.step()['event'],'irq-entry')
            self.assertEqual((cpu.pc,bus.tick),(0x10,1))
            self.assertEqual(cpu.state()['iram'][8:10],b'\x02\x00')
            cpu.step()
            irq.request('peer')
            irq.request('high')
            irq.request('high')
            start=cpu.snapshot()
            r=cpu.run(8,trace=True)
            self.assertEqual(r['irq_entries'],2)
            self.assertEqual(r['steps'],6)
            self.assertEqual(cpu.pc,2)
            self.assertEqual(cpu.state()['sfr'][1],7)
            self.assertEqual(cpu.state()['sfr'][0x60],5)
            self.assertEqual(bus.tick,8)
            self.assertEqual(bus.values[1],42)
            self.assertEqual(irq.active,[])
            final=cpu.snapshot()
            cpu.restore(start)
            self.assertEqual(cpu.run(8,trace=True),r)
            self.assertEqual(cpu.snapshot(),final)
    def test_mask_order_and_coalescing(self):
        irq=controller()
        irq.enabled=False
        for n in ('peer','high','low','low'):
            irq.request(n)
        self.assertIsNone(irq.candidate())
        irq.enabled=True
        irq.masked.add('high')
        self.assertEqual(irq.candidate().name,'low')
        irq.accept(irq.candidate())
        self.assertIsNone(irq.candidate())
        irq.masked.clear()
        irq.accept(irq.candidate())
        self.assertIsNone(irq.candidate())
        irq.reti(); irq.reti()
        self.assertEqual(irq.candidate().name,'peer')
    def test_unknown_vector_atomic(self):
        irq=controller()
        irq.request('high')
        with CpuSession(b'\x00',irq=irq) as cpu:
            start=cpu.snapshot()
            r=cpu.step()
            self.assertEqual((r['reason'],r['address']),('unmapped-code',0x20))
            self.assertEqual(cpu.snapshot(),start)
    def test_reti_without_context_and_ret_not_reti(self):
        irq=controller()
        with CpuSession(b'\x32',irq=irq) as cpu:
            start=cpu.snapshot()
            self.assertEqual(cpu.step()['reason'],'unmodeled-reti')
            self.assertEqual(cpu.snapshot(),start)
        code=bytearray(program());code[0x10]=0x22
        irq.request('low')
        with CpuSession(bytes(code),irq=irq) as cpu:
            cpu.step();cpu.step()
            self.assertEqual(cpu.pc,0)
            self.assertEqual(irq.active,['low'])
            irq.request('peer')
            self.assertIsNone(irq.candidate())
    def test_restore_validation(self):
        irq=controller()
        with CpuSession(program(),irq=irq) as cpu:
            start=cpu.snapshot()
            for bad in (None,replace(start.irq,active=('high','low')),
                        replace(start.irq,pending=('bad',)),replace(start.irq,enabled=1)):
                with self.assertRaises(ValueError):
                    cpu.restore(replace(start,irq=bad))
                self.assertEqual(cpu.snapshot(),start)
    def test_stack_wrap_and_return(self):
        irq=controller()
        with CpuSession(program(),pc=2,irq=irq) as cpu:
            s=cpu.snapshot();regs=bytearray(s.sfr);regs[1]=255
            cpu.restore(replace(s,sfr=bytes(regs)))
            irq.request('peer')
            cpu.step()
            self.assertEqual(cpu.state()['iram'][:2],b'\x02\x00')
            self.assertEqual(cpu.state()['sfr'][1],1)
            cpu.step()
            self.assertEqual(cpu.pc,2)
            self.assertEqual(cpu.state()['sfr'][1],255)
