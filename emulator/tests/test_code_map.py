"""Synthetic sparse CODE/ROM boundaries and bank identity."""
import unittest
from emulator.memory.code_map import CodeMap, Segment
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ, Interrupts
from emulator.hardware.bus import Bus, Region
from emulator.memory.spi import parse, sha
from emulator.tests.test_spi import synthetic

def region(start,data):
    return Segment(start,len(data),'fixture',data)

def mapping(*segments,context='synthetic'):
    return CodeMap(segments,context)

class CodeMapTests(unittest.TestCase):
    def test_validate_and_identity(self):
        for args in ((-1,1,'x'),(65535,2,'x'),(0,0,'x'),(0,1,''),(0,2,'x',b'x')):
            with self.assertRaises(ValueError):
                Segment(*args)
        with self.assertRaises(ValueError):
            mapping(region(0,b'abc'),Segment(2,1,'unknown'))
        a=region(0,b'a'); b=Segment(5,1,'unknown')
        self.assertEqual(mapping(a,b).digest(),mapping(b,a).digest())
        self.assertNotEqual(mapping(a,b).digest(),mapping(a,b,context='other bank').digest())
        self.assertNotEqual(mapping(a,b).digest(),mapping(a,region(5,b'\0')).digest())
        self.assertNotEqual(mapping(a,b).digest(),mapping(a).digest())

    def test_sparse_jump_and_unknown_opcode(self):
        for rom,expected in (((), 'unmapped-code'),((Segment(0x5000,8,'candidate ROM'),),'unknown-mask-rom')):
            m=mapping(region(0,bytes.fromhex('02 40 00')),region(0x4000,bytes.fromhex('74 2a 02 50 00')),*rom)
            with CpuSession(m) as cpu:
                result=cpu.run(3)
                self.assertEqual((result['steps'],cpu.pc),(3,0x5000))
                before=cpu.snapshot()
                fault=cpu.step()
                self.assertEqual((fault['reason'],fault['address'],fault['opcode']),(expected,0x5000,None))
                self.assertEqual(cpu.snapshot(),before)
                self.assertEqual(cpu.state()['sfr'][0x60],42)

    def test_missing_operand_is_atomic(self):
        # LCALL must not commit stack push if low target byte is missing.
        for kind in (0,2):
            rom=(Segment(2,1,'candidate'),) if kind else ()
            with CpuSession(mapping(region(0,b'\x12\x12'),*rom)) as cpu:
                before=cpu.snapshot()
                f=cpu.step()
                self.assertEqual(f['reason'],'unknown-mask-rom' if kind else 'unmapped-code')
                self.assertEqual((f['address'],f['opcode']),(2,0x12))
                self.assertEqual(cpu.snapshot(),before)

    def test_movc_reads_and_wraparound(self):
        # A+DPTR reads mapped table. PC-relative MOVC at FFFF wraps to 0.
        m=mapping(region(0,bytes.fromhex('90 30 00 74 01 93 93')),
                  region(0x3001,b'\x02'),Segment(0x3002,1,'candidate ROM'))
        with CpuSession(m) as cpu:
            cpu.run(3)
            self.assertEqual(cpu.state()['sfr'][0x60],2)
            before=cpu.snapshot()
            self.assertEqual(cpu.step()['reason'],'unknown-mask-rom')
            self.assertEqual(cpu.snapshot(),before)
        with CpuSession(mapping(region(65535,b'\x83'),region(0,b'\x77')),pc=65535) as cpu:
            self.assertEqual(cpu.step()['reason'],'ok')
            self.assertEqual((cpu.pc,cpu.state()['sfr'][0x60]),(0,0x77))

    def test_irq_rom_and_hole_atomic(self):
        m=mapping(region(0,b'\0'),Segment(0x20,1,'candidate ROM'))
        for vector,reason in ((0x20,'unknown-mask-rom'),(0x30,'unmapped-code')):
            irq=Interrupts([IRQ(vector,1,'source')]);irq.enabled=True;irq.request('source')
            bus=Bus([Region(0,0,'fixture')])
            with CpuSession(m,irq=irq,bus=bus) as cpu:
                before=cpu.snapshot()
                fault=cpu.step()
                self.assertEqual((fault['reason'],fault['address']),(reason,vector))
                self.assertEqual(cpu.snapshot(),before)

    def test_bank_window_identity_and_w2_tail(self):
        raw=synthetic(); image=parse(raw,sha(raw))
        views=[CodeMap.image_view(image,b,w) for b in (0,1) for w in (1,2)]
        self.assertEqual(len({m.digest() for m in views}),4)
        for i,m in enumerate(views):
            with CpuSession(m) as cpu:
                self.assertEqual(cpu.step()['reason'],'ok')
                self.assertEqual(cpu.state()['sfr'][0x60],i//2+2*(i%2))
        with CpuSession(views[1],pc=0xdf65) as cpu:
            self.assertEqual(cpu.step()['reason'],'unmapped-code')
        with CpuSession(views[0]) as a,CpuSession(views[2]) as b:
            before=b.snapshot()
            with self.assertRaises(ValueError):
                b.restore(a.snapshot())
            self.assertEqual(b.snapshot(),before)

    def test_all_addresses_exact_kind(self):
        # Every address maps to exactly one of three kinds; no implicit zero code.
        m=mapping(region(0,b'\0'*257),Segment(257,1023,'candidate ROM'),region(65535,b'\0'))
        data,kinds=m.materialize()
        self.assertEqual(len(data),65536)
        self.assertEqual([kinds.count(i) for i in range(3)],[64255,258,1023])
        # Check each address through native fetch using a single session.
        from dataclasses import replace
        with CpuSession(m) as cpu:
            s=cpu.snapshot()
            for a,k in enumerate(kinds):
                cpu.restore(replace(s,pc=a))
                f=cpu.step()
                self.assertEqual(f['reason'],('unmapped-code','ok','unknown-mask-rom')[k])
                if k!=1:
                    self.assertEqual(f['address'],a)
                    self.assertEqual(cpu.pc,a)
