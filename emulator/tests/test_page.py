"""Explicit paged MOVX alternatives; no physical semantics inferred."""
from dataclasses import replace
import unittest
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region

class PageTests(unittest.TestCase):
    def test_strict_and_selected_sfr(self):
        for profile in ('flat','dual-dptr-experimental'):
            for op in (0xe2,0xe3,0xf2,0xf3):
                with CpuSession(bytes([op]),profile=profile) as cpu:
                    before=cpu.snapshot()
                    self.assertEqual(cpu.step()['reason'],'unknown-movx-page')
                    self.assertEqual(cpu.snapshot(),before)
        for profile,sfr,other in (('page-a0-hypothesis',0xa0,0x96),('page-96-hypothesis',0x96,0xa0)):
            code=bytes([0x75,sfr,0x5a,0x75,other,1])
            with CpuSession(code,profile=profile) as cpu:
                self.assertEqual(cpu.step()['reason'],'ok')
                self.assertEqual(cpu.state()['sfr'][sfr-128],0x5a)
                before=cpu.snapshot()
                self.assertEqual(cpu.step()['reason'],'unmodeled-sfr')
                self.assertEqual(cpu.snapshot(),before)
    def test_banks_pages_and_faults(self):
        bus=Bus([Region(0x5a34,0x5a34,'synthetic',reset=0x44)])
        for profile,sfr in (('page-a0-hypothesis',0xa0),('page-96-hypothesis',0x96)):
            with CpuSession(bytes.fromhex('e2 f3'),profile=profile,bus=bus) as cpu:
                s=cpu.snapshot();regs=bytearray(s.sfr);ram=bytearray(s.iram)
                regs[sfr-128]=0x5a;regs[0x50]=0x18;ram[24]=0x34;ram[25]=0x35
                cpu.restore(replace(s,sfr=bytes(regs),iram=bytes(ram)))
                self.assertEqual(cpu.step()['reason'],'ok')
                self.assertEqual(cpu.state()['sfr'][0x60],0x44)
                before=cpu.state();tick=bus.tick
                r=cpu.step()
                self.assertEqual((r['reason'],r['address'],r['write']),('unmodeled-xdata',0x5a35,True))
                self.assertEqual(cpu.state(),before)
                self.assertEqual(bus.tick,tick)
    def test_snapshot_identity(self):
        with CpuSession(b'\0',profile='page-a0-hypothesis') as a,CpuSession(b'\0',profile='page-96-hypothesis') as b:
            with self.assertRaises(ValueError): b.restore(a.snapshot())
