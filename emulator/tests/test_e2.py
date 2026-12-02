from dataclasses import replace
import unittest
from emulator.hardware.bus import Bus, BusFault, Region
from emulator.runner import CpuSession
from emulator.tools.build import BUILD, LIBNAME


class BusTests(unittest.TestCase):
    def test_strict_mask_permissions(self):
        b = Bus([Region(0x10, 0x11, 'synthetic', reset=0xa0, write_mask=0x0f),
                 Region(0x12, 0x12, 'synthetic', write_mask=0),
                 Region(0x13, 0x13, 'synthetic', readable=False)])
        b.write(0x10, 0xff)
        self.assertEqual(b.read(0x10), 0xaf)
        self.assertEqual(b.read(0x11), 0xa0)
        for action in (lambda: b.read(0x14), lambda: b.write(0x12, 2), lambda: b.read(0x13)):
            with self.assertRaises(BusFault):
                action()
        self.assertEqual([x[-1] for x in b.trace[-3:]], ['unmapped', 'denied', 'denied'])
        self.assertEqual(b.values[0x12], 0)

    def test_validation(self):
        for args in ((-1, 0, 'x'), (2, 1, 'x'), (0, 0, ''), (0, 65536, 'x')):
            with self.assertRaises(ValueError):
                Region(*args)
        with self.assertRaises(ValueError):
            Bus([Region(0, 1, 'a'), Region(1, 2, 'b')])
        b = Bus([Region(0, 0, 'test')])
        for args in ((0, 0, 1), (1, 1, 1), (1, 0, 256)):
            with self.assertRaises(ValueError):
                b.schedule(*args)

    def test_schedule_and_replay(self):
        b = Bus([Region(0, 0, 'fixture', write_mask=0)])
        b.schedule(2, 0, 5)
        b.schedule(1, 0, 3)
        b.schedule(1, 0, 4)
        s = b.snapshot()
        b.advance()
        self.assertEqual(b.read(0), 4)
        b.advance()
        self.assertEqual(b.read(0), 5)
        final = b.snapshot()
        b.restore(s)
        b.advance(); b.read(0); b.advance(); b.read(0)
        self.assertEqual(b.snapshot(), final)
        for bad in (replace(s, profile='bad'), replace(s, values=((0, 256),)), replace(s, pending=((0, 0, 0, 2),))):
            with self.assertRaises(ValueError):
                b.restore(bad)
            self.assertEqual(b.snapshot(), final)


@unittest.skipUnless((BUILD/LIBNAME).is_file(), 'native library not built')
class IntegratedTests(unittest.TestCase):
    def test_dual_dptr_memory_and_selected_movc_jump(self):
        # Two independent fixed backing pairs, selector at 86. Experimental only.
        code = bytes.fromhex('90 12 34 75 86 01 90 23 45 74 5a f0 a3 e0 75 86 00 f0 75 86 02')
        bus = Bus([Region(0x1234, 0x1234, 'synthetic'), Region(0x2345, 0x2346, 'synthetic', reset=0x7b)])
        with CpuSession(code, profile='dual-dptr-experimental', bus=bus) as cpu:
            r = cpu.run(20, trace=True)
            self.assertEqual(r['last']['address'], 0x86)
            self.assertEqual(r['steps'], 9)
            self.assertEqual(cpu.state()['sfr'][2:7], bytes.fromhex('34 12 46 23 00'))
            self.assertEqual(bus.values, {0x1234: 0x7b, 0x2345: 0x5a, 0x2346: 0x7b})
            self.assertEqual(bus.tick, 9)
        code = bytes.fromhex('75 86 01 90 00 0b 74 01 93 73 00 00 02')
        with CpuSession(code, profile='dual-dptr-experimental') as cpu:
            cpu.run(5)
            self.assertEqual(cpu.pc, 13)
            self.assertEqual(cpu.state()['sfr'][0x60], 2)
        with CpuSession(bytes.fromhex('75 86 01')) as cpu:
            self.assertEqual(cpu.step()['reason'], 'unmodeled-sfr')

    def test_snapshot_replay_and_unknown_access(self):
        code = bytes.fromhex('90 00 01 e0 04 f0 90 00 02 e0')
        bus = Bus([Region(1, 1, 'synthetic')])
        bus.schedule(1, 1, 5)
        with CpuSession(code, bus=bus) as cpu:
            initial = cpu.snapshot()
            r = cpu.run(10, trace=True)
            final = cpu.snapshot()
            self.assertEqual(r['last']['address'], 2)
            self.assertEqual(r['last']['reason'], 'unmodeled-xdata')
            self.assertEqual(bus.values[1], 6)
            self.assertEqual(bus.tick, 5)
            self.assertEqual(bus.trace[-1][-1], 'unmapped')
            cpu.restore(initial)
            self.assertEqual(cpu.run(10, trace=True), r)
            self.assertEqual(cpu.snapshot(), final)
            for bad in (replace(initial, code_sha256='wrong'), replace(initial, pc=65536), replace(initial, bus=replace(initial.bus, profile='wrong'))):
                with self.assertRaises(ValueError):
                    cpu.restore(bad)
                self.assertEqual(cpu.snapshot(), final)

    def test_all_selected_dptr_increments(self):
        code = bytes.fromhex('a3 80 fd')
        with CpuSession(code, profile='dual-dptr-experimental') as cpu:
            start = cpu.snapshot()
            for selector in (0, 1):
                regs = bytearray(start.sfr)
                regs[6] = selector
                cpu.restore(replace(start, sfr=bytes(regs)))
                for expected in range(1, 65537):
                    self.assertEqual(cpu.step()['reason'], 'ok')
                    current = cpu.state()['sfr']
                    offset = 2+2*selector
                    self.assertEqual(current[offset] | current[offset+1]<<8, expected & 65535)
                    self.assertEqual(current[6-offset:8-offset], bytes(regs[6-offset:8-offset]))
                    self.assertEqual(cpu.step()['reason'], 'ok')
                self.assertEqual(cpu.state()['sfr'][2:7], bytes(regs[2:7]))


if __name__ == '__main__':
    unittest.main()
