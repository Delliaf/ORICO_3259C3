from dataclasses import replace
import unittest
from emulator.hardware.spi_pio import SpiPioBus
from emulator.hardware.bus import BusFault
from emulator.hardware.reset import COLD
from emulator.runner import CpuSession
from emulator.tools.boot_probe import run_case,sanitized
from emulator.memory.spi import parse,sha
from emulator.tests.test_spi import synthetic

def start(bus):
    for v in (0x55,0,0,0):bus.write(0x7140,v)
    for i in range(4):bus.write(0x7141,i)
    bus.write(0x714c,1)

class PioTests(unittest.TestCase):
    def test_sequence_and_replay(self):
        bus=SpiPioBus(busy_reads=3,reply=b'abcd')
        start(bus)
        self.assertEqual(bus.read(0x714c),1)
        snap=bus.snapshot()
        self.assertEqual([bus.read(0x714c) for _ in range(3)],[1,1,0])
        self.assertEqual(bytes(bus.read(a) for a in range(0x7150,0x7154)),b'abcd')
        final=bus.snapshot()
        bus.restore(snap)
        self.assertEqual([bus.read(0x714c) for _ in range(3)],[1,1,0])
        self.assertEqual(bytes(bus.read(a) for a in range(0x7150,0x7154)),b'abcd')
        self.assertEqual(bus.snapshot(),final)
    def test_invalid_operation(self):
        bus=SpiPioBus(busy_reads=0,reply=bytes(4))
        for fn,args in ((bus.write,(0x714c,1)),(bus.write,(0x7141,3)),(bus.read,(0x7150,)),(bus.read,(0x714c,)),(bus.write,(0x716d,0))):
            before=bus.snapshot()
            with self.assertRaises(BusFault):fn(*args)
            after=bus.snapshot()
            self.assertEqual(replace(after,trace=before.trace),before)
        start(bus)
        self.assertEqual(bus.read(0x714c),0)
        with self.assertRaises(BusFault):bus.write(0x7150,7)
    def test_permanent_busy_and_reset_fail_closed(self):
        bus=SpiPioBus(busy_reads=None,reply=b'abcd')
        start(bus)
        self.assertEqual([bus.read(0x714c) for _ in range(1000)],[1]*1000)
        with self.assertRaises(BusFault):bus.read(0x7150)
        with CpuSession(b'\x00',bus=bus) as cpu:
            before=cpu.snapshot()
            with self.assertRaises(ValueError):cpu.reset(COLD)
            self.assertEqual(cpu.snapshot(),before)
        with self.assertRaises(ValueError):bus.restore(replace(bus.snapshot(),remaining=0))
    def test_cpu_executes_poll_loop(self):
        # Synthetic MOV DPTR,#714c; MOVX A,@DPTR; JNZ back to MOVX.
        bus=SpiPioBus(busy_reads=2,reply=bytes(4))
        start(bus)
        with CpuSession(bytes.fromhex('90 71 4c e0 70 fd 00'),bus=bus) as cpu:
            r=cpu.run(20,breakpoints=(6,))
            self.assertEqual((r['stop'],r['pc']),('breakpoint',6))
            self.assertEqual([t[3] for t in bus.trace if t[1]=='read'],[1,1,0])

class BootReportTests(unittest.TestCase):
    def test_private_summary_separation(self):
        raw=synthetic();image=parse(raw,sha(raw))
        r=run_case(image,0,1,'strict',3)
        self.assertIn('iram_hex',r['state'])
        self.assertIn('pc_context',r)
        s=sanitized({'baseline_sha256':image.digest,'runs':[r]})['runs'][0]
        self.assertNotIn('state',s);self.assertNotIn('pc_context',s)
        self.assertNotIn('trace',s);self.assertIn('trace_sha256',s)
