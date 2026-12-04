import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.storage.request_gate import host_packet_valid,gate
from emulator.storage.integrity import host_crc_candidate
from emulator.hardware.bus import Bus,Region

class GateTests(unittest.TestCase):
    def test_explicit_gate_latches(self):
        code=bytes.fromhex('75 8f 03 75 f2 12 75 f3 34 e5 f2')
        profile={'service_readback':0xbb,'service_integrity':True}
        with CpuSession(code,**profile) as c:
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            self.assertEqual(c.snapshot(),s)
        with CpuSession(code,**profile,service_gate=True) as c:
            for _ in range(3):self.assertEqual(c.step()['reason'],'ok')
            self.assertEqual(c.state()['sfr'][0x72:0x74],bytes.fromhex('12 34'))
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            self.assertEqual(c.snapshot(),s)
            with CpuSession(code,**profile) as other:
                with self.assertRaises(ValueError):other.restore(s)
        for kw in ({'service_gate':True},{'service_gate':1,**profile}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kw)
    def test_host_preflight(self):
        p=bytes(range(254))*2;p+=host_crc_candidate(p)
        self.assertTrue(host_packet_valid(p))
        # Exhaustive single-bit flips, including the transmitted CRC.
        for i in range(4096):
            q=bytearray(p);q[i//8]^=1<<(i%8)
            self.assertFalse(host_packet_valid(bytes(q)))
        for x in (b'',bytes(511),bytearray(512),bytes(513)):
            with self.assertRaises(ValueError):host_packet_valid(x)
    def test_gate_requires_map(self):
        b=Bus([Region(0xd400,0xd5ff,'packet')])
        with CpuSession(b'\x00',0x6dc7,bus=b,service_readback=0xbb,service_integrity=True,service_gate=True) as c:
            s=c.snapshot();ram=bytearray(s.iram);ram[0x18:0x1a]=bytes.fromhex('e8 d4')
            c.restore(replace(s,iram=bytes(ram)));s=c.snapshot()
            with self.assertRaises(ValueError):gate(c)
            self.assertEqual(c.snapshot(),s)
