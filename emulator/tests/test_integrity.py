import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.storage.integrity import host_crc_candidate,finalize
from emulator.tools.integrity_probe import reference_crc
from emulator.hardware.bus import Bus,Region

class IntegrityTests(unittest.TestCase):
    def test_strict_profile_and_latches(self):
        code=bytes.fromhex('75 8f 10 e5 fb f5 fb')
        with CpuSession(code,service_readback=0xbb) as c:
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            self.assertEqual(c.snapshot(),s)
        with CpuSession(code,service_readback=0xbb,service_integrity=True) as c:
            s=c.snapshot();regs=bytearray(s.sfr);regs[0x7b]=0x57
            c.restore(replace(s,sfr=bytes(regs)))
            self.assertEqual(c.step()['reason'],'ok')
            self.assertEqual(c.step()['reason'],'ok')
            self.assertEqual(c.state()['sfr'][0x60],0x57)
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            self.assertEqual(c.snapshot(),s)
            with CpuSession(code,service_readback=0xbb) as other:
                with self.assertRaises(ValueError):other.restore(s)
        for code in (bytes.fromhex('75 8f 11'),bytes.fromhex('e5 8f'),bytes.fromhex('05 fb'),bytes.fromhex('75 f2 00')):
            with CpuSession(code,service_readback=0xbb,service_integrity=True) as c:
                s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
        for kw in ({'service_integrity':True},{'service_integrity':1,'service_readback':0xbb},{'service_integrity':True,'service_readback':0xbb,'profile':'dual-dptr-experimental'}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kw)
    def test_crc_candidate(self):
        for p in (bytes(508),bytes([255])*508,bytes(range(254))*2):
            c=host_crc_candidate(p)
            self.assertEqual(c,reference_crc(p))
            for i in (0,1,2,3,507):
                flipped=bytearray(p);flipped[i]^=1
                self.assertNotEqual(c,host_crc_candidate(bytes(flipped)))
        for p in (b'',bytes(507),bytes(509),bytearray(508)):
            with self.assertRaises(ValueError):host_crc_candidate(p)
    def test_invalid_finalization_no_mutation(self):
        b=Bus([Region(0xd200,0xd3ff,'packet')])
        with CpuSession(b'\x00',0x8272,bus=b,service_readback=0xbb,service_integrity=True) as c:
            s=c.snapshot()
            for kw in ({},{'stream':b'abc'},{'stream':b'abcd','crc_hypothesis':True},{'crc_hypothesis':1},{'stream':b'abcd'}):
                with self.assertRaises(ValueError):finalize(c,0xd200,**kw)
                self.assertEqual(c.snapshot(),s)
