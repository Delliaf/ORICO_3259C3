import unittest
from dataclasses import replace
from emulator.runner import CpuSession

PROFILE=dict(service_readback=0xbb,service_integrity=True,service_gate=True,
             service_queue=True,service_dispatch=True,ie_map=())

class DeferredTests(unittest.TestCase):
    def test_explicit_deferred_latches(self):
        code=bytes.fromhex('e5 b9 75 f5 04 75 f5 0f 75 bb 50 e5 bb')
        with CpuSession(code,**PROFILE) as c:
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            self.assertEqual(c.snapshot(),s)
        with CpuSession(code,**PROFILE,service_deferred=True) as c:
            s=c.snapshot();regs=bytearray(s.sfr);regs[0x39]=0x27
            c.restore(replace(s,sfr=bytes(regs)))
            for _ in range(5):self.assertEqual(c.step()['reason'],'ok')
            self.assertEqual(c.state()['sfr'][0x60],0x50)
            s=c.snapshot()
            with CpuSession(code,**PROFILE) as other:
                with self.assertRaises(ValueError):other.restore(s)
    def test_unmodeled_effects_remain_strict(self):
        for code in ('75 f5 01','75 bb 51','75 b9 01','e5 f5','05 b9','75 8f 11'):
            with CpuSession(bytes.fromhex(code),**PROFILE,service_deferred=True) as c:
                s=c.snapshot()
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
        for kw in ({'service_deferred':True},{'service_deferred':1,**PROFILE}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kw)
