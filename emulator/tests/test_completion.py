import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.completion import F7_COMPLETION,FD_COMPLETION,dispatch,produce
from emulator.storage.ata import good,bad,UNC

class CompletionTests(unittest.TestCase):
    def test_explicit_context_latches(self):
        for a in (0x96,0x9a,0x9b):
            code=bytes((0x75,a,0x57,0xe5,a))
            with CpuSession(code,ie_map=(),service_queue=True) as c:
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            with CpuSession(code,ie_map=(),service_queue=True,service_dispatch=True) as c:
                initial=c.snapshot()
                self.assertEqual(c.step()['reason'],'ok')
                self.assertEqual(c.step()['reason'],'ok')
                self.assertEqual(c.state()['sfr'][0x60],0x57)
                final=c.snapshot();c.restore(initial);c.step();c.step()
                self.assertEqual(c.snapshot(),final)
                with CpuSession(code,ie_map=(),service_queue=True) as other:
                    with self.assertRaises(ValueError):other.restore(initial)
        for kwargs in ({'service_dispatch':True},{'service_dispatch':1,'service_queue':True,'ie_map':()}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kwargs)
    def test_terminal_marker_mismatch_rejected(self):
        for route in (F7_COMPLETION,FD_COMPLETION):
            b=Bus([Region(0xd200,0xd3ff,'fixture')])
            with CpuSession(b'\x00',bus=b,ie_map=(),service_queue=True,service_dispatch=True) as c:
                for t,result in ((route.success,bad(UNC)),(route.failure,good()),(route.success,None),(route.failure,None)):
                    s=c.snapshot();ram=bytearray(s.iram)
                    ram[route.token_offset:route.token_offset+2]=t.to_bytes(2,'big')
                    c.restore(replace(s,iram=bytes(ram)));before=c.snapshot()
                    with self.assertRaises(ValueError):dispatch(c,route,0xd200,result)
                    self.assertEqual(c.snapshot(),before)
                    with self.assertRaises(ValueError):produce(c,route)
                    self.assertEqual(c.snapshot(),before)
    def test_integrity_registers_remain_strict(self):
        for code in (bytes.fromhex('75 8f 10'),bytes.fromhex('e5 fb')):
            with CpuSession(code,ie_map=(),service_queue=True,service_dispatch=True) as c:
                s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
