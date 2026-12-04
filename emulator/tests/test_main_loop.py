import unittest
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.main_loop import initialize,select,LOOP,ROOT,SERVICE

PROFILE=dict(ie_map=(),service_readback=0xbb,service_queue=True,service_dispatch=True,
             service_integrity=True,service_gate=True,service_deferred=True)

class MainLoopTests(unittest.TestCase):
    def test_exact_gate_tail_latches(self):
        code=bytearray(0x6e54)
        code[0x6e4a:0x6e53]=bytes.fromhex('75 b3 97 75 b2 94 75 d1 09')
        with CpuSession(bytes(code),0x6e4a,**PROFILE) as c:
            s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr');self.assertEqual(c.snapshot(),s)
        with CpuSession(bytes(code),0x6e4a,**PROFILE,service_event=True) as c:
            for _ in range(3):self.assertEqual(c.step()['reason'],'ok')
            st=c.state()['sfr'];self.assertEqual((st[0x33],st[0x32],st[0x51]),(0x97,0x94,9))
            s=c.snapshot()
            with CpuSession(bytes(code),0x6e4a,**PROFILE) as other:
                with self.assertRaises(ValueError):other.restore(s)
        for pc,ins in ((0,'75 b3 97'),(0x6e4a,'75 b3 96'),(0x6e4a,'e5 b3'),(0x6e4a,'f5 b3')):
            code[pc:pc+3]=bytes.fromhex(ins).ljust(3,b'\0')
            with CpuSession(bytes(code),pc,**PROFILE,service_event=True) as c:
                s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr');self.assertEqual(c.snapshot(),s)
        for kwargs in ({'service_event':True},{'service_event':1,**PROFILE}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kwargs)
    def test_missing_node_map_is_rejected(self):
        b=Bus([Region(ROOT,ROOT+5,'root')])
        with CpuSession(b'\x00',LOOP,bus=b,ie_map=()) as c:
            s=c.snapshot()
            with self.assertRaises(ValueError):initialize(c)
            self.assertEqual(c.snapshot(),s)
            with self.assertRaises(ValueError):select(c,(ROOT,SERVICE))
            self.assertEqual(c.snapshot(),s)
