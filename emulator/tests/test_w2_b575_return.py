import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.tools.w2_b575_return import return_contract
class B575ReturnTests(unittest.TestCase):
    def test_status_contract(self):
        for v in range(256):
            c=return_contract(v)
            self.assertEqual(c[0],(0xb582,'r',0x7cff,v))
            self.assertEqual(c[1:],((0xb5a8,'w',0x3515,1),) if v&3==3 else ())
        self.assertEqual(return_contract(None),())
        for v in (-1,256,True):
            with self.assertRaises(ValueError):return_contract(v)
    def test_scope(self):
        for mode,pc,ins,scon,ok in (
            ('w2-copy',0xdcef,'e5 98',0x52,False),
            ('w2-return',0xdcef,'e5 98',0x52,True),
            ('w2-return',0xdcee,'e5 98',0x52,False),
            ('w2-return',0xdcf4,'53 98 fd',0x52,True),
            ('w2-return',0xdcf4,'53 98 ff',0x52,False),
            ('w2-return',0xdcf7,'8f 99',0x50,True),
            ('w2-return',0xdcf7,'8f 99',0x52,False),
            ('w2-return',0xdcf6,'8f 99',0x50,False),
        ):
            with self.subTest(mode=mode,pc=pc,ins=ins):
                with CpuSession(bytes(pc)+bytes.fromhex(ins),pc,ie_map=(),startup_latches=mode) as c:
                    s=c.snapshot();v=bytearray(s.sfr);v[0x18]=scon;c.restore(replace(s,sfr=bytes(v)))
                    before=c.snapshot();f=c.step();self.assertEqual(f['reason'],'ok' if ok else 'unmodeled-sfr')
                    if not ok:self.assertEqual(c.snapshot(),before)
    def test_profile_identity(self):
        with CpuSession(b'\x00',ie_map=(),startup_latches='w2-copy') as a,CpuSession(b'\x00',ie_map=(),startup_latches='w2-return') as b:
            with self.assertRaises(ValueError):b.restore(a.snapshot())
