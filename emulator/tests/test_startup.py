import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.tools.startup import BootObservations

class StartupProfileTests(unittest.TestCase):
    def test_scoped_startup_registers(self):
        for mode,pc,ins,address,value in (
            ('w1b0',0xa7dd,'75 8d ec',0x8d,0xec),
            ('w1b1',0x26a0,'75 8d ec',0x8d,0xec),
            ('w1b0',0x6c74,'75 a6 b4',0xa6,0xb4),
            ('w2',0xa968,'75 e8 02',0xe8,2),
        ):
            code=bytearray(pc+3);code[pc:]=bytes.fromhex(ins)
            with CpuSession(bytes(code),pc,ie_map=()) as c:
                before=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr');self.assertEqual(c.snapshot(),before)
            with CpuSession(bytes(code),pc,ie_map=(),startup_latches=mode) as c:
                self.assertEqual(c.step()['reason'],'ok')
                self.assertEqual(c.state()['sfr'][address-128],value)
                saved=c.snapshot()
                with CpuSession(bytes(code),pc,ie_map=()) as other:
                    with self.assertRaises(ValueError):other.restore(saved)
            with CpuSession(bytes.fromhex(ins),ie_map=(),startup_latches=mode) as c:
                before=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr');self.assertEqual(c.snapshot(),before)
    def test_uart_bit_poll_is_not_general_sfr_read(self):
        for bit,expected in ((0x99,'ok'),(0x98,'unmodeled-sfr')):
            code=bytearray(0x9d03);code[0x9d00:]=bytes((0x30,bit,0xfd))
            with CpuSession(bytes(code),0x9d00,ie_map=(),startup_latches='w1b0') as c:
                before=c.snapshot();self.assertEqual(c.step()['reason'],expected)
                if expected!='ok':self.assertEqual(c.snapshot(),before)
    def test_explicit_profile_validation(self):
        for kwargs in ({'startup_latches':'w2'}, {'startup_latches':'all','ie_map':()}, {'startup_latches':'w2','ie_map':(),'profile':'dual-dptr-experimental'}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kwargs)
        for kwargs in ({'uart_ticks':0},{'uart_ticks':True},{'mode':256},{'config':'auto'}):
            with self.assertRaises(ValueError):BootObservations(**kwargs)
