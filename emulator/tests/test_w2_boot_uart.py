import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.tools.w2_boot_pio import BootPioBus
from emulator.tools.w2_boot_uart import UartBoot

def fixture(start,hex_code):
    return bytes(start)+bytes.fromhex(hex_code)

def seed(c,status=0x52):
    s=c.snapshot();v=bytearray(s.sfr);v[0x18]=status
    c.restore(replace(s,sfr=bytes(v)))

class W2BootUartTests(unittest.TestCase):
    def test_native_scope(self):
        for mode,pc,ins,status,ok in (
            ('w2',0xdcd9,'e5 98',0x52,False),
            ('w2-uart',0xdcd9,'e5 98',0x52,True),
            ('w2-uart',0xdcd8,'e5 98',0x52,False),
            ('w2-uart',0xdcde,'53 98 fd',0x52,True),
            ('w2-uart',0xdcde,'53 98 ff',0x52,False),
            ('w2-uart',0xdce1,'8f 99',0x50,True),
            ('w2-uart',0xdce1,'8f 99',0x52,False),
            ('w2-uart',0xdce0,'8f 99',0x50,False),
            ('w2-uart',0xdce1,'75 99 41',0x50,False),
        ):
            with self.subTest(mode=mode,pc=pc,ins=ins):
                with CpuSession(fixture(pc,ins),pc,ie_map=(),startup_latches=mode) as c:
                    seed(c,status);s=c.snapshot();r=c.step()
                    self.assertEqual(r['reason'],'ok' if ok else 'unmodeled-sfr')
                    if not ok:self.assertEqual(c.snapshot(),s)

    def test_tx_and_completion(self):
        data=bytearray(0xdce4)
        data[0x1000:0x100a]=bytes.fromhex('7f 55 12 dc d9 12 dc d9 80 fe')
        data[0xdcd9:0xdce4]=bytes.fromhex('e5 98 30 e1 fb 53 98 fd 8f 99 22')
        for ticks in (None,1,16):
            b=BootPioBus()
            with CpuSession(bytes(data),0x1000,bus=b,ie_map=(),startup_latches='w2-uart') as c:
                seed(c);u=UartBoot(c,b,ticks);before=u.snapshot()
                r=u.run(128);self.assertEqual(r['stop'],'budget')
                tx=[e for e in u.events if e[0]=='tx'];complete=[e for e in u.events if e[0]=='complete']
                self.assertEqual(len(tx),1 if ticks is None else 2)
                self.assertEqual(len(complete),0 if ticks is None else 2)
                self.assertEqual(c.state()['sfr'][0x19],0x55)
                if ticks is not None:
                    self.assertEqual([x[1]-y[1] for x,y in zip(complete,tx)],[ticks,ticks])
                end=u.snapshot();u.restore(before);u.run(128);self.assertEqual(u.snapshot(),end)
                with self.assertRaises(ValueError):u.restore(replace(end,completion_ticks=0))

    def test_profile_identity(self):
        code=b'\x00'
        with CpuSession(code,ie_map=(),startup_latches='w2') as a,CpuSession(code,ie_map=(),startup_latches='w2-uart') as b:
            with self.assertRaises(ValueError):b.restore(a.snapshot())
        for ticks in (True,0,1001):
            b=BootPioBus()
            with CpuSession(code,bus=b,ie_map=(),startup_latches='w2-uart') as c:
                with self.assertRaises(ValueError):UartBoot(c,b,ticks)

if __name__=='__main__':unittest.main()
