import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.service_queue import ring,mutate

def fixture():
    pool=(0x1000,0x1010,0x1020)
    bus=Bus([Region(a,a+5,'fixture') for a in pool])
    bus.inject(tuple((pool[0]+2+i,v) for i,v in enumerate(bytes.fromhex('10 00 10 00'))))
    c=CpuSession(b'\x00',bus=bus)
    s=c.snapshot();ram=bytearray(s.iram);ram[0x2c:0x2e]=bytes.fromhex('10 00')
    c.restore(replace(s,iram=bytes(ram)))
    return c,pool

class QueueTests(unittest.TestCase):
    def test_strict_context_and_snapshot(self):
        for addr in (0x96,0x9a,0x9b):
            code=bytes((0xe5,addr,0xf5,addr))
            with CpuSession(code) as c:
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            with CpuSession(code,ie_map=(),service_queue=True) as c:
                s=c.snapshot();regs=bytearray(s.sfr);regs[addr-128]=0x57
                c.restore(replace(s,sfr=bytes(regs)))
                self.assertEqual(c.step()['reason'],'ok')
                self.assertEqual(c.state()['sfr'][0x60],0x57)
                s=c.snapshot();self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
                with CpuSession(code,ie_map=()) as other:
                    with self.assertRaises(ValueError):other.restore(s)
        for kwargs in ({'service_queue':True},{'service_queue':1},{'service_queue':True,'ie_map':(),'profile':'dual-dptr-experimental'}):
            with self.assertRaises(ValueError):CpuSession(b'\x00',**kwargs)
    def test_busy_latches(self):
        with CpuSession(bytes.fromhex('75 c4 01 75 c5 02 e5 c4 e5 c5'),ie_map=(),service_queue=True) as c:
            for _ in range(4):self.assertEqual(c.step()['reason'],'ok')
            self.assertEqual(c.state()['sfr'][0x44:0x46],bytes((1,2)))
            self.assertEqual(c.state()['sfr'][0x60],2)
    def test_queue_validation_and_guard_no_mutation(self):
        c,pool=fixture()
        with c:
            self.assertEqual(ring(c,pool),(pool[0],))
            before=c.snapshot()
            for node,insert in ((pool[0],True),(pool[0],False),(pool[1],False),(0x9999,True),(pool[1],1)):
                with self.assertRaises(ValueError):mutate(c,pool,node,insert)
                self.assertEqual(c.snapshot(),before)
            for badpool in ((),(pool[0],pool[0]+1),(pool[1],pool[2]),(0xffff,)):
                with self.assertRaises(ValueError):ring(c,badpool)
                self.assertEqual(c.snapshot(),before)
            # Next link enters a foreign/self-loop not containing cursor.
            c.bus.inject(((pool[0]+5,0x10),(pool[1]+4,0x10),(pool[1]+5,0x10)))
            before=c.snapshot()
            with self.assertRaises(ValueError):ring(c,pool)
            self.assertEqual(c.snapshot(),before)
            # Nonreciprocal previous link.
            c.bus.inject(((pool[0]+5,0),(pool[0]+3,0x10)))
            before=c.snapshot()
            with self.assertRaises(ValueError):ring(c,pool)
            self.assertEqual(c.snapshot(),before)
