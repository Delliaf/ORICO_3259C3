import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.tools.w2_startup import W2Observations,W2StartupBus

def fixture(start,hex_code):
    data=bytes.fromhex(hex_code)
    return bytes(start)+data

class W2StartupTests(unittest.TestCase):
    def test_exact_write_and_replay(self):
        b=W2StartupBus()
        code=fixture(0xc013,'90 00 00 e4 f0')
        with CpuSession(code,0xc013,bus=b) as c:
            initial=c.snapshot()
            self.assertEqual(b.run(c,3)['stop'],'budget')
            self.assertEqual(c.pc,0xc018)
            self.assertEqual(b.trace,[(2,'write',0,0,'ok')])
            after=c.snapshot()
            c.restore(initial)
            b.run(c,3)
            self.assertEqual(c.snapshot(),after)

    def test_wrong_site_value_and_bare_cpu_are_denied(self):
        for start,hex_code,budget,wrapper in (
            (0,'90 00 00 e4 f0',3,True),
            (0xc012,'90 00 00 74 01 f0',3,True),
            (0xc013,'90 00 00 e4 f0',3,False),
            (0xc013,'90 00 02 e4 f0',3,True),
        ):
            with self.subTest(start=start,code=hex_code,wrapper=wrapper):
                b=W2StartupBus()
                with CpuSession(fixture(start,hex_code),start,bus=b) as c:
                    r=b.run(c,budget) if wrapper else c.run(budget)
                    self.assertEqual(r['last']['reason'],'unmodeled-xdata')
                    self.assertEqual(b.tick,2)
                    self.assertEqual(b.values[0],0)
                    self.assertNotEqual(b.trace[-1][-1],'ok')

    def test_read_requires_site_and_prior_write(self):
        b=W2StartupBus()
        code=fixture(0xd8de,'90 00 72 74 46 f0 e0')
        with CpuSession(code,0xd8de,bus=b) as c:
            r=b.run(c,4)
            self.assertEqual(r['stop'],'budget')
            self.assertEqual(c.state()['sfr'][0x60],0x46)
        for start in (0x1234,0xd8e1):
            b=W2StartupBus()
            with CpuSession(fixture(start,'90 00 72 e0'),start,bus=b) as c:
                r=b.run(c,2)
                self.assertEqual(r['last']['reason'],'unmodeled-xdata')
                self.assertEqual(b.values[0x72],0)

    def test_observations_and_identity(self):
        for obs in (W2Observations(),W2Observations(0x80),W2Observations(0x80,2)):
            b=W2StartupBus(obs)
            self.assertEqual(0x17 in b.rules,obs.x0017 is not None)
            self.assertEqual(0x5056 in b.rules,obs.x5056 is not None)
        for args in ((True,),(-1,),(256,),(None,0)):
            with self.assertRaises(ValueError):W2Observations(*args)
        a=W2StartupBus(W2Observations(0))
        b=W2StartupBus(W2Observations(1))
        with CpuSession(b'\x00',bus=a) as c, CpuSession(b'\x00',bus=b) as other:
            with self.assertRaises(ValueError):other.restore(c.snapshot())
        for address in (0,0x72,0x17):
            with self.assertRaises(ValueError):a.inject(((address,1),))
            with self.assertRaises(ValueError):a.schedule(1,address,1)
        self.assertNotIn(0x5023,b.rules)
        state=a.snapshot()
        with self.assertRaises(ValueError):
            a.restore(replace(state,serial=1,pending=((1,0,0x17,1),)))
        self.assertEqual(a.snapshot(),state)

if __name__=='__main__':unittest.main()
