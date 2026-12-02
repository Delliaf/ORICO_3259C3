import unittest
from emulator.runner import CpuSession
from emulator.tools.w2_c09b import contract,make_bus

def fixture(start,code):
    return bytes(start)+bytes.fromhex(code)

class W2C09BTests(unittest.TestCase):
    def test_explicit_profiles(self):
        for args in ((True,),(-1,),(256,),(None,0),(0,True)):
            with self.assertRaises(ValueError):contract(*args)
        for args,terminal in (((None,None),(0xaf3c,0x7019)),((0,None),(0xde04,0x7c20)),((0,0),(0xc871,0x7054)),((0,1),None)):
            self.assertEqual(contract(*args)[2],terminal)
        self.assertNotIn(0x7019,make_bus().rules)
        self.assertNotIn(0x7c20,make_bus(0).rules)
        for args in ((0,0),(0,1)):
            b=make_bus(*args)
            for a in (0x7019,0x7c20,0x7026,0x5051):
                with self.assertRaises(ValueError):b.inject(((a,0),))
                with self.assertRaises(ValueError):b.schedule(1,a,0)

    def test_guard_and_legacy_site(self):
        for start,value,ok in ((0xd9e4,0x80,True),(0xd9e4,0,False),(0xd9e3,0x80,False)):
            b=make_bus()
            with CpuSession(fixture(start,f'90 70 26 74 {value:02x} f0'),start,bus=b) as c:
                r=b.run(c,3)
                self.assertEqual(r['stop'],'budget' if ok else 'trap')
        for start in (0xbab8,0xd7e9):
            b=make_bus()
            with CpuSession(fixture(start,'90 50 51 74 80 f0'),start,bus=b) as c:
                self.assertEqual(b.run(c,3)['stop'],'budget')

    def test_poll_stays_pending_and_snapshot_identity(self):
        a,b=make_bus(0,1),make_bus(0,0)
        code=fixture(0xde01,'90 7c 20 e0 70 fa')
        with CpuSession(code,0xde01,bus=a) as c,CpuSession(code,0xde01,bus=b) as other:
            start=c.snapshot()
            self.assertEqual(a.run(c,12)['stop'],'budget')
            self.assertEqual(c.pc,0xde01)
            self.assertEqual(len(a.trace),4)
            self.assertTrue(all(t[1:]==('read',0x7c20,1,'ok') for t in a.trace))
            with self.assertRaises(ValueError):other.restore(start)
            end=c.snapshot();c.restore(start);a.run(c,12)
            self.assertEqual(c.snapshot(),end)

if __name__=='__main__':unittest.main()
