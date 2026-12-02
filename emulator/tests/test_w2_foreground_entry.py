import unittest
from emulator.runner import CpuSession
from emulator.tools.w2_foreground_entry import contract,make_bus

def fixture(start,code):
    return bytes(start)+bytes.fromhex(code)

class W2ForegroundEntryTests(unittest.TestCase):
    def test_strict_prefix_and_config_branches(self):
        for args in ((1,()),(False,(0,)),(True,[0]),(True,(True,)),(True,(-1,)),(True,(0,)*5)):
            with self.assertRaises(ValueError):contract(*args)
        for args,terminal in (
                ((False,()),(0xc871,0x7054)),((True,()),(0xc886,0x7059)),
                ((True,(0,)),(0xc88d,0x7058)),((True,(0,0)),(0xd591,0x4ff9)),
                ((True,(0,0,0)),(0xd597,0x705a)),((True,(0,0,1)),(0xd59c,0x705a))):
            self.assertEqual(contract(*args)[2],terminal)
        self.assertEqual(contract(True,(0,0,0,255))[0][-1],(0xd59a,'write',0x705a,251))
        self.assertEqual(contract(True,(0,0,1,0))[0][-1],(0xd59f,'write',0x705a,4))

    def test_readback_requires_actual_write(self):
        b=make_bus(True)
        with CpuSession(fixture(0xc86e,'90 70 54 e0'),0xc86e,bus=b) as c:
            r=b.run(c,2);self.assertEqual(r['stop'],'trap')
        for start,value,ok in ((0xdc76,255,True),(0xdc76,0,False),(0xdc75,255,False)):
            b=make_bus(True)
            with CpuSession(fixture(start,f'90 70 54 74 {value:02x} f0'),start,bus=b) as c:
                self.assertEqual(b.run(c,3)['stop'],'budget' if ok else 'trap')
        b=make_bus(True,(0,0,0,0))
        for a in (0x7054,0x7055,0x7056,0x7059,0x7058,0x4ff9,0x705a):
            with self.assertRaises(ValueError):b.inject(((a,0),))
            with self.assertRaises(ValueError):b.schedule(1,a,0)

    def test_snapshot_identity(self):
        a,b=make_bus(True,(0,0,0,0)),make_bus(True,(0,0,1,0))
        with CpuSession(b'\x00',bus=a) as c,CpuSession(b'\x00',bus=b) as other:
            with self.assertRaises(ValueError):other.restore(c.snapshot())

if __name__=='__main__':unittest.main()
