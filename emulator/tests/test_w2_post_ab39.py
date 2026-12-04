import unittest
from emulator.hardware.bus import BusFault
from emulator.tools.w2_post_ab39 import PostTransferBus,post_contract,NEW

class PostTransferTests(unittest.TestCase):
    def test_exact_selector_contract(self):
        for x in range(256):
            c=post_contract(x,255)
            self.assertIn((0xb950 if x==2 else 0xb95d,'w',0x70fd,15),c)
            self.assertIn((0xb963,'w',0x7cf5,0x79 if x==2 else 0x49),c)
            self.assertIn((0xb972,'w',0x70f5,127),c)
        self.assertEqual(len(post_contract(None,None)),4)
        self.assertEqual(len(post_contract(2,None)),9)
        self.assertEqual(len(post_contract(0,0)),13)

    def test_observations_and_early_access(self):
        for args in ((None,0),(True,None),(2,-1),(256,None)):
            with self.assertRaises(ValueError):PostTransferBus(*args)
        b=PostTransferBus(2,255)
        for a in NEW:
            with self.assertRaises(BusFault):b.read(a)
            with self.assertRaises(BusFault):b.write(a,0)
            with self.assertRaises(ValueError):b.inject(((a,0),))
            with self.assertRaises(ValueError):b.schedule(1,a,0)
        s=b.snapshot();b.restore(s);self.assertEqual(b.snapshot(),s)

if __name__=='__main__':unittest.main()
