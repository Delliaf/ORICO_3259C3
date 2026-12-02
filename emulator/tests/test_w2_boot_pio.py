import unittest
from dataclasses import replace
from emulator.hardware.bus import BusFault
from emulator.tools.w2_boot_pio import BootPioBus,SHAPES,FIFO,INDEX,CONTROL,REPLY

class BootPioTests(unittest.TestCase):
    def read_at(self,b,pc,a):
        b._pc=pc
        try:return b.read(a)
        finally:b._pc=None
    def write_at(self,b,pc,a,v):
        b._pc=pc
        try:b.write(a,v)
        finally:b._pc=None
    def test_exact_shapes_and_waits(self):
        b=BootPioBus(0,(1,2),bytes.fromhex('12 34 56 78'))
        self.assertEqual(self.read_at(b,0xdee1,CONTROL),0)
        for i,n in enumerate((1,2)):
            for pc,a,v in SHAPES[i]:self.write_at(b,pc,a,v)
            self.assertEqual([self.read_at(b,0xdee1,CONTROL) for _ in range(n+1)],[1]*n+[0])
        self.assertEqual([self.read_at(b,0xa264+8*i,REPLY+i) for i in range(4)],[0x12,0x34,0x56,0x78])
        self.assertEqual(b.transaction,2)
    def test_no_bypass(self):
        b=BootPioBus(0,(0,0),bytes(4))
        for pc,a,v in ((0xd84f,FIFO,4),(0xd959,CONTROL,1)):
            with self.assertRaises(BusFault):self.write_at(b,pc,a,v)
        self.read_at(b,0xdee1,CONTROL)
        for pc,a,v in ((0xd84e,FIFO,4),(0xd84f,FIFO,5),(0xd959,CONTROL,1),(0xa257,INDEX,0)):
            with self.assertRaises(BusFault):self.write_at(b,pc,a,v)
        with self.assertRaises(BusFault):self.read_at(b,0xa264,REPLY)
        with self.assertRaises(BusFault):self.read_at(b,0xdee1,CONTROL)
        for a in (FIFO,INDEX,CONTROL,REPLY):
            with self.assertRaises(ValueError):b.inject(((a,0),))
            with self.assertRaises(ValueError):b.schedule(1,a,0)
        self.assertEqual(b.position,0)
    def test_snapshot_and_permanent_wait(self):
        b=BootPioBus(0,(None,0),None)
        self.read_at(b,0xdee1,CONTROL)
        for pc,a,v in SHAPES[0]:self.write_at(b,pc,a,v)
        s=b.snapshot()
        for _ in range(8):self.assertEqual(self.read_at(b,0xdee1,CONTROL),1)
        end=b.snapshot();b.restore(s)
        for _ in range(8):self.assertEqual(self.read_at(b,0xdee1,CONTROL),1)
        self.assertEqual(b.snapshot(),end)
        for bad in (replace(s,position=99),replace(s,transaction=3),replace(s,reply_position=1)):
            with self.assertRaises(ValueError):b.restore(bad)
        with self.assertRaises(ValueError):BootPioBus(0,(0,0),None).restore(s)
    def test_missing_and_invalid_observations(self):
        for args in ((True,),(-1,),(0,(True,0)),(0,(0,)),(0,(0,0),b'x')):
            with self.assertRaises(ValueError):BootPioBus(*args)
        b=BootPioBus()
        with self.assertRaises(BusFault):self.read_at(b,0xdee1,CONTROL)
        b=BootPioBus(255)
        self.assertEqual(self.read_at(b,0xdee1,CONTROL),255)
        self.assertEqual(b.transaction,-1)

if __name__=='__main__':unittest.main()
