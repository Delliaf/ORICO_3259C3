import unittest
from emulator.tools.w2_third_config import feed,consumer_contract,third_contract,observation,SIZE

class ThirdConfigTests(unittest.TestCase):
    def test_feed_exact_order(self):
        data=bytes(range(88));events=feed(data,12,3)
        self.assertEqual(events,[(0xc22c,'w',0x70ad,208),
            (0xc233,'r',0x3460,3),(0x59fe,'r',0x360c,12),(0xc24c,'w',0x70ac,12),
            (0xc233,'r',0x3460,3),(0x59fe,'r',0x360d,13),(0xc24c,'w',0x70ac,13),
            (0xc233,'r',0x3460,3),(0x59fe,'r',0x360e,14),(0xc24c,'w',0x70ac,14),
            (0xc233,'r',0x3460,3)])

    def test_missing_data_and_wait(self):
        for busy in ((None,0),(0,None)):
            events=third_contract(busy,bytes(SIZE),True)
            self.assertEqual(events[-1],(0xdee1,'wait',0x714c,1))
            self.assertNotIn('ready',[t[1] for t in events])
            self.assertNotIn(0x70ad,[t[2] for t in events])
        c=third_contract((0,0),None,True)
        self.assertEqual(c[-2:],((0xc22c,'w',0x70ad,208),(0xc233,'r',0x3460,10)))
        self.assertNotIn(0x3600,[t[2] for t in c])
        self.assertEqual(len(consumer_contract(bytes(SIZE),False)),2)

    def test_bounded_consumer_fixture(self):
        data=bytearray(SIZE);data[0]=0x49;data[7]=73
        data[64:84]=b'A'*13+b' '*7
        c=consumer_contract(bytes(data),True)
        self.assertEqual(len(c),443)
        self.assertEqual(sum(t[0]==0xab11 for t in c),73)
        self.assertEqual(sum(t[0]==0xc24c for t in c),83)
        self.assertEqual([t for t in c if t[2]==0x34f5 and t[1]=='w'],[(0x7209,'w',0x34f5,20),(0x89d5,'w',0x34f5,13)])
        data[83]=0x41
        with self.assertRaises(ValueError):consumer_contract(bytes(data),True)
        with self.assertRaises(ValueError):observation(bytes(524288))

if __name__=='__main__':unittest.main()
