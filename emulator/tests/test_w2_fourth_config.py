import unittest
from emulator.tools.w2_fourth_config import consumer_contract,fourth_contract,observation
from emulator.tools.w2_third_config import SIZE

class FourthConfigTests(unittest.TestCase):
    def test_exact_address_shape(self):
        c=fourth_contract((0,0),None,False)
        self.assertEqual(c[:3],((0xd676,'w',0x3480,4),(0xd67c,'w',0x347f,0x50),(0xd681,'w',0x347e,0)))
        self.assertIn((0xcb3c,'r',0x347f,0x50),c)
        self.assertIn((0xcb40,'w',0x7140,0x50),c)
        self.assertNotIn((0xcb40,'w',0x7140,0x40),c)
        self.assertEqual(len(c),37)
        for busy in ((None,0),(0,None)):
            c=fourth_contract(busy,bytes(SIZE),True)
            self.assertEqual(c[-1],(0xdee1,'wait',0x714c,1))
            self.assertNotIn('ready',[t[1] for t in c])

    def test_conditional_power_fields(self):
        data=bytearray(SIZE);data[0]=0x49;data[7]=12;data[16]=1
        data[20:24]=(6000).to_bytes(4,'big')
        c=consumer_contract(bytes(data),True)
        self.assertEqual(len(c),90)
        self.assertEqual(sum(t[0]==0xc24c for t in c),22)
        self.assertIn((0x6bc5,'w',0x4e06,1),c)
        self.assertEqual([t[-1] for t in c if t[1]=='w' and 0x4e0a<=t[2]<=0x4e0d],[0,0,23,112])
        data[20:24]=(599).to_bytes(4,'big')
        with self.assertRaises(ValueError):consumer_contract(bytes(data),True)
        with self.assertRaises(ValueError):observation(bytes(524288))

    def test_missing_data_fail_closed(self):
        c=fourth_contract((0,0),None,True)
        self.assertEqual(c[-2:],((0xc22c,'w',0x70ad,208),(0xc233,'r',0x3460,10)))
        self.assertNotIn(0x3600,[t[2] for t in c])
        self.assertEqual(consumer_contract(bytes(SIZE),False),((0x6b49,'w',0x3460,10),))

if __name__=='__main__':unittest.main()
