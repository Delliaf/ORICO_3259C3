import unittest
from emulator.tools.w2_fifth_config import accumulators,consumer_contract,fifth_contract,observation,SIZE

class FifthConfigTests(unittest.TestCase):
    def test_accumulators(self):
        self.assertEqual(accumulators(bytes((1,2,3))),(10,6))
        self.assertEqual(accumulators(bytes((255,2))),(0,1))
        self.assertEqual(accumulators(b''),(0,0))
    def test_checksum_rejection(self):
        data=bytearray(SIZE)
        data[0]=0x57
        data[8:96]=bytes(range(88))
        data[4:6]=bytes(accumulators(data[8:96]))
        c=consumer_contract(bytes(data))
        self.assertEqual(len(c),109)
        self.assertEqual(sum(t[1]=='w' for t in c),9)
        for i,n in ((4,89),(5,90)):
            bad=bytearray(data);bad[i]^=1
            c=consumer_contract(bytes(bad))
            self.assertEqual(len(c),n)
            self.assertFalse(any(t[1]=='w' for t in c))
    def test_transfer_contract(self):
        c=fifth_contract((0,0),None)
        self.assertEqual(len(c),36)
        self.assertIn((0xd68e,'w',0x347f,0x60),c)
        self.assertIn((0xd841,'w',0x3481,128),c)
        for busy in ((None,0),(0,None)):
            self.assertEqual(fifth_contract(busy,None)[-1][1],'wait')
        with self.assertRaises(ValueError):observation(bytes(SIZE),'exact')
