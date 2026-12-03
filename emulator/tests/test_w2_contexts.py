import unittest
from emulator.tools.w2_contexts import context_contract,observations
class ContextTests(unittest.TestCase):
    def test_separate_addresses_and_missing(self):
        for i in (0,1):
            c=context_contract(i,None,(0,0))
            self.assertIn((0xcc87,'w',0x347f,0x10+0x20*i),c)
            self.assertIn((0x5eb0,'w',0x4c13+i,0),c)
            self.assertEqual(c[-1],(0xc233,'r',0x3460,10))
            self.assertEqual(context_contract(i,None,(None,0))[-1][1],'wait')
    def test_exact_context_destinations(self):
        d=bytearray(128);d[0]=0x49;d[7]=108
        for i in (0,1):
            c=context_contract(i,bytes(d),(0,0))
            self.assertEqual(len(c),426)
            self.assertIn((0x5f3e,'w',0x4c13+i,1),c)
            self.assertEqual([x[2] for x in c if x[0]==0xab15],list(range(0x4cfe+120*i,0x4d06+120*i)))
        with self.assertRaises(ValueError):observations(bytes(524288))
