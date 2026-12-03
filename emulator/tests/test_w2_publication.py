import unittest
from emulator.tools.w2_publication import publication_contract
class PublicationTests(unittest.TestCase):
    def test_exact_power_and_context_copy(self):
        c0=bytearray(128);c1=bytearray(128)
        c0[112:118]=bytes(range(6));c1[112:118]=bytes(range(6,12))
        p=bytearray(88);p[16]=1;p[20:24]=(6000).to_bytes(4,'big')
        f=bytearray(128);f[8:12]=bytes((0,2,1,32))
        c=publication_contract((bytes(c0),bytes(c1)),bytes(p),bytes(f))
        self.assertEqual(len(c),88)
        self.assertEqual([x[-1] for x in c if x[1]=='w' and 0x4c6d<=x[2]<=0x4c71],[1,0,0,23,112])
        self.assertEqual([x[-1] for x in c if x[1]=='w' and x[2]==0x4c77][-1],35)
        self.assertEqual([x[-1] for x in c if x[1]=='w' and 0x4c79<=x[2]<=0x4c86],list(range(6))+[0]+list(range(6,12))+[0])
