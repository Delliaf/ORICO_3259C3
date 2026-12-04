"""Firmware-free negative tests for the qualified native integration path."""
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build as n

class Hex(unittest.TestCase):
    def test_roundtrip(self):
        mem={0:1,0x100:0x80,0xffff:0}
        self.assertEqual(n.parse_ihx(n.encode_ihx(mem)),mem)
    def test_invalid_records(self):
        for text in (":0100000001FF\n:00000001FF\n",":00000001FF\n",
                     ":0100000001FE\n",":0100000001FE\n:0100000001FE\n:00000001FF\n",
                     ":00000001FF\n:0100000001FE\n",":020000040000FA\n:00000001FF\n",
                     ":02FFFF00000000\n:00000001FF\n"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):n.parse_ihx(text)
    def test_merge_overlap(self):
        m={5:1}
        with self.assertRaises(ValueError):n.merge(m,4,b"ab")
        self.assertEqual(m,{5:1})
        with self.assertRaises(ValueError):n.merge(m,0xffff,b"ab")
        n.merge(m,6,b"x");self.assertEqual(m,{5:1,6:120})

class Abi(unittest.TestCase):
    def fixture(self):
        return bytes([0x20,0xe0,n.RET-(n.START+3)])+bytes([0xef])*(n.JOIN-n.START-3)
    def test_bounded_fixture(self):
        r=n.check_instructions(self.fixture())
        self.assertEqual(r["exits"],["A1CD","A1D0"])
        self.assertEqual(r["new_stack_bytes"],0)
    def test_reject_invalid_isa(self):
        for off,value in [(0,0xc0),(1,0x03),(2,0xfd),(2,0xfe),(2,0x7f),(2,0xff),(84,0x02)]:
            v=bytearray(self.fixture());v[off]=value
            with self.subTest(off=off,value=value):
                with self.assertRaises(ValueError):n.check_instructions(v)
        with self.assertRaises(ValueError):n.check_instructions(self.fixture()[:-1])
    def test_reject_no_exit(self):
        with self.assertRaises(ValueError):n.check_instructions(bytes([0xef])*(n.JOIN-n.START))
    def test_map(self):
        t=("REG_BANK_0 00000000 00000008 = 8. bytes\n"
           "DSEG 00000000 00000008 = 8. bytes\n"
           "CSEG 0000A178 00000055 = 85. bytes\n"
           "C: 0000A178 _w08_status_dispatch module\n")
        self.assertEqual(n.check_map(t)["CSEG"],(n.START,85))
        for bad in (t.replace("0000A178","0000A179"),t.replace("00000055","00000056"),
                    t+"XSEG 00000000 00000001 = 1. bytes\n",
                    t+"C: 0000A178 _w08_status_dispatch duplicate\n"):
            with self.assertRaises(ValueError):n.check_map(bad)

if __name__=="__main__":
    unittest.main()
