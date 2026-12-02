"""Firmware-free checks for separate W1 bank0 experiment."""
import unittest
from pathlib import Path
import tempfile
import w1_eval as w
class W1Experiment(unittest.TestCase):
    def test_exact_extents(self):
        self.assertEqual(len(w.REGISTRY),3)
        self.assertEqual(sum(m[2] for m in w.REGISTRY),69)
        for name,start,size,caller,old,new in w.REGISTRY:
            self.assertLess(start+size,0xae00-4)
            self.assertLess(caller,0xae00-4)
            self.assertNotEqual(old,new)
            self.assertEqual(len(old),64)
            self.assertEqual(len(new),64)
    def test_nonoverlap(self):
        spans=[set(range(m[1],m[1]+m[2])) for m in w.REGISTRY]
        self.assertEqual(len(set.union(*spans)),69)
    def test_baseline_guard(self):
        with self.assertRaises(ValueError):w.evaluate(b"x",Path("."),Path("missing"))
    def test_no_export(self):
        with self.assertRaises(SystemExit) as e:
            w.main(["missing.zip","--abi15-root",".","--caller-source","missing","--output","new.bin"])
        self.assertEqual(e.exception.code,2)
if __name__=="__main__":unittest.main()
