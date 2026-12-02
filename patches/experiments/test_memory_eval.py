"""Firmware-free checks for separate blocked helper experiment."""
import unittest
from pathlib import Path
import tempfile
import memory_eval as m
class Helpers(unittest.TestCase):
    def test_registry(self):
        self.assertEqual(len(m.REGISTRY),4)
        self.assertEqual(sum(r[2] for r in m.REGISTRY),116)
        self.assertTrue(all(r[3]!=r[4] for r in m.REGISTRY))
        self.assertTrue(set(m.PREVIOUS).isdisjoint(r[0] for r in m.REGISTRY))
        self.assertTrue(all(r[0] not in m.exp02.multi.REGISTRY for r in m.REGISTRY))
    def test_bad_baseline(self):
        with self.assertRaises(ValueError):m.evaluate(b"x",Path("."),Path("."))
    def test_mutations(self):
        self.assertEqual({i for _,i,*_ in m.MUTANTS},set(range(4)))
        self.assertTrue(all(0<=off<m.REGISTRY[i][2] and a!=b for _,i,off,a,b in m.MUTANTS))
    def test_no_export(self):
        with self.assertRaises(SystemExit) as e:
            m.main(["missing.zip","--abi15-root",".","--recovery-root",".","--output","new.bin"])
        self.assertEqual(e.exception.code,2)
if __name__=="__main__":unittest.main()
