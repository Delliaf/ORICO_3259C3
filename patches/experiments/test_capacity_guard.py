"""Firmware-free checks for the bounded capacity-provenance gate."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import exp02
import capacity_guard as c

class Capacity(unittest.TestCase):
    def test_summary(self):
        c.summary(dict(c.COUNTS))
        for key in c.COUNTS:
            bad=dict(c.COUNTS);bad[key]=False
            with self.subTest(key=key):
                with self.assertRaises(ValueError):c.summary(bad)
    def test_counterexamples_not_hidden(self):
        self.assertEqual(c.COUNTS["out_of_capacity_accepted_pairs"],2048)
        self.assertEqual(c.COUNTS["out_of_capacity_accepted_pairs"]+
                         c.COUNTS["within_capacity_accepted_pairs"],c.COUNTS["unmap_capacity_boundary_pairs"])
    def test_layout(self):
        c.check_layout(exp02.multi.select(["event_scan","status_dispatch"]))
        m=exp02.multi.REGISTRY["status_dispatch"]
        for a,b in c.SPANS:
            with self.subTest(a=a,b=b):
                with self.assertRaises(ValueError):c.check_layout([replace(m,start=a,end=a+1)])
    def test_bad_baseline(self):
        with self.assertRaises(ValueError):c.gate(b"x",b"x",{},Path("."),Path("."))
    def test_mutations(self):
        self.assertEqual(len({m[1] for m in c.MUTATIONS}),4)
        self.assertTrue(all(any(a<=m[1]<b for a,b in c.SPANS) for m in c.MUTATIONS))

if __name__=="__main__":unittest.main()
