"""Firmware-free registry and scan guard regressions."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import multi
import event_scan as scan

class Registry(unittest.TestCase):
    def test_select_independent(self):
        for name in multi.REGISTRY:
            self.assertEqual([x.name for x in multi.select([name])],[name])
        self.assertEqual(multi.select(["event_scan","status_dispatch"]),
                         multi.select(["status_dispatch","event_scan"]))
    def test_reject_unknown_and_duplicate(self):
        for names in ([],["always_on"],["flush_fua"],["event_scan","event_scan"],["../bad"],[1]):
            with self.subTest(names=names):
                with self.assertRaises(ValueError):multi.select(names)
    def test_range_overlap(self):
        a,b=multi.select(["status_dispatch","event_scan"])
        for bad in (replace(b,start=a.start+1,end=a.end),
                    replace(b,start=-1),
                    replace(b,end=multi.base.LIMIT+1),
                    replace(b,start=b.end),
                    replace(b,start=a.end,end=a.end+1),
                    replace(b,start=0xccac,end=0xccad)):
            with self.subTest(start=bad.start,end=bad.end):
                with self.assertRaises(ValueError):multi.validate_layout([a,bad])
    def test_touching_valid(self):
        a,b=multi.select(["status_dispatch","event_scan"])
        a=replace(a,protected=())
        self.assertEqual(len(multi.validate_layout([a,replace(b,start=a.end,end=a.end+1)])),2)
    def test_all_unqualified_features_excluded(self):
        self.assertFalse(set(multi.BLOCKED)&set(multi.REGISTRY))

class Scan(unittest.TestCase):
    def test_bad_isa(self):
        # A harmless synthetic 39-byte graph isn't accepted without five returns.
        for value in (0x00,0x12,0xf0,0xc0,0x22,0x90,0xe5,0xa3,0x60):
            with self.subTest(opcode=value):
                with self.assertRaises(ValueError):scan.check_instructions(bytes([value])*39)
    def test_truncated(self):
        for size in (0,38,40):
            with self.assertRaises(ValueError):scan.check_instructions(bytes(size))

if __name__=="__main__":
    unittest.main()
