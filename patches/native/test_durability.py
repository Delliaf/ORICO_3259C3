"""Firmware-free gate contracts and checked-Classic routing."""
from pathlib import Path
import subprocess
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import durability as d
import checked_classic

class Gate(unittest.TestCase):
    def test_exact_summary(self):
        d.check_summary({**d.COUNTS,"full_state_bus_match":True})
    def test_summary_rejects_missing_or_wrong(self):
        good={**d.COUNTS,"full_state_bus_match":True}
        for key in good:
            with self.subTest(key=key):
                bad=dict(good);del bad[key]
                with self.assertRaises(ValueError):d.check_summary(bad)
                bad=dict(good);bad[key]=False
                with self.assertRaises(ValueError):d.check_summary(bad)
    def test_bool_is_not_count(self):
        with self.assertRaises(ValueError):
            d.check_summary({**d.COUNTS,"cases":True,"full_state_bus_match":True})
    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):d.gate(b"x",b"x",Path("."))
    def test_wrong_mode(self):
        with self.assertRaises(ValueError):
            checked_classic.build(b"x",{"mode":"original-reference"},Path("."))
    def test_original_mode_rejects_emulator(self):
        p=subprocess.run([sys.executable,str(HERE.parent/"nas_build.py"),"original-reference",
                          "missing.zip","--emulator-root","."],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
    def test_unique_mutation_controls(self):
        self.assertEqual(len({m[1] for m in d.MUTATIONS}),len(d.MUTATIONS))
        self.assertTrue(all(m[2]!=m[3] for m in d.MUTATIONS))
if __name__=="__main__":
    unittest.main()
