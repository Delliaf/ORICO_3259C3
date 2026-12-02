"""Report-only identity experiment guards (no firmware needed)."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import identity

class Layout(unittest.TestCase):
    def test_existing_registry(self):
        identity.check_layout(identity.multi.select(["event_scan","status_dispatch"]))
    def test_context_overlap(self):
        a=identity.multi.REGISTRY["status_dispatch"]
        for span in ((0x20a0,0x20a2),(0x20ad,0x20ae),(0x20f9,0x20fb)):
            with self.subTest(span=span):
                with self.assertRaises(ValueError):
                    identity.check_layout([replace(a,start=span[0],end=span[1])])
        with self.assertRaises(ValueError):
            identity.check_layout([replace(a,protected=((0x20ad,0x20af),))])
    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):
            identity.evaluate(b"invalid",Path("."))
    def test_only_exact_candidate(self):
        self.assertEqual(identity.EDITS,((0x20ad,b"\x60",b"\x80"),(0x20b8,b"\x40",b"\x43")))
    def test_cli_no_output(self):
        p=subprocess.run([sys.executable,str(HERE.parent/"nas_build.py"),"evaluate-f01","missing.zip",
                          "--emulator-root",".","--experimental-output-dir","forbidden"],
                         capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertIn("report-only",p.stderr)
    def test_cli_no_manifest(self):
        p=subprocess.run([sys.executable,str(HERE.parent/"nas_build.py"),"evaluate-f01","missing.zip",
                          "--emulator-root",".","--manifest","unknown.json"],
                         capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertIn("report-only",p.stderr)
if __name__=="__main__":
    unittest.main()
