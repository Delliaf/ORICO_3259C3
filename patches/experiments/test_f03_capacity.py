"""Firmware-free checks for the report-only F03 end candidate."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import exp02
import f03_capacity as e

class F03Capacity(unittest.TestCase):
    def test_summary(self):
        for expected in (e.COUNTS,e.CONTINUATION):
            e.summary(dict(expected),expected)
            for key in expected:
                bad=dict(expected);bad[key]=False
                with self.assertRaises(ValueError):e.summary(bad,expected)
    def test_layout(self):
        e.check_layout(exp02.multi.select(["event_scan","status_dispatch"]))
        m=exp02.multi.REGISTRY["status_dispatch"]
        with self.assertRaises(ValueError):
            e.check_layout([replace(m,protected=((e.START,e.END),))])
    def test_bad_edit(self):
        with self.assertRaises(ValueError):e.validate_edit({"finding":"F03"})
    def test_bad_baseline(self):
        with self.assertRaises(ValueError):e.prepare(b"x",[])
    def test_mutations(self):
        self.assertEqual(len({m[1] for m in e.MUTATIONS}),7)
        self.assertTrue(all(e.START<=m[1]<e.END for m in e.MUTATIONS))
    def test_cli_no_export(self):
        exe=[sys.executable,str(HERE.parent/"nas_build.py")]
        for mode in ("original-reference","nas-native","nas-classic","evaluate-f01"):
            p=subprocess.run(exe+[mode,"missing.zip","--experimental-f03-capacity"],capture_output=True,text=True)
            self.assertEqual(p.returncode,2)
            self.assertIn("report-only",p.stderr)
        p=subprocess.run(exe+["evaluate-exp02","missing.zip","--experimental-f03-capacity",
            "--emulator-root",".","--recovery-root",".","--recovery-emulator-root",".","--session-emulator-root",".",
            "--experimental-output-dir","x"],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertIn("report-only",p.stderr)

if __name__=="__main__":unittest.main()
