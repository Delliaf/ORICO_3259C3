"""Firmware-free checks for the exact report-only F03 candidate."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import exp02
import f03

class F03(unittest.TestCase):
    def test_summary(self):
        f03.summary(dict(f03.COUNTS))
        for key in f03.COUNTS:
            bad=dict(f03.COUNTS);bad[key]=False
            with self.assertRaises(ValueError):f03.summary(bad)
    def test_layout(self):
        f03.check_layout(exp02.multi.select(["event_scan","status_dispatch"]))
        m=exp02.multi.REGISTRY["status_dispatch"]
        for a,b in f03.CONTEXT:
            with self.assertRaises(ValueError):f03.check_layout([replace(m,start=a,end=a+1)])
        with self.assertRaises(ValueError):f03.check_layout([replace(m,protected=((f03.START,f03.END),))])
    def test_bad_baseline(self):
        with self.assertRaises(ValueError):f03.prepare(b"x",[])
    def test_mutations(self):
        self.assertEqual(len({m[1] for m in f03.MUTATIONS}),3)
        self.assertTrue(all(f03.START<=m[1]<f03.END for m in f03.MUTATIONS))
    def test_cli_no_export(self):
        exe=[sys.executable,str(HERE.parent/"nas_build.py")]
        for mode in ("original-reference","nas-native","nas-classic","evaluate-f01"):
            p=subprocess.run(exe+[mode,"missing.zip","--experimental-f03"],capture_output=True,text=True)
            self.assertEqual(p.returncode,2)
            self.assertIn("report-only",p.stderr)
        p=subprocess.run(exe+["evaluate-exp02","missing.zip","--experimental-f03",
            "--emulator-root",".","--recovery-root",".","--recovery-emulator-root",".",
            "--experimental-output-dir","x"],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertIn("report-only",p.stderr)
    def test_bad_edit(self):
        with self.assertRaises(ValueError):f03.validate_edit({"finding":"F03"})

if __name__=="__main__":unittest.main()
