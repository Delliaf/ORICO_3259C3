"""Firmware-free EXP02 and W03 guard contracts."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import exp02 as e
import trim_guard as t

class Trim(unittest.TestCase):
    def test_exact_summary(self):
        t.check_summary({**t.COUNTS,"full_state_bus_match":True})
    def test_wrong_or_missing(self):
        good={**t.COUNTS,"full_state_bus_match":True}
        for key in good:
            for replacement in (None,False):
                bad=dict(good)
                if replacement is None:del bad[key]
                else:bad[key]=replacement
                with self.subTest(key=key,replacement=replacement):
                    with self.assertRaises(ValueError):t.check_summary(bad)
    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):t.gate(b"x",b"x",Path("."))

class Profile(unittest.TestCase):
    def test_registry(self):
        e.check_layout(e.multi.select(["event_scan","status_dispatch"]))
    def test_overlapping_context(self):
        m=e.multi.REGISTRY["status_dispatch"]
        for a,b in e.PROTECTED:
            with self.subTest(a=a,b=b):
                with self.assertRaises(ValueError):e.check_layout([replace(m,start=a,end=a+1)])
    def test_protected_native_dependency(self):
        m=e.multi.REGISTRY["status_dispatch"]
        with self.assertRaises(ValueError):
            e.check_layout([replace(m,protected=((0x6a99,0x6a9c),))])
    def test_changed_dependency(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"classic-exp02.json").write_text("{}")
            with self.assertRaisesRegex(ValueError,"unpinned W05 dependency"):
                e.verify_files(root,{"classic-exp02.json":e.W05_FILES["classic-exp02.json"]})
    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):e.evaluate(b"x",Path("."),Path("."),Path("."))
    def test_cli_guards(self):
        prefix=[sys.executable,str(HERE.parent/"nas_build.py"),"evaluate-exp02","missing.zip"]
        deps=["--emulator-root",".","--recovery-root",".","--recovery-emulator-root","."]
        for args in ([],deps+["--manifest","x"],deps+["--experimental-output-dir","x"]):
            p=subprocess.run(prefix+args,capture_output=True,text=True)
            self.assertEqual(p.returncode,2)
            self.assertIn("report-only",p.stderr)
    def test_other_modes_reject_recovery_roots(self):
        p=subprocess.run([sys.executable,str(HERE.parent/"nas_build.py"),"original-reference",
                          "missing.zip","--recovery-root","."],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
if __name__=="__main__":
    unittest.main()
