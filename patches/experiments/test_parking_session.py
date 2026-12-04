"""Firmware-free checks for parking and ABI8 integration."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import exp02 as e
import parking as p
import session_gate as g
import taskfile_guard as tf
from dataclasses import replace
from types import SimpleNamespace
import json

class Parking(unittest.TestCase):
    def test_summary(self):
        self.assertEqual(p.checked_result(SimpleNamespace(returncode=0,stdout=json.dumps(p.EXPECTED))),p.EXPECTED)
        for changes in ({"returncode":1},{"stdout":json.dumps({**p.EXPECTED,"explicit_stop_pairs":0})},
                        {"stdout":json.dumps({**p.EXPECTED,"loss_pairs":True})}):
            args={"returncode":0,"stdout":json.dumps(p.EXPECTED)};args.update(changes)
            with self.assertRaises(ValueError):p.checked_result(SimpleNamespace(**args))
    def test_all_parking_contexts_reserved(self):
        m=e.multi.REGISTRY["status_dispatch"]
        for a,b in p.SPANS:
            with self.subTest(a=a,b=b):
                with self.assertRaises(ValueError):e.check_layout([replace(m,start=a,end=a+1)])
    def test_protect_rejects_bad_size(self):
        with self.assertRaises(ValueError):p.protect(b"a",b"ab")
    def test_protect_rejects_first_span_change(self):
        raw=bytes(0x80000);modified=bytearray(raw)
        modified[0x10000+p.SPANS[0][0]]=1
        with self.assertRaisesRegex(ValueError,"parking dependency modified"):p.protect(raw,modified)
    def test_mutation_targets_unique(self):
        self.assertEqual(len(set(x[1] for x in p.MUTATIONS)),3)

class Session(unittest.TestCase):
    def test_invalid_baseline(self):
        with self.assertRaises(ValueError):g.gate(b"x",b"x",Path("."))
    def test_pin_manifest(self):
        pins=json.loads((HERE/"abi8-pins.json").read_text())
        self.assertEqual(pins["commit"],g.PIN);self.assertEqual(len(pins["files"]),31)
        self.assertTrue(all(k.startswith("emulator/") and len(v)==40 for k,v in pins["files"].items()))
    def test_reject_modified_source(self):
        pins=json.loads((HERE/"abi8-pins.json").read_text())
        with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b:
            root=Path(a)
            for name in pins["files"]:
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text("invalid")
            with self.assertRaisesRegex(ValueError,"unpinned session dependency"):g.verified_sources(root,Path(b))
    def test_abi9_manifest(self):
        pins=g.load_pins(9)
        self.assertEqual(pins["commit"],g.PIN9)
        self.assertIn("emulator/tools/queue_probe.py",pins["files"])
        self.assertEqual(len(pins["files"]),33)
    def test_unknown_abi_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"emulator").mkdir()
            (root/"emulator/runner.py").write_text("unknown")
            with self.assertRaisesRegex(ValueError,"unknown session ABI"):g.select_abi(root)
    def test_taskfile_source_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);src=root/"test.c";src.write_text("invalid")
            with self.assertRaisesRegex(ValueError,"W05 taskfile source mismatch"):
                tf.gate(b"",b"",{},src,root,root)
    def test_taskfile_mutations_unique(self):
        self.assertEqual(len({m[1] for m in tf.MUTATIONS}),4)
        self.assertEqual(sum(v for k,v in tf.EXPECTED.items() if k.endswith("_pairs")),11264)
    def test_cli_other_modes_reject_session_root(self):
        p=subprocess.run([sys.executable,str(HERE.parent/"nas_build.py"),"original-reference",
                          "missing.zip","--session-emulator-root","."],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
if __name__=="__main__":unittest.main()
