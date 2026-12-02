"""Firmware-free checks for mode separation and output guards."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import qualify as q
import restore_env as restore
import latest_gate as latest
class Qualification(unittest.TestCase):
    def test_registered_four(self):
        self.assertEqual(set(q.MODULES),set(q.exp02.multi.REGISTRY))
        self.assertEqual(len(q.exp02.multi.select(q.MODULES)),4)
    def test_native_blocked(self):
        with self.assertRaises(SystemExit) as ex:q.main(["nas-native","missing.zip"])
        self.assertEqual(ex.exception.code,2)
    def test_missing_roots(self):
        with self.assertRaises(SystemExit):q.main(["nas-hybrid","missing.zip"])
    def test_reference_no_modules(self):
        with self.assertRaises(SystemExit):q.main(["original-reference","missing.zip","--module","status_dispatch"])
    def test_latest_pin(self):
        manifest=json.loads((latest.HERE/"abi14-pins.json").read_text())
        self.assertEqual(manifest["commit"],latest.PIN);self.assertEqual(len(manifest["files"]),latest.COUNT)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"input";dest=Path(d)/"output";root.mkdir();dest.mkdir()
            for path in manifest["files"]:
                p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text("invalid")
            with self.assertRaisesRegex(ValueError,"latest emulator mismatch"):latest.verify_sources(root,dest)
    def test_restore_lock(self):
        lock=json.loads(restore.LOCK.read_text())
        self.assertEqual(len(restore.validate_lock(lock)["sources"]),91)
        lock["sources"][0]["path"]="../escape"
        with self.assertRaises(ValueError):restore.validate_lock(lock)
    def test_environment_missing(self):
        with self.assertRaises(SystemExit):q.main(["nas-hybrid","missing.zip","--environment-root","missing-env"])
    def test_gate_no_claim(self):
        s=q.gate_status(False,{"crc_after":{"outer":[1]*10,"inner":[1,2]},"configuration_preserved":True},{},{})
        self.assertEqual(s["G2"]["state"],"partial")
        self.assertEqual(s["G6"]["state"],"blocked")
    def test_output_atomic_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"new"
            with self.assertRaises(TypeError):q.write_outputs(target,{"nas-classic":(b"x",{},object())},{})
            self.assertFalse(target.exists())
            q.write_outputs(target,{"nas-classic":(b"x",{},{"test":True})},{"release_approved":False})
            self.assertEqual((target/"nas-classic/EXPERIMENTAL_NOT_APPROVED.bin").read_bytes(),b"x")
            with self.assertRaises(ValueError):q.write_outputs(target,{},{})
if __name__=="__main__":unittest.main()
