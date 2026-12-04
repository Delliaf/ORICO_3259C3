"""Tests for fail-closed cross-window opt-in and full report wrapper."""
import unittest
from pathlib import Path
import tempfile
import json
from unittest.mock import patch
import cross_policy as p
import cross_complete as c
import cross_current as current
import w1_ucsim
class Completion(unittest.TestCase):
    def test_exact_hash_guard(self):
        with self.assertRaisesRegex(ValueError,"exact image pin"):
            p.check_hashes(b"old",b"new")
        with self.assertRaises(ValueError):p.check(b"old",b"new",{})
    def test_missing_environment(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(OSError):c.environment(Path(d))
    def test_pin(self):
        pins=json.loads((current.HERE/"abi15-240b-pins.json").read_text())
        self.assertEqual(pins["commit"],current.PIN)
        self.assertEqual(len(pins["files"]),current.COUNT)
    def test_sim_extent(self):
        with self.assertRaises(ValueError):w1_ucsim.gate(b"x",b"x")
    def test_summary_rejects_mismatched_hash(self):
        s={"structural":{"output_sha256":"wrong"}}
        with self.assertRaises(ValueError):c.summarize(s,s,s)
    def test_no_export(self):
        with self.assertRaises(SystemExit) as ex:c.main(["missing.zip","--environment-root",".","--output","new.bin"])
        self.assertEqual(ex.exception.code,2)
if __name__=="__main__":unittest.main()
