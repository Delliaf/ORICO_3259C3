"""Firmware-free pin/policy checks for the separate E2 experiment."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import e2_eval as e

class E2Policy(unittest.TestCase):
    def test_inventory(self):
        p=(e.HERE/"e2-pins.json").read_bytes()
        self.assertEqual(hashlib.sha256(p).hexdigest(),e.PINS_SHA)
        rows=json.loads(p)["sources"]
        self.assertEqual(len(rows),11)
        self.assertEqual(len({x["path"] for x in rows}),11)
        self.assertTrue(all(x["url"].startswith("https://raw.githubusercontent.com/Delliaf/ORICO_3259C3/") for x in rows))
    def test_distinct_profiles(self):
        self.assertEqual(len({e.R1,e.E1,e.E2}),3)
        self.assertEqual(e.LATCH["fixed_local_good_pairs"],2304)
        self.assertEqual(e.LATCH["prior_error_overrides"],0)
        self.assertEqual(e.FALLBACK["prior_error_overrides"],2304)
    def test_wrong_baseline(self):
        with self.assertRaises(ValueError):e.compose(b"bad",Path("."))
    def test_wrong_pin(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"e2-pins.json").write_text("{}")
            with patch.object(e,"HERE",root),self.assertRaises(ValueError):e.verify_pins(root,root/"out")
    def test_mutation_precondition(self):
        m={"edits":[{"offset":"0xABFF","replacement":"1234"}]}
        with self.assertRaises(ValueError):e.mutant(b"",m,0xabff,"ff","00",True)
    def test_no_export(self):
        with patch("sys.argv",["e2_eval","missing.zip","--deps",".","--stage","local","--output","new.bin"]):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as x:e.main()
        self.assertEqual(x.exception.code,2)

if __name__=="__main__":unittest.main()
