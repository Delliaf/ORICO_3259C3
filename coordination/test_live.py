"""Synthetic tests for the live index, no network."""
import unittest
from live import render

class LiveTests(unittest.TestCase):
    def test_pins_and_live(self):
        manifest = {"workstreams":[{"pr":1,"commit":"a"*40},{"pr":2,"commit":"b"*40},{"pr":3,"commit":"c"*40}]}
        prs = [{"number":1,"head":{"sha":"a"*40}},{"number":2,"head":{"sha":"d"*40}},{"number":4,"head":{"sha":"e"*40},"title":"UNTRUSTED_CONTENT"}]
        report = render(manifest, prs)
        for word in ("at pin","advanced; review new evidence","not open; inspect PR","new; review before adding"):
            self.assertIn(word, report)
        self.assertNotIn("UNTRUSTED_CONTENT",report)
    def test_invalid_sha(self):
        with self.assertRaises(ValueError):
            render({"workstreams":[]},[{"number":1,"head":{"sha":"malicious"}}])
    def test_duplicate(self):
        row={"number":1,"head":{"sha":"a"*40}}
        with self.assertRaises(ValueError):
            render({"workstreams":[]},[row,row])
if __name__=="__main__":
    unittest.main()
