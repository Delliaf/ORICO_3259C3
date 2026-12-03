"""Transfer policy tests, not target compiler or full-image tests."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import ci_compile as c


class Transfer(unittest.TestCase):
    def setUp(self):
        self.codes = [bytes([i]) * spec[4] for i, spec in enumerate(c.MODULES)]
        self.specs = tuple((*spec[:-1], c.sha(code)) for spec, code in zip(c.MODULES, self.codes))
        self.patcher = patch.object(c, "MODULES", self.specs)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.bundle = {**c.metadata(), "modules": [c.module_row(spec, code) for spec, code in zip(self.specs, self.codes)]}

    def test_roundtrip(self):
        self.assertEqual(list(c.verify_bundle(self.bundle).values()), self.codes)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bundle.json"
            path.write_text(json.dumps(self.bundle))
            self.assertEqual(c.verify_bundle(c.read_bundle(path)), c.verify_bundle(self.bundle))

    def test_mutations(self):
        mutations = (
            lambda b: b["modules"][0].update(code_hex="ff" * self.specs[0][4]),
            lambda b: b["modules"][0].update(banks=[False, 1]),
            lambda b: b["modules"][4].update(banks=[0, 1]),
            lambda b: b["modules"].reverse(),
            lambda b: b.update(release_approved=True),
            lambda b: b["modules"][0].update(start=True),
            lambda b: b.update(source_commit="0" * 40),
            lambda b: b["modules"].pop(),
            lambda b: b["modules"][0].update(link_flags=[]),
        )
        for i, mutate in enumerate(mutations):
            with self.subTest(i=i):
                bad = copy.deepcopy(self.bundle)
                mutate(bad)
                with self.assertRaises(ValueError):
                    c.verify_bundle(bad)

    def test_duplicate_and_oversize(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bundle.json"
            for data in (b'{"schema":1,"schema":1}', b" " * 65537):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    c.read_bundle(path)

    def test_source_pins(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / "source.c"
            path.write_bytes(b"synthetic")
            with patch.object(c, "SOURCES", {"source.c": c.blob(b"synthetic")}):
                c.verify_sources(root)
                path.write_bytes(b"altered")
                with self.assertRaises(ValueError):
                    c.verify_sources(root)


class ExistingW1(unittest.TestCase):
    def test_previous_compiled_hashes(self):
        # Independently encoded, previously verified W08.20 bodies; not a new compile.
        bodies = ("74ab90e792f0a374f1f022", "743290f69df074fa90f69ff074aa90e7c2f0a3748df022",
                  "7fd97ee78f2d8e2cee90e7ddf0a3eff0ee90e7dbf0a3eff074ad90e7d9f0a374a0f022")
        for spec, encoded in zip(c.MODULES[4:], bodies):
            self.assertEqual(c.module_row(spec, bytes.fromhex(encoded))["profile"], "report-only")


if __name__ == "__main__":
    unittest.main()
