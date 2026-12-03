#!/usr/bin/env python3
"""Synthetic only; no original input required."""
import json
from pathlib import Path
import tempfile
import unittest

from verify_saved_exports import audit_view, digest, PIN_FILES


class SavedExportsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "export/c").mkdir(parents=True)
        code = b"\x22\x22"
        self.write("code.bin", code)
        self.write("plan.tsv", f"H\tw1b0\t2\t{digest(code)}\tsynthetic\nI\t0\t1\tcandidate-code\nI\t1\t1\tcandidate-code\nF\t0\t0\n")
        self.write("raw-edges.tsv", "")
        self.write("export/raw-edges.tsv", "")
        self.write("export/pcode.tsv", "I\t0\t1\tcandidate-code\nI\t1\t1\tcandidate-code\n")
        self.write("export/functions.tsv", "entry\tinstructions\tstatus\tc_chars\tdiagnostic\n0\t1\tcompleted\t4\t\n")
        self.write("ghidra.log", "synthetic\n")
        self.write("refused.json", '{"0001":"no-ret"}')
        self.write("export/c/0000.c", "abc\n")
        self.expected = {pin: digest((self.root / name).read_bytes()) for name, pin in PIN_FILES.items()}
        self.expected.update(classified_instructions=2, refused_entries={"no-ret": 1},
                             c_candidates=1, candidate_entries=2, c_completed=1,
                             c_failed=0, c_bytes=4, c_candidate_unique_instructions=1,
                             c_candidate_memberships=1)

    def write(self, name, data):
        (self.root / name).write_bytes(data.encode() if isinstance(data, str) else data)

    def audit(self, compare=None):
        return audit_view(self.root, "w1b0", self.expected, compare)

    def test_exact_and_recompare(self):
        r = self.audit()
        self.assertEqual(r["refused_candidates"], 1)
        self.assertEqual(r["outside_ordinary_regions"], 1)
        self.assertEqual(self.audit(r["c_inventory_digest_v1"])["c_inventory_comparison"], "matched")

    def test_changed_code(self):
        self.write("code.bin", b"\x00\x22")
        with self.assertRaisesRegex(ValueError, "CODE identity"):
            self.audit()

    def test_changed_pinned_artifact(self):
        self.write("ghidra.log", "changed\n")
        with self.assertRaisesRegex(ValueError, "historical digest mismatch"):
            self.audit()

    def test_refusal_overlap(self):
        self.write("refused.json", '{"0000":"no-ret"}')
        with self.assertRaisesRegex(ValueError, "refusal partition"):
            self.audit()

    def test_refusal_duplicate_key(self):
        self.write("refused.json", '{"0001":"no-ret","0001":"no-ret"}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.audit()

    def test_refusal_wrong_reason(self):
        self.write("refused.json", '{"0001":"other"}')
        with self.assertRaisesRegex(ValueError, "refusal reason totals"):
            self.audit()

    def test_missing_c(self):
        (self.root / "export/c/0000.c").unlink()
        with self.assertRaisesRegex(ValueError, "missing regular file"):
            self.audit()

    def test_extra_c(self):
        self.write("export/c/0001.c", "extra")
        with self.assertRaisesRegex(ValueError, "C directory inventory"):
            self.audit()

    def test_same_size_c_change(self):
        old = self.audit()["c_inventory_digest_v1"]
        self.write("export/c/0000.c", "xyz\n")
        with self.assertRaisesRegex(ValueError, "C inventory digest"):
            self.audit(old)

    def test_symlink(self):
        path = self.root / "export/c/0000.c"
        path.unlink()
        self.write("other.c", "abc\n")
        path.symlink_to(self.root / "other.c")
        with self.assertRaisesRegex(ValueError, "symlink refused"):
            self.audit()

    def test_invalid_membership_even_if_repinned(self):
        plan = (self.root / "plan.tsv").read_text().replace("F\t0\t0", "F\t0\t0,4")
        self.write("plan.tsv", plan)
        self.expected["plan_sha256"] = digest(plan.encode())
        with self.assertRaisesRegex(ValueError, "unclassified function member"):
            self.audit()


if __name__ == "__main__":
    unittest.main()
