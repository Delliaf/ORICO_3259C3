"""Synthetic tests; no original firmware, no device access."""
import sys
import unittest
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from audit import dec, ops
from test_fragments import VM

class DecoderTests(unittest.TestCase):
    def test_instruction_table(self):
        self.assertEqual(len(ops), 256)
    def test_ljmp(self):
        self.assertEqual(dec(bytes.fromhex("02 12 34"), 0), (3, "LJMP 0x1234", 0x1234))
    def test_relative(self):
        self.assertEqual(dec(bytes.fromhex("80 FE"), 0), (2, "SJMP 0x0000", 0))
    def test_mov_direct_order(self):
        self.assertEqual(dec(bytes.fromhex("85 12 34"), 0), (3, "MOV 0x34,0x12", None))
    def test_vm_synthetic(self):
        vm = VM(bytes.fromhex("90 3A 04 74 12 F0 00 00"))
        vm.run(0, 6)
        self.assertEqual(vm.x[0x3A04], 0x12)
    def test_baseline_manifest(self):
        baseline = json.loads((ROOT / "firmware/baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline["size_bytes"], 524288)
        self.assertRegex(baseline["sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse(baseline["release_approved"])
    def test_findings_registry(self):
        for i in range(1, 9):
            fid = f"F{i:02}"
            self.assertTrue((ROOT / "docs/findings" / f"{fid}.md").is_file())
            self.assertIn(f"[{fid}]", (ROOT / "docs/findings/INDEX.md").read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
