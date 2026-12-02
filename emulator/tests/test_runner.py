import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from emulator.memory.spi import parse, sha
from emulator.runner import CpuSession, probe, main
from emulator.tools.build import BUILD, LIBNAME
from emulator.tests.test_spi import synthetic

@unittest.skipUnless((BUILD/LIBNAME).is_file(), 'native library not built; run python -m emulator.tools.build --test')
class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = synthetic()
        cls.image = parse(cls.raw, sha(cls.raw))

    def test_all_four_code_views(self):
        for bank in (0, 1):
            for window in (1, 2):
                with self.subTest(bank=bank, window=window):
                    result = probe(self.image, bank, window, budget=3, trace=True)
                    self.assertEqual(result['registers']['a'], bank + 2*(window-1))
                    self.assertEqual(result['pc'], 2)
                    self.assertEqual(result['coverage'], [0, 2])
                    self.assertEqual(result['stop'], 'budget')
                    self.assertEqual(result, probe(self.image, bank, window, budget=3, trace=True))

    def test_breakpoint_and_closed_handle(self):
        with CpuSession(bytes([0x74, 0x21, 0x00])) as cpu:
            r = cpu.run(10, [2])
            self.assertEqual((r['stop'], r['steps'], r['pc']), ('breakpoint', 1, 2))
            self.assertEqual(cpu.state()['sfr'][0x60], 0x21)
        with self.assertRaises(RuntimeError):
            cpu.step()

    def test_unknown_sfr_and_movx(self):
        for code, reason, address, write in ((bytes([0x75, 0x86, 1]), 'unmodeled-sfr', 0x86, True),
                                              (bytes([0xe0]), 'unmodeled-xdata', 0, False)):
            with CpuSession(code) as cpu:
                before = cpu.state()
                r = cpu.run(3, trace=True)
                self.assertEqual(r['stop'], 'trap')
                self.assertEqual(r['steps'], 0)
                self.assertEqual((r['last']['reason'], r['last']['address'], r['last']['write']), (reason, address, write))
                self.assertEqual(cpu.state(), before)

    def test_code_limit_and_cli(self):
        result = probe(self.image, 0, 1, budget=2, code_limit=1)
        self.assertEqual(result['last']['reason'], 'unmapped-code')
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'synthetic.bin'
            path.write_bytes(self.raw)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                rc = main([str(path), '--expected-sha256', sha(self.raw), '--bank', '1', '--window', '2', '--steps', '2'])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(output.getvalue())['registers']['a'], 3)
            self.assertEqual(path.read_bytes(), self.raw)
