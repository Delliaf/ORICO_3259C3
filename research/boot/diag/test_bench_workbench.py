import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import orico_diagnostics as workbench

HERE = Path(__file__).parent
REPORTS = [HERE / name for name in ('USB_BENCH_RAM_SELECTED.json',
                                    'USB_BENCH_EXTENDED_SELECTED.json',
                                    'USB_BENCH_MMIO_021.json')]


class WorkbenchBenchTests(unittest.TestCase):
    def test_selected_reports(self):
        results = [workbench.analyze('bench', p)['analysis'] for p in REPORTS]
        self.assertEqual([x['scsi_good_reported'] for x in results], [285, 577, 589])
        self.assertEqual([x['flash_report'] for x in results],
                         ['not_reported', 'known_invalid_trial', 'reported_baseline_match'])
        self.assertEqual([x['fields']['W2_XDATA:4C6D'] for x in results], ['0100001770'] * 3)
        self.assertEqual(results[2]['fields']['MMIO:7CFF'], '17')
        self.assertNotIn('W2_XDATA:34F8', results[2]['fields'])
        self.assertNotIn('W2_XDATA:D000', results[2]['fields'])

    def test_compare_reports(self):
        result = workbench.analyze('bench', REPORTS[1], catalog=REPORTS[2])
        rows = {r['field']: r for r in result['analysis']['differences']}
        self.assertEqual(rows['W2_XDATA:4C6D']['state'], 'equal')
        self.assertEqual(rows['W2_XDATA:342C']['state'], 'missing')
        self.assertIsNone(rows['MMIO:7058']['before'])
        self.assertFalse(result['analysis']['same_device_established'])
        self.assertEqual(result['live_transport'], 'blocked')

    def test_file_boundaries_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / 'a.bin'
            b = Path(tmp) / 'b.bin'
            a.write_bytes(bytes(524288))
            b.write_bytes(bytes(524288))
            with self.assertRaises(ValueError):
                workbench.analyze('flash', a)
            with self.assertRaises(ValueError):
                workbench.analyze('bench', REPORTS[0], spans=REPORTS[1])
            with patch.object(sys, 'argv', ['orico_diagnostics.py', 'flash', str(a), '--second', str(b)]):
                output = io.StringIO()
                with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as ex:
                    workbench.main()
                self.assertEqual(ex.exception.code, 1)
                self.assertTrue(json.loads(output.getvalue())['analysis']['images_equal'])
                self.assertFalse(json.loads(output.getvalue())['analysis']['baseline_match'])
            b.write_bytes(b'\x00')
            with self.assertRaises(ValueError):
                workbench.analyze('flash', a, catalog=b)
            b.write_bytes(bytes(524289))
            with self.assertRaises(ValueError):
                workbench.analyze('flash', a, catalog=b)
            dest = Path(tmp) / 'report.json'
            with patch.object(sys, 'argv', ['orico_diagnostics.py', 'bench', str(REPORTS[1]),
                                           '--second', str(REPORTS[2]), '--output', str(dest)]):
                workbench.main()
                self.assertEqual(json.loads(dest.read_text())['analysis']['second']['trial'], '0.2.1')
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ex:
                    workbench.main()
                self.assertEqual(ex.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
