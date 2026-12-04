"""Source identity and staging tests; no original input or target execution."""
import shutil
import tempfile
from pathlib import Path
import unittest
import historical_snapshot as s

class HistoricalSnapshot(unittest.TestCase):
    def test_exact_capture_and_isolation(self):
        files=s.capture()
        self.assertEqual(len(files),86)
        self.assertEqual(sum(map(len,files.values())),489712)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            snap=s.stage(root/'snapshot',files)
            self.assertEqual(s.verify(snap,files),s.summary())
            argv=['python','-B',str(s.ROOT/s.ENTRY_POINTS[1]),'fixture']
            self.assertEqual(s.command_path(argv,snap)[2],str(snap/s.ENTRY_POINTS[1]))
            self.assertEqual(argv[2],str(s.ROOT/s.ENTRY_POINTS[1]))
            with self.assertRaisesRegex(ValueError,'entry point'):
                s.command_path(['python','-B','other.py','fixture'],snap)
            with self.assertRaises(ValueError):s.stage(snap,files)
            lock=snap/s.REL;lock.write_bytes((s.ROOT/s.REL).read_bytes())
            with self.assertRaisesRegex(ValueError,'inventory changed'):s.verify(snap,files)
            self.assertEqual(s.capture(snap),files)
            original=files[s.ENTRY_POINTS[1]];target=snap/s.ENTRY_POINTS[1]
            target.write_bytes(original+b'\n')
            with self.assertRaises(ValueError):s.capture(snap)
            target.write_bytes(original)
            target.unlink()
            with self.assertRaises(ValueError):s.capture(snap)
            target.write_bytes(original)
            lock.write_bytes(lock.read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError,'lock mismatch'):s.capture(snap)
            lock.unlink()
            self.assertEqual(s.verify(snap,files),s.summary())
            target.unlink()
            try:target.symlink_to(s.ROOT/s.ENTRY_POINTS[1])
            except OSError:pass # May be unavailable on Windows.
            else:
                with self.assertRaisesRegex(ValueError,'redirected'):s.verify(snap,files)
                target.unlink()
            target.write_bytes(original)
            target.write_bytes(bytes([original[0]^1])+original[1:])
            with self.assertRaisesRegex(ValueError,'readback mismatch'):s.verify(snap,files)
            target.write_bytes(original)
            self.assertEqual(s.verify(snap,files),s.summary())
if __name__=='__main__':unittest.main()
