#!/usr/bin/env python3
"""Lightweight source-only tests of pinned offline runner; no owner files."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import qualify_local as q


class RunnerTests(unittest.TestCase):
    def test_inventory(self):
        files = q.snapshot(q.ROOT)
        self.assertEqual(len(files), 36)
        self.assertEqual(len(q.CASES), 16)

    def test_changed_source_and_report(self):
        files = q.snapshot(q.ROOT)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, data in files.items():
                (root / name).write_bytes(data)
            for name in ('w1_nested_frames.py', 'w1-nested-frame-results.json'):
                with self.subTest(name=name):
                    (root / name).write_bytes(files[name] + b'\n')
                    with self.assertRaisesRegex(ValueError, 'Git blob mismatch'):
                        q.snapshot(root)
                    (root / name).write_bytes(files[name])
            (root / name).unlink()
            with self.assertRaisesRegex(ValueError, 'missing or nonregular'):
                q.snapshot(root)

    def test_wrong_private_identity(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'not-an-archive'
            p.write_bytes(b'not private data')
            with self.assertRaisesRegex(ValueError, 'private input identity mismatch'):
                q.private_bytes(p, q.ARCHIVE, 'archive')

    def test_private_ci_denied_before_paths(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}):
            with self.assertRaisesRegex(ValueError, 'private replay refused'):
                q.ci_guard()
            p = subprocess.run([sys.executable, '-B', str(q.ROOT/'qualify_local.py'), '--case', 'w1_nested_frames'],
                               capture_output=True, check=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b'private replay refused', p.stderr)
        self.assertNotIn(b'PASS', p.stdout)

    def test_default_and_private_paths(self):
        command = [sys.executable, '-B', str(q.ROOT/'qualify_local.py')]
        p = subprocess.run(command, capture_output=True, check=True)
        self.assertIn(b'PIN_CHECK_ONLY; no replay performed', p.stdout)
        p = subprocess.run(command + ['--archive', 'unused'], capture_output=True, check=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b'private paths require explicit private mode', p.stderr)

    def test_child_rejects_bad_exit_and_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = root / 'fixture.py'
            script.write_text('print("ok")\n')
            q.child(root, script.name, [], b'ok\n', 5)
            with self.assertRaisesRegex(ValueError, 'output mismatch'):
                q.child(root, script.name, [], b'wrong\n', 5)
            script.write_text('raise SystemExit(2)\n')
            with self.assertRaisesRegex(ValueError, 'child failed'):
                q.child(root, script.name, [], b'', 5)

    def test_child_timeout_and_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = root / 'fixture.py'
            script.write_text('import time; time.sleep(3)\n')
            with self.assertRaisesRegex(ValueError, 'timeout'):
                q.child(root, script.name, [], b'', 1)
            script.write_text('import sys; print("private-test", file=sys.stderr)\n')
            with self.assertRaisesRegex(ValueError, 'output mismatch') as e:
                q.child(root, script.name, [], b'', 5)
            self.assertNotIn('private-test', str(e.exception))


if __name__ == '__main__':
    unittest.main()
