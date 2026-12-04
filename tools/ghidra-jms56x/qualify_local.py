#!/usr/bin/env python3
"""Pinned, opt-in W07 offline regression runner; never a hardware/release gate."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
ARCHIVE = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
BACKUP = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
# Exact Git blob identities at 386c1eb; historical evidence, not release approval.
CASES = (
    ('w1_callback_interleave','w1-callback-interleave-results.json','2be9f9f827c812e7a9206da44eadbd7b9482ad72','41a48b34a3484e9665f5b9292945d11157cd43fd'),
    ('w1_callback_guards','w1-callback-guards-results.json','7e6f24b0fbce73e8c787656c0a064b3794ede16e','51e85b787bb94d5c149bed6d81a6ac9b0a66c1f9'),
    ('w1_scheduler_frame','w1-scheduler-frame-results.json','91773200a16fd4e78fcff1c5c6dd7fe7c1e0d1b9','d1ba80a12e3bb0ce92964797ad2ae2a6c400e4af'),
    ('w1_nested_frames','w1-nested-frame-results.json','907ce4d127452d59ca2379597df49328c30e0fdd','ef8e22262c06984eda97685d7ee9dbd095f3b988'),
    ('w1_inline_dispatch','w1-inline-dispatch-results.json','b852c84378e332c138ab3ec7f2a9db804e6962d1','078de9bfc8b78a2ff8592273a59c7f9fadc15f97'),
    ('w1_ring_continuous','w1-ring-continuous-results.json','1ece250bee7c4631508b1736b32433b0a29a6fcd','e616a918c47b27f51058196c89fca03ba9333b62'),
    ('w1_nested_replay','w1-nested-replay-results.json','4ab9edf23f8ff56008cc366a3154fef4fbeaac20','72609afacb0745b2d618cd5c4441134a4ed1435d'),
    ('w2_computed_replay','w2-computed-replay-results.json','70a675c8e4620349c260af7c0d5970e21e6e17bd','21f059d8d111617c80d5cc570ac9982e8991cae4'),
    ('w2_callback_prefixes','w2-callback-prefixes-results.json','f07e900fe6be062a5433a358b233aaf11bf35403','4f6428e361495b38ddfee80a147f40039618cc5d'),
    ('w2_cpu_ownership','w2-cpu-ownership-results.json','8d1f94ba56991a536e84c165196e6534a414c7a5','ec6381945e453035cc3ecac13201411dfb873cf4'),
    ('w2_irq_frames','w2-irq-frame-results.json','7e1bb585dd43391b6bef894eb18bc1b23d96115b','e4dae7c169d4ce28c865ae479f5ad6bbafe2756c'),
    ('w2_irq_events','w2-irq-events-results.json','4ddda77d8f56c51280356d1e2a8d4dac17e0a9f0','d2c3753fd503fe81fa48b9793630711a4e04b335'),
    ('w2_copy_irq_boundary','w2-copy-irq-boundary-results.json','db734743e78ca6970d3a86897d32113ef9c8f7f2','51ff023c0acbec32284f058be30057984d94386b'),
    ('w2_irq_cfg','w2-irq-cfg-results.json','707355176616d4908dd73953cf595a9026f12f92','e56785bf58bad122138bd5a882bf21457f706ac5'),
    ('w2_uart_contract','w2-uart-contract-results.json','43623bb410f39238b3ece50c506928a228cdc687','606db8dfeffffdd05d576e78d0b8e623dc59e197'),
    ('w2_uart_irq','w2-uart-irq-results.json','88038c557173a8a78a8d502d693dcfb7265556b8','d098c137a1c6ce35bf70024eebe639ce32cbe10a'),
)
EXTRA = {
    'W2EvidenceAnnotate.java':'02983ceb3a9c9f6361b7313e4ad3e6f0d87b034b',
    'test_w2_annotation_model.py':'1b617595b34ae3863dadd9566b20b5ea210cc02c',
    'verify_w2_evidence_comments.py':'5b3fc8a808756332bc13ae031c0cdbc17c2b6526',
    'w2-evidence-comments.tsv':'37790d4a505f33e36a88eafa42c16276b1a866da',
}
PLAN = '75474b29eadc969e1524060d53506a8272c7e6a263a3367a134974c5bf839437'
SYNTHETIC = (
    ('w1_callback_interleave.py', ['--selftest'], b'CALLBACK_INTERLEAVE_SELFTEST_PASS 11 checks\n'),
    ('w1_nested_frames.py', ['--selftest'], b'NESTED_FRAME_SELFTEST_PASS 9 checks\n'),
    ('test_w2_annotation_model.py', [], b'W2_ANNOTATION_TEST_DOUBLE_PASS cases=21\nmode=synthetic-code-gate-only; test double only; actual Ghidra NOT RUN\n'),
)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def blob(data):
    return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()


def verify(data, expected, label):
    need(blob(data) == expected, 'Git blob mismatch: ' + label)
    return data


def snapshot(root):
    pins = dict(EXTRA)
    for case, report, source_pin, report_pin in CASES:
        pins[case + '.py'] = source_pin
        pins[report] = report_pin
    need(len(pins) == 36, 'pin inventory')
    out = {}
    for name, pin in sorted(pins.items()):
        path = root / name
        need(path.is_file() and not path.is_symlink(), 'missing or nonregular pinned file: ' + name)
        out[name] = verify(path.read_bytes(), pin, name)
    return out


def private_bytes(path, expected, label):
    need(path is not None, 'missing ' + label)
    path = path.resolve(strict=True)
    need(path.is_file(), 'nonregular ' + label)
    data = path.read_bytes()
    need(hashlib.sha256(data).hexdigest() == expected, 'private input identity mismatch: ' + label)
    return data


def ci_guard():
    # Deliberately refuse explicit private mode on GitHub Actions even if the files exist.
    need(os.environ.get('GITHUB_ACTIONS', '').lower() != 'true', 'private replay refused on GitHub Actions')


def child(root, script, args, expected, timeout):
    # Execute only a registered local script in the verified snapshot. Do not echo
    # child output, which could contain private paths or diagnostics on failure.
    try:
        p = subprocess.run([sys.executable, '-I', '-B', '-c',
                            'import runpy,sys;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[2:];runpy.run_path(sys.argv[0],run_name="__main__")',
                            str(root), str(root / script), *args], cwd=root,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ValueError('timeout: ' + script) from None
    need(p.returncode == 0, 'child failed: ' + script)
    need(p.stdout == expected and not p.stderr, 'output mismatch: ' + script)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--synthetic', action='store_true', help='three source-only test groups, JDK21+')
    group.add_argument('--case', choices=[r[0] for r in CASES], help='one private original regression')
    group.add_argument('--annotations', action='store_true', help='private annotation anchor verifier')
    p.add_argument('--archive', type=Path)
    p.add_argument('--backup', type=Path)
    p.add_argument('--timeout', type=int, default=120, help='per child seconds (1..600)')
    a = p.parse_args()
    need(1 <= a.timeout <= 600, 'timeout outside 1..600 seconds')
    private = bool(a.case or a.annotations)
    if private:
        ci_guard()
        archive = private_bytes(a.archive, ARCHIVE, 'Phase16 archive')
        backup = private_bytes(a.backup, BACKUP, 'backup ZIP')
    else:
        need(a.archive is None and a.backup is None, 'private paths require explicit private mode')
    files = snapshot(ROOT)
    print('W07_PIN_CHECK_PASS files=36 registered_original_cases=16', flush=True)
    if not (private or a.synthetic):
        print('PIN_CHECK_ONLY; no replay performed')
        return
    with tempfile.TemporaryDirectory(prefix='w07-qualify-') as td:
        root = Path(td)
        for name, data in files.items():
            (root / name).write_bytes(data)
        if a.synthetic:
            for script, args, expected in SYNTHETIC:
                child(root, script, args, expected, a.timeout)
                print('SYNTHETIC_PASS ' + script, flush=True)
        else:
            # Same verified bytes used by child, no re-opening unverified caller paths.
            (root / 'private-phase16.zip').write_bytes(archive)
            (root / 'private-backup.zip').write_bytes(backup)
            args = [str(root / 'private-phase16.zip'), str(root / 'private-backup.zip')]
            if a.annotations:
                expected = f'W2_EVIDENCE_PLAN_PASS 23 anchors; 4 negative controls; SHA256 {PLAN}\n'.encode()
                child(root, 'verify_w2_evidence_comments.py', args + [str(root / 'w2-evidence-comments.tsv')], expected, a.timeout)
                print('PRIVATE_ANCHORS_PASS 23; Ghidra import NOT RUN')
            else:
                _, report, _, _ = next(r for r in CASES if r[0] == a.case)
                child(root, a.case + '.py', args, files[report], a.timeout)
                print('PRIVATE_EXACT_REPORT_PASS ' + a.case)
    print('Scope: selected offline check only; no physical, release or Ghidra qualification.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as exc:
        # OSError messages may include owner paths. Keep only the exception type.
        print('W07_REFUSED ' + (str(exc) if isinstance(exc, ValueError) else type(exc).__name__), file=sys.stderr)
        sys.exit(1)
