#!/usr/bin/env python3
"""Independent value/range oracle for CODE reads in the existing W1 nested replay.
Original data stays local; emit only aggregate evidence, not addresses or bytes.
"""
import argparse
from collections import Counter, defaultdict
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
PINS = {
    'w1_callback_interleave.py': '2be9f9f827c812e7a9206da44eadbd7b9482ad72',
    'w1_ring_continuous.py': '1ece250bee7c4631508b1736b32433b0a29a6fcd',
    'w1_nested_frames.py': '907ce4d127452d59ca2379597df49328c30e0fdd',
    'w1_nested_replay.py': '4ab9edf23f8ff56008cc366a3154fef4fbeaac20',
    'w1-nested-replay-results.json': '72609afacb0745b2d618cd5c4441134a4ed1435d',
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin_files():
    for name, pin in PINS.items():
        data = (ROOT / name).read_bytes()
        need(hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest() == pin,
             'dependency identity mismatch: ' + name)


def movc_address(op, pc, dp, acc):
    need(op in (0x83, 0x93), 'not MOVC')
    need(0 <= pc <= 65535 and 0 <= dp <= 65535 and 0 <= acc <= 255, 'invalid input state')
    return ((pc + 1 if op == 0x83 else dp) + acc) % 65536


def check_value(code, address, status, value):
    if address < len(code):
        need(status == 0 and value == code[address], 'in-view CODE value mismatch')
        return True
    need(status == -4, 'out-of-view CODE did not fail closed')
    return False


def selftest():
    code = bytes(range(16))
    need(movc_address(0x83, 0xffff, 0x1234, 3) == 3, 'PC wrap')
    need(movc_address(0x93, 0x1234, 0xfffe, 3) == 1, 'DPTR wrap')
    need(check_value(code, 15, 0, 15), 'last in view')
    need(not check_value(code, 16, -4, 0), 'first outside')
    for args in ((code, 15, 0, 14), (code, 15, -4, 15), (code, 16, 0, 0), (code, 16, -6, 0)):
        try:
            check_value(*args)
        except ValueError:
            pass
        else:
            raise ValueError('negative control accepted')
    print('W1_NESTED_CODE_READ_SELFTEST_PASS 8 checks')


def audit(archive, backup):
    need(os.environ.get('GITHUB_ACTIONS', '').lower() != 'true', 'private replay refused on GitHub Actions')
    pin_files()
    from w1_callback_interleave import KINDS
    from w1_ring_continuous import CPU, compile_lift, load_private
    from w1_nested_replay import replay
    codes, sources = load_private(archive, backup)
    expected = json.loads((ROOT / 'w1-nested-replay-results.json').read_text())['views']
    out = []
    with tempfile.TemporaryDirectory() as td, zipfile.ZipFile(archive) as z:
        step = compile_lift(sources, Path(td))
        for bank, code in enumerate(codes):
            decoded = z.read(f'local_only/decoded_bank{bank}.bin')
            need(decoded[:-4] == code, 'decoded view mismatch')
            rows = {}
            kind_by_byte = []
            for row in map(json.loads, z.read(f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').splitlines()):
                b = bytes.fromhex(row['bytes'])
                pc = len(kind_by_byte)
                need(row['offset'] == pc and decoded[pc:pc+len(b)] == b, 'classification mismatch')
                kind_by_byte.extend([row['kind']] * len(b))
                if row['kind'] in KINDS:
                    rows[pc] = row
            need(len(kind_by_byte) == len(decoded), 'classification extent')
            counts = Counter()
            by_kind = Counter()
            distinct = defaultdict(set)
            executed = set()
            read_targets = set()
            read_sites = set()
            fault_sites = set()

            def observed(ptr, b):
                cpu = C.cast(ptr, C.POINTER(CPU)).contents
                pc = cpu.pc
                op = code[pc]
                addr = None
                if op in (0x83, 0x93):
                    addr = movc_address(op, pc, cpu.get(0x82) | (cpu.get(0x83) << 8), cpu.get(0xe0))
                    counts['attempted'] += 1
                    counts['PC_relative' if op == 0x83 else 'DPTR_relative'] += 1
                status = step(ptr, b)
                if status == 0:
                    executed.update(range(pc, pc + len(bytes.fromhex(rows[pc]['bytes']))))
                if addr is not None:
                    if check_value(code, addr, status, cpu.get(0xe0)):
                        counts['in_view'] += 1
                        kind = kind_by_byte[addr]
                        by_kind[kind] += 1
                        distinct[kind].add(addr)
                        read_targets.add(addr)
                        read_sites.add(pc)
                    else:
                        counts['out_of_view'] += 1
                        counts['checksum_tail' if addr < len(decoded) else 'beyond_decoded_extent'] += 1
                        fault_sites.add(pc)
                return status

            actual = replay(code, rows, observed, bank)
            need(json.dumps(actual, sort_keys=True) == json.dumps(expected[bank], sort_keys=True), 'historical nested report mismatch')
            need(counts['attempted'] == counts['in_view'] + counts['out_of_view'], 'read accounting')
            need(counts['out_of_view'] == actual['counts'].get('fault_cases', 0), 'fault accounting')
            need(counts['in_view'] == sum(by_kind.values()), 'classification accounting')
            out.append({'bank': bank, 'counts': dict(sorted(counts.items())),
                        'read_events_by_class': dict(sorted(by_kind.items())),
                        'distinct_bytes_by_class': {k: len(v) for k, v in sorted(distinct.items())},
                        'distinct_successful_sites': len(read_sites), 'distinct_fault_sites': len(fault_sites),
                        'distinct_successful_targets': len(read_targets),
                        'also_executed_bytes': len(read_targets & executed),
                        'nested_trace_sha256': actual['trace_sha256']})
    return {'views': out, 'scope': 'same archived C lift and nested replay, independent arithmetic/value/classification oracle for observed CODE reads only; no all-path or physical mapping proof'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--selftest', action='store_true')
    p.add_argument('archive', type=Path, nargs='?')
    p.add_argument('backup', type=Path, nargs='?')
    a = p.parse_args()
    if a.selftest:
        selftest()
    else:
        need(a.archive is not None and a.backup is not None, 'private archives required')
        print(json.dumps(audit(a.archive, a.backup), sort_keys=True))
