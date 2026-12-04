"""Offline witness: verify the exact baseline and selected MOVX read sites."""
import argparse
import hashlib
from pathlib import Path
from foreground_diag import BASELINE, FIELDS


def verify(path):
    raw = Path(path).read_bytes()
    if len(raw) != 0x80000 or hashlib.sha256(raw).hexdigest() != BASELINE:
        raise ValueError('baseline mismatch')
    count = 0
    for name, (address, pcs) in FIELDS.items():
        expected = b'\x90' + address.to_bytes(2, 'big') + b'\xe0'
        for bank in (0x10000, 0x30000):
            for pc in pcs:
                if raw[bank+pc-3:bank+pc+1] != expected:
                    raise ValueError(f'{name} bank {bank:05X} PC {pc:04X} mismatch')
                count += 1
    return count


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline')
    a = p.parse_args()
    print(f'{verify(a.baseline)} original read sites/bank pairs verified; NOT hardware side-effect proof')
