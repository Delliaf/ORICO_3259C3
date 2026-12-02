"""Read-only SPI intake for the observed ORICO 105.1.0.7 layout (E0)."""
from dataclasses import dataclass
import argparse
import hashlib
import json
from pathlib import Path
import re
import os
import stat
import sys
import zipfile
import zlib
from .codec import transform, verify_inner

BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SIZE = 0x80000
BASES = (0, 0x20000)
W1_LENGTHS = (0xae00, 0x2800)
W1_SHA = ('5cfe657b2bc65d2153eed3d6ff3db9d42f1c007d4bd9b4f27f15cc6f6e5e19ea',
          '6a894a91c13ae9af8b8c569f0a9575c44ceff4e09fea75fb99da1f02a0e23d10')
FIELDS = ((0, 0x3fc, 'header'), (0x400, 0x7fc, 'config'),
          (0x1000, 0xfffc, 'window1'), (0x10000, 0x1fff8, 'window2'),
          (0x400, 0x1fffc, 'footer'))
FOOTER_XOR = 0x9f364376

class ImageError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise ImageError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def reverse32(value):
    return int(f'{value:032b}'[::-1], 2)

def crc(data, initial=0xffffffff):
    # W08 PR10 / audit section 3: DWORD-reversed input and reflected register.
    require(len(data) % 4 == 0, 'unaligned CRC range')
    reordered = b''.join(data[i:i+4][::-1] for i in range(0, len(data), 4))
    return reverse32(zlib.crc32(reordered, reverse32(initial) ^ 0xffffffff) ^ 0xffffffff)

@dataclass(frozen=True)
class Bank:
    index: int
    window1: bytes  # decoded payload, excludes inner checksum
    window2: bytes  # observed image bytes, excludes EXROMEND and footer
    crc_fields: tuple
    inner_checksum: int
    decoded_sha256: str

@dataclass(frozen=True)
class Image:
    digest: str
    banks: tuple

    def code(self, bank, window):
        require(type(bank) is int and bank in (0, 1), 'invalid bank')
        require(type(window) is int and window in (1, 2), 'invalid window')
        return self.banks[bank].window1 if window == 1 else self.banks[bank].window2

    def report(self):
        return {'sha256': self.digest, 'baseline': self.digest == BASELINE,
                'layout': '105.1.0.7-fixed-extents', 'physical_mapping_verified': False,
                'banks': [{'bank': b.index, 'w1_bytes': len(b.window1),
                           'w2_bytes': len(b.window2), 'w1_decoded_sha256': b.decoded_sha256,
                           'w2_sha256': sha(b.window2), 'w1_inner_checksum': f'{b.inner_checksum:08X}',
                           'outer_crc': dict(b.crc_fields)} for b in self.banks]}

def parse(data, expected_sha=BASELINE):
    require(isinstance(data, bytes), 'immutable bytes required')
    require(len(data) == SIZE, 'wrong SPI image size')
    require(isinstance(expected_sha, str) and re.fullmatch(r'[0-9a-f]{64}', expected_sha), 'expected SHA-256 required')
    digest = sha(data)
    require(digest == expected_sha, 'SPI SHA-256 mismatch')
    banks = []
    for index, base in enumerate(BASES):
        require(data[base+0x1fff0:base+0x1fff8] == b'EXROMEND', f'bank {index}: EXROMEND missing')
        fields = []
        for start, end, name in FIELDS:
            value = crc(data[base+start:base+end], 0 if name == 'footer' else 0xffffffff)
            if name == 'footer':
                value ^= FOOTER_XOR
            actual = int.from_bytes(data[base+end:base+end+4], 'big')
            require(value == actual, f'bank {index}: {name} outer CRC mismatch')
            fields.append((name, f'{value:08X}'))
        require(data[base+0x208:base+0x20c] == data[base+0x1fffc:base+0x20000], f'bank {index}: footer mirror mismatch')
        start = base + 0x1000
        decoded = transform(data[start:start+W1_LENGTHS[index]])
        require(verify_inner(decoded), f'bank {index}: Window 1 inner checksum mismatch (fixed extent)')
        decoded_hash = sha(decoded)
        if digest == BASELINE:
            require(decoded_hash == W1_SHA[index], f'bank {index}: baseline decoded hash mismatch')
        banks.append(Bank(index, decoded[:-4], data[base+0x10000:base+0x1fff0], tuple(fields),
                          int.from_bytes(decoded[-4:], 'little'), decoded_hash))
    # Do not impose identical W2 banks: the emulator must observe differences.
    return Image(digest, tuple(banks))

def read_source(path):
    path = Path(path)
    require(path.is_file(), 'input must be a regular file')
    with path.open('rb') as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), 'input must be a regular file')
        if zipfile.is_zipfile(f):
            with zipfile.ZipFile(f) as z:
                def member(name, size):
                    matches = [i for i in z.infolist() if i.filename.rsplit('/', 1)[-1] == name]
                    require(len(matches) == 1 and matches[0].file_size == size, f'invalid ZIP member {name}')
                    with z.open(matches[0]) as m:
                        data = m.read(size+1)
                    require(len(data) == size, f'invalid ZIP size {name}')
                    return data
                data = member('orico_spi_1.bin', SIZE)
                require(data == member('orico_spi_2.bin', SIZE), 'independent dumps differ')
                require(data[:512] == member('orico_header.bin', 512), 'header mismatch')
                return data
        f.seek(0)
        data = f.read(SIZE+1)
        require(len(data) == SIZE, 'wrong raw file size')
        return data

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path)
    p.add_argument('--expected-sha256', default=BASELINE, help='explicit SHA-256 for a non-baseline image of the same layout')
    a = p.parse_args(argv)
    try:
        print(json.dumps(parse(read_source(a.image), a.expected_sha256).report(), indent=2))
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
