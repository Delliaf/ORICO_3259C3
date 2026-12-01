#!/usr/bin/env python3
"""Read-only measurements of opaque Window 1. No inference of cipher from entropy."""
import bz2
import collections
import gzip
import hashlib
import lzma
import math
from pathlib import Path
import sys
import zipfile
import zlib

SHA = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'

def entropy(buf):
    n = len(buf)
    return -sum(v/n * math.log2(v/n) for v in collections.Counter(buf).values())

def load(p):
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            def read(name):
                entries = [x for x in z.namelist() if x.rsplit('/',1)[-1] == name]
                if len(entries) != 1:
                    raise ValueError('missing or ambiguous member')
                return z.read(entries[0])
            d = read('orico_spi_1.bin')
            if d != read('orico_spi_2.bin') or d[:512] != read('orico_header.bin'):
                raise ValueError('backup mismatch')
    else:
        d = Path(p).read_bytes()
    if len(d) != 524288 or hashlib.sha256(d).hexdigest() != SHA:
        raise ValueError('unexpected baseline')
    return d

def main():
    d = load(sys.argv[1])
    w = [d[b+0x1000:b+0xfffc] for b in (0,0x20000)]
    for i, buf in enumerate(w):
        end = len(buf.rstrip(b'\x00'))
        active = buf[:end]
        print(f'bank {i}: last nonzero end (exclusive)={end:#x}, zero tail={len(buf)-end}, entropy={entropy(active):.6f}')
        for size in (8,16,32):
            blocks = [active[k:k+size] for k in range(0,end-size+1,size)]
            print(f'  aligned {size}-byte duplicate blocks={len(blocks)-len(set(blocks))}')
        # Bounded initial decode: reject unrecognized headers and decompression bombs.
        for label, fn in [('zlib',lambda x:zlib.decompressobj().decompress(x,1048576)),('raw-deflate',lambda x:zlib.decompressobj(-15).decompress(x,1048576)),('gzip',lambda x:zlib.decompressobj(31).decompress(x,1048576)),('bzip2',lambda x:bz2.BZ2Decompressor().decompress(x,max_length=1048576)),('xz/lzma-auto',lambda x:lzma.LZMADecompressor(memlimit=16777216).decompress(x,max_length=1048576))]:
            try:
                print(f'  {label}: produced {len(fn(active))} bytes (not validated)')
            except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as e:
                print(f'  {label}: rejected ({e})')
    for end in (32,256,4096,10240):
        same = sum(a==b for a,b in zip(w[0][:end],w[1][:end]))
        print(f'prefix {end}: same-position matches {same}/{end}')
    c=d[0x10000:0x20000]
    for start,hexbytes in [(0x08ed,'903500e02400f582e4343aaf8290351ef0a3eff0'),(0x0c4d,'90351fe02ff090351ee03ef0'),(0x2160,'2404f582e4343aaf82fe90351ef0a3eff0903a03e02434f08f828e837402f0a314f0')]:
        b=bytes.fromhex(hexbytes)
        if c[start:start+len(b)]!=b: raise ValueError('code mismatch')
        print(f'CPU {start:04x}: {b.hex(" ")}')
    print('PASS: measurements and byte assertions; Window1 format unresolved')

if __name__ == '__main__':
    main()
