#!/usr/bin/env python3
from pathlib import Path
import sys
b=bytearray(0x200+17*8*16)
for r in range(8):
    p=r*16
    b[p:p+13]=bytes([0x78+r,0x73,0xe8+r,0x88+r,0x60,0xa8+r,0x60,0x08+r,0xd8+r,2,0,0,0xc8+r])
for r in range(2):
    p=0x100+r*8;b[p:p+3]=bytes([0xf6+r,0xe6+r,0xe2+r])
for g in range(17):
    for bit in range(8):
        p=0x200+(g*8+bit)*16
        a=(0xa8 if g==16 else g*8)+bit
        b[p:p+13]=bytes([0xd2,a,0xc2,a,0xb2,a,0xa2,a,0x92,a,0x10,a,2])
Path(sys.argv[1]).write_bytes(b)
