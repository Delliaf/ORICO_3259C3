#!/usr/bin/env python3
from pathlib import Path
import sys
buf=bytearray(0xc0)
for address,hexbytes in {
 0:"90 ab cd",4:"a3",8:"f0",12:"e0",16:"93",20:"73",
 24:"75 82 11",28:"75 83 22",32:"75 84 33",36:"75 85 44",
 40:"85 82 85",44:"75 86 01",48:"e5 84",52:"f5 83",
 56:"e2",60:"e3",64:"f2",68:"f3",
 0x81:"6a",0x91:"7b",
 0xa0:"75 86 00 90 12 34 74 11 f0 75 86 01 90 56 78 74 22 f0 22"
}.items():
    raw=bytes.fromhex(hexbytes);buf[address:address+len(raw)]=raw
Path(sys.argv[1]).write_bytes(buf)
