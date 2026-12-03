#!/usr/bin/env python3
"""Compare the complete bounded synthetic GCC trace against the isolated s51 dump."""
import hashlib
import re
import sys
from pathlib import Path

expected = Path(sys.argv[1]).read_bytes()
log = Path(sys.argv[2]).read_text()
assert len(expected) == 2688
assert "57 00 01 02 0a 80 00" in log
assert "(104) Breakpoint" in log
result = bytearray()
for line in log.splitlines():
    m = re.match(r"^0x([0-9a-f]+)\s+((?:[0-9a-f]{2} ){0,7}[0-9a-f]{2})(?:\s|$)", line)
    if m and 0x9000 <= int(m[1], 16) < 0x9000 + len(expected):
        assert int(m[1], 16) == 0x9000 + len(result), line
        result.extend(bytes.fromhex(m[2]))
assert result == expected, (len(result), len(expected),
    next((i for i, (a, b) in enumerate(zip(result, expected)) if a != b), None))
print("exact_equal", len(result), "bytes", len(result)//4, "events", hashlib.sha256(result).hexdigest())
