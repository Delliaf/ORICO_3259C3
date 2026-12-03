#!/usr/bin/env python3
"""Compare s51 synthetic trace dump against host trace.bin; no physical access."""
import re,hashlib,sys
from pathlib import Path
log=Path(sys.argv[1]).read_text()
expected=Path(sys.argv[2]).read_bytes()
result=bytearray()
for line in log.splitlines():
    m=re.match(r"^0x([0-9a-f]+)\s+((?:[0-9a-f]{2} ){0,7}[0-9a-f]{2})(?:\s|$)",line)
    if m and 0x9000<=int(m[1],16)<0x9000+len(expected):
        assert int(m[1],16)==0x9000+len(result),line
        result.extend(bytes.fromhex(m[2]))
assert result==expected,(len(result),len(expected),next((i for i,(a,b) in enumerate(zip(result,expected)) if a!=b),None))
assert '57 00 02 66 fa ac e1 00' in log
assert '10 10 00' in log
assert len(result)==4112
print("exact_equal",len(result),"bytes",len(result)//4,"events",hashlib.sha256(result).hexdigest())
