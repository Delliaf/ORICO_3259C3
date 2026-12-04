#!/usr/bin/env python3
"""Owner-local input only; emits a bounded analysis excerpt, not a firmware image."""
import argparse,hashlib,zipfile
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
HELPER='9b30c8d981241f799c513d0529a29ec380482d634bee87090c265125a9407ee0'
def extract(archive,out):
    with zipfile.ZipFile(archive) as z:
        def read(suffix):
            hits=[n for n in z.namelist() if n.endswith(suffix)]
            assert len(hits)==1
            return z.read(hits[0])
        a,b,h=map(read,('orico_spi_1.bin','orico_spi_2.bin','orico_header.bin'))
    assert len(a)==524288 and a==b and a[:len(h)]==h and hashlib.sha256(a).hexdigest()==BASELINE
    fragment=a[0x159f7:0x15a32]
    assert fragment==a[0x359f7:0x35a32] and len(fragment)==59 and hashlib.sha256(fragment).hexdigest()==HELPER
    with out.open('xb') as f:f.write(fragment)
    print('Verified 59-byte W2 excerpt, both banks, SHA256',HELPER)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive',type=Path);p.add_argument('out',type=Path);a=p.parse_args();extract(a.archive,a.out)
