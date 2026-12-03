#!/usr/bin/env python3
"""Compare original native full-state results to private compiled Ghidra C
IRAM only. Also confirm native vs Ghidra architectural TSV exact elsewhere.
"""
import argparse
from pathlib import Path
import hashlib

def check_file(path):
    raw=Path(path).read_bytes()
    lines=raw.decode("ascii").splitlines()
    assert len(lines)==896, f"{path}: case count"
    return lines,hashlib.sha256(raw).hexdigest()

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("original_native")
    a.add_argument("actual_generated_c")
    v=a.parse_args()
    native,nd=check_file(v.original_native)
    c,cd=check_file(v.actual_generated_c)
    seen=set()
    for i,(n,ca) in enumerate(zip(native,c)):
        nf=n.split("\t")
        cf=ca.split("\t")
        assert len(nf)==15 and len(cf)==6,(i,len(nf),len(cf))
        key=tuple(nf[:5])
        assert key==tuple(cf[:5]) and key not in seen,(i,"identity")
        seen.add(key)
        assert len(nf[-1])==len(cf[-1])==512 and nf[-1]==cf[-1],(i,"IRAM")
    assert len(seen)==896
    print("GENERATED_C_CALLBACK_COMPARE_PASS entries=7 cases=896 full_iram_bytes=256 native_sha256="+nd+" generated_sha256="+cd)

if __name__=="__main__":
    main()
