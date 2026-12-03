#!/usr/bin/env python3
"""Reuse exact v1 scope harness with changed v2 independent assertions."""
import argparse, hashlib, json, pathlib
from flush_guard_v2 import overlay
PIN='11600a625d881da4c68c27ee9e0047c8ace16da8'
def run(backup,root,harness):
    raw=harness.read_bytes()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==PIN
    s=raw.decode()
    def edit(a,b):
        nonlocal s
        assert s.count(a)==1,a
        s=s.replace(a,b)
    edit('from flush_guard_prototype import overlay','from flush_guard_v2 import overlay')
    edit("if variant=='logical14':d[0x40]=14", "if variant=='logical14':d[0x40]=14\n            if variant=='prior_invalid_slot':d[0x42]=1;m[0x3489]=255\n            if variant=='prior255':d[0x42]=255;m[0x3489]=0x23")
    edit(' and m[0x3513]==d[0x43] and op',' and op')
    edit("fail=hook==0xb900 or (scope and m[0x343c]!=d[0x43]);latch=scope and fail and d[0x42]==0", "fail=hook==0xb900 or (scope and (m[0x343c]!=d[0x43] or m[0x3513]!=d[0x43]));latch=scope and fail")
    edit('if latch:expected[0x3488+d[0x40]]=0x26;ed[0x42]=1;ed[0x41]=3', 'if latch:\n                old=m[0x3488+d[0x40]]\n                expected[0x3488+d[0x40]]=old if d[0x42] and 1<=old<=64 else 0x26\n                ed[0x42]=1;ed[0x41]=3')
    edit("elif latch:inc('scoped_latch')", "elif latch:inc('scoped_failure_latched')")
    edit("if variant=='selector_changed' and hook==0xb8e4:inc('known_selector_mismatch_bypass')", "if variant=='selector_changed' and hook==0xb8e4:assert fail and latch;inc('known_selector_mismatch_rejected')")
    edit("'stale_slot','logical14'", "'stale_slot','logical14','prior_invalid_slot','prior255'")
    ns={'__name__':'v2_scope'};exec(compile(s,str(harness),'exec'),ns)
    result=ns['run'](backup,root)
    result['scope']='detached v2 local hook comparisons, foreground identity assumed stable, DPS0; no IRQ, generation or placement proof'
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('backup','root','harness'):p.add_argument(arg,type=pathlib.Path)
    a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.harness),indent=2,sort_keys=True))
