#!/usr/bin/env python3
"""Run the strict Ghidra profile on a hash-verified owner-local W2 excerpt."""
import argparse,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
SHA='9b30c8d981241f799c513d0529a29ec380482d634bee87090c265125a9407ee0'
def main(fragment,headless,out):
    fragment=fragment.resolve();headless=headless.resolve();raw=fragment.read_bytes()
    assert len(raw)==59 and hashlib.sha256(raw).hexdigest()==SHA
    here=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        cmd=[str(headless),td,'W01Pointer','-import',str(fragment),'-loader','BinaryLoader',
             '-loader-baseAddr','0x59f7','-processor','8051:BE:16:JMS56x-W2-experimental',
             '-cspec','default','-noanalysis','-max-cpu','1','-scriptPath',str(here),
             '-postScript','W01PointerProbe.java','-deleteProject']
        p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,
                         env=dict(os.environ,GHIDRA_HEADLESS_MAXMEM='768M'),timeout=180)
        m=re.search(r'W01_POINTER_PASS cases=(\d+) checks=(\d+) steps=(\d+) decompiled=(\d+)',p.stdout)
        if p.returncode or not m or 'REPORT: Import succeeded' not in p.stdout:raise RuntimeError(p.stdout)
        cases,checks,steps,decompiled=map(int,m.groups())
        assert (cases,checks,steps,decompiled)==(16,179,96,2)
    result={'fragment_sha256':SHA,'ghidra':'12.2','profile':'8051:BE:16:JMS56x-W2-experimental',
            'cases':cases,'assertions':checks,'retired_steps':steps,'decompiled_functions':decompiled,
            'scope':'selected original excerpt and synthetic XDATA/CPU state; opaque paged MOVX traps expected; no silicon'}
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('fragment',type=Path);p.add_argument('headless',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.fragment,a.headless,a.out)
