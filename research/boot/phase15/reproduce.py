#!/usr/bin/env python3
"""One-command offline host tests and original-only assembly regression."""
import argparse,subprocess,sys
from pathlib import Path

def main(root,baseline,out):
    root=root.resolve();baseline=baseline.resolve();out=out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    if any(out.iterdir()):raise ValueError('output directory must be empty')
    p=Path(__file__).resolve().parent
    for name,args in [('flow15.py',[root,out]),('test_flow15.py',[root,baseline,out]),('w2_reference.py',[root,baseline,out]),('test_w2.py',[root,baseline,out]),('test_project.py',[root,baseline,out]),('verify_assembly.py',[root,baseline,out])]:
        subprocess.run([sys.executable,str(p/name),*map(str,args)],check=True)
    print('PASS: offline phase15 regression; no target image')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
