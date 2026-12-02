#!/usr/bin/env python3
"""Run Phase16 host regressions in a clean output directory. No image output."""
import argparse,subprocess,sys
from pathlib import Path

def main(root,baseline,out,previous=False):
 root=root.resolve();baseline=baseline.resolve();out=out.resolve();out.mkdir(parents=True,exist_ok=True)
 if any(out.iterdir()):raise ValueError('output directory must be empty')
 p=Path(__file__).resolve().parent
 if previous:subprocess.run([sys.executable,str(root/'phase15/reproduce.py'),str(root),str(baseline),str(out/'phase15')],check=True)
 for name,args in [('test_transport.py',[root,baseline,out]),('audit_w2_residual.py',[root,baseline,out]),('refine_flow.py',[root,out/'flow']),('audit_w1_conditional.py',[root,baseline,out])]:
  subprocess.run([sys.executable,str(p/name),*map(str,args)],check=True)
 subprocess.run([sys.executable,str(root/'phase15/test_flow15.py'),str(root),str(baseline),str(out/'flow')],check=True)
 print('PASS: Phase16 offline regressions; no target image')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);p.add_argument('--previous',action='store_true');a=p.parse_args();main(a.root,a.baseline,a.out,a.previous)
