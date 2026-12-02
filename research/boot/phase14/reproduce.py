#!/usr/bin/env python3
"""Rebuild all Phase14 host-only generated results in an empty directory."""
import argparse,subprocess,sys,tempfile
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('output',type=Path);a=p.parse_args();root=a.root.resolve();base=a.baseline.resolve();out=a.output.resolve();src=Path(__file__).resolve().parent
 if out.exists() and any(out.iterdir()):raise SystemExit('output must be empty')
 out.mkdir(parents=True,exist_ok=True);single=out/'out';multi=out/'out_multi'
 def run(file,*args):subprocess.run([sys.executable,str(src/file),*(str(x) for x in args)],check=True)
 run('address_domains.py',root,single);run('address_domains.py',root,multi,'--multi')
 run('register_inventory.py',root,multi/'dynamic_domains.csv',single)
 run('lift_w1.py',root,single);run('test_models.py',root,base,single);run('test_lift.py',root,base,single);run('test_domains.py',root,base,multi/'dynamic_domains.csv',single)
 with tempfile.TemporaryDirectory() as td:
  exe=Path(td)/'test_alu';subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',str(src/'test_alu.c'),'-o',str(exe)],check=True)
  s=subprocess.check_output([str(exe)]);(single/'alu_tests.txt').write_bytes(s);print(s.decode(),end='')
if __name__=='__main__':main()
