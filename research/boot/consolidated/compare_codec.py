#!/usr/bin/env python3
"""Compare archived compact GitHub core with full local codec, offline only."""
import argparse, hashlib, importlib.util, random, sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('baseline');a=p.parse_args();root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'research/tools'));import window1_codec as l
s=importlib.util.spec_from_file_location('remote_codec',root/'consolidated/remote_snapshot/window1_codec.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);b=l.load_image(a.baseline);assert hashlib.sha256(b).hexdigest()==l.BASELINE
rng=random.Random(565);count=0
for c in [0,*[1<<i for i in range(32)],*[rng.randrange(2**32) for _ in range(256)]]:assert m.advance(c)==l.advance(c);count+=1
for data in [b'',*[rng.randbytes(4*i) for i in range(1,129)],*[l.extract(b,bank=i) for i in range(2)]]:
 a0=l.transform(data);assert a0==m.transform(data);assert l.inner_checksum(data)==m.inner_checksum(data);assert l.verify_inner(a0)==m.verify_inner(a0);count+=1
print('Codec comparison',count,'PASS')
