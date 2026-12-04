#!/usr/bin/env python3
"""Compare original native architectural result to adapted Ghidra C IRAM/XDATA.

The original native/Ghidra CPU state must be separately matched byte-for-byte.
C comparison intentionally DOES NOT claim ACC, DPTR, PSW, SP, hardware events.
"""
import argparse,hashlib
from pathlib import Path
def main():
 a=argparse.ArgumentParser(description=__doc__)
 a.add_argument("original_native")
 a.add_argument("adapted_generated_c")
 v=a.parse_args()
 n=Path(v.original_native).read_text().splitlines()
 c=Path(v.adapted_generated_c).read_text().splitlines()
 assert len(n)==len(c)==384,"case count"
 unique=set()
 for i,(nl,cl) in enumerate(zip(n,c)):
  nf=nl.split("\t");cf=cl.split("\t")
  assert len(nf)==25 and len(cf)==12,(i,len(nf),len(cf))
  assert tuple(nf[:5])==tuple(cf[:5]),(i,"case identity")
  assert tuple(nf[:5]) not in unique,(i,"duplicate case")
  unique.add(tuple(nf[:5]))
  assert nf[18:24]==cf[5:11],(i,"XDATA locations")
  assert nf[24]==cf[11],(i,"full 256-byte IRAM")
  assert len(nf[24])==512 and len(cf[11])==512,(i,"RAM size")
 assert len(unique)==384
 print("W2_GATEWAY_SCOPED_GENERATED_C_COMPARE_PASS entries=2 cases=384 full_iram_bytes=256 xdata_sites=6 original_sha256="+hashlib.sha256(Path(v.original_native).read_bytes()).hexdigest())
if __name__=="__main__":main()
