#!/usr/bin/env python3
"""Explicit reproducible address-space/DPS adapter of exact original Ghidra C.

Two emitted original C bodies are *not* edited semantically except:
- host XDATA fixed 8051 byte addresses -> addresses of a provided 64 KiB array
- undefined incoming DPS local -> explicit fixture input.
Reverse-transform reproduces exact pinned original C and original hashes.
The adapted C only tests IRAM/XDATA effects, NOT CPU ACC/DPTR/PSW/SP.
"""
import argparse,hashlib,os
from pathlib import Path
SOURCE_PINS={
 "7702.c":"1e3e4bfe4944bef87032b2cbbfb6db31ab26d3cb46b54186f24f85019aca9046",
 "DADF.c":"8a891e3360dd8ad45fec290159aeb03594362a5255d712bb6a5a1a2af05f3984",
}
REWRITE={
 "7702.c":[
  ("char in_JM_DPSEL;", "char in_JM_DPSEL=(char)fixture_dps;",1),
  ("(byte *)0x7e20","&fixture_xdata[0x7e20]",2),
  ("(byte *)0x3401","&fixture_xdata[0x3401]",2),
 ],
 "DADF.c":[
  ("char in_JM_DPSEL;", "char in_JM_DPSEL=(char)fixture_dps;",1),
  ("(undefined1 *)0x7e20","&fixture_xdata[0x7e20]",2),
 ],
}
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("original_c_dir",type=Path)
 ap.add_argument("output_dir",type=Path)
 args=ap.parse_args()
 if os.environ.get("GITHUB_ACTIONS","").lower()=="true":
  raise SystemExit("Private original Ghidra C must not be used in CI")
 os.umask(0o077)
 args.output_dir.mkdir(mode=0o700,parents=False,exist_ok=False)
 for name,digest in SOURCE_PINS.items():
  p=args.original_c_dir/name
  raw=p.read_bytes()
  assert hashlib.sha256(raw).hexdigest()==digest,f"original C source identity {name}"
  original=raw.decode("utf-8")
  converted=original
  for before,after,count in REWRITE[name]:
   assert converted.count(before)==count,f"mismatch {name}: {before}"
   converted=converted.replace(before,after)
  reversed_source=converted
  for before,after,count in reversed(REWRITE[name]):
   assert reversed_source.count(after)==count,f"mismatch reversed {name}"
   reversed_source=reversed_source.replace(after,before)
  assert reversed_source==original,"non-reversible modification"
  (args.output_dir/(name.replace(".c","_adapted.c"))).write_text(converted)
  print(f"W2_GATEWAY_SOURCE_ADAPT_PASS source={name} original_sha256={digest} rewrites={sum(x[2] for x in REWRITE[name])}")
if __name__=="__main__":main()
