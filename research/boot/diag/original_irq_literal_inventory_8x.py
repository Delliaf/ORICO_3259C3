"""Original immutable W2 literal DPTR reference inventory for IRQ status input.

Exact byte strings only, NOT alias complete MOVX/DPTR/data-flow inventory;
computed DPTR, hardware status changes, DMA and mask ROM remain unknown.
"""
import argparse,json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
ADDRESSES={
 0x7ce0:(0x8729,0x8748,0x8779),
 0x7cd0:(0x8736,),
 0x7cd4:(0x8752,),
 0x35b2:(0x7f5d,0x8741,0xdd23)
}
SEQUENCES={
 0x8729:"90 7c e0 e0 60 4f",
 0x8748:"90 7c e0 e0 30 e4",
 0x8779:"90 7c e0 e4 f0",
 0x8736:"90 7c d0 e0",
 0x8752:"90 7c d4 e0",
 0x7f5d:"90 35 b2 e0",
 0x8741:"90 35 b2 04 f0",
 0xdd23:"90 35 b2 f0",
 0x8663:"d2 af",
  0x43:"02 87 21"
}
def index(b,addr):
 n=bytes((0x90,addr>>8,addr&255))
 loc=[];p=0
 while True:
  p=b.find(n,p)
  if p<0:break
  loc.append(p);p+=1
 return tuple(loc)
def compare(image):
 a=image.code(0,2);b=image.code(1,2)
 assert a==b
 assert all(a[p:p+len(bytes.fromhex(s))]==bytes.fromhex(s) for p,s in SEQUENCES.items())
 assert all(index(a,addr)==sites for addr,sites in ADDRESSES.items())
 return dict(baseline=BASELINE,views=2,exact_literal_status_sites={
    f"{addr:04x}":[f"{x:04x}" for x in sites] for addr,sites in ADDRESSES.items()},
    original_IE_enable_site="8663",vector43_target="8721",
    direct_literal_7ce0_sites_only_in_original_ISR=True,
    direct_literal_7cd0_and_7cd4_sites_only_in_original_ISR=True,
    hardware_validated=False,
    scope="all exact 90hhll literal DPTR opcode substrings in original W2 views for nominated addresses; does not exclude indirect dynamic DPTR/MOVX, other W1, ROM, or silicon status writers")
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
 p.add_argument("--wrong-second-status-writer-oracle",action="store_true");args=p.parse_args()
 r=compare(parse(verify_baseline(args.archive)))
 if args.wrong_second_status_writer_oracle:
  assert len(r["exact_literal_status_sites"]["7cd0"])>1,"incorrect second direct DPTR7CD0"
 print(json.dumps(r,sort_keys=True,separators=(",",":")))
