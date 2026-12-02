#!/usr/bin/env python3
"""Inventory direct byte writes and literal DPTR anchors in classified W1 code.
No indirect dataflow, external producer or physical register semantics inferred."""
import argparse, hashlib, json, re
from pathlib import Path
from audit import load, dec
from graph_closure import discover, classified_gaps
from phase3_checks import get_banks
from phase3 import immediate_pairs
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
def hx(v):return f"{v:04X}"
def main():
 p=argparse.ArgumentParser();p.add_argument("baseline",type=Path);p.add_argument("output",type=Path);a=p.parse_args()
 assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
 raw=load(a.baseline);assert hashlib.sha256(raw).hexdigest()==BASE
 rows=[]
 for bank,c in enumerate(get_banks(raw)):
  n,e,*_=discover(c,dec,bank);gaps=classified_gaps(c,n,bank,dec)
  count=len(n);n=dict(n)
  for _,start,end,_,kind,_ in gaps:
   if kind!="orphan-code-shaped":continue
   at=int(start,16);end=int(end,16)
   while at<end:
    ins=dec(c,at);n[at]=ins;at+=ins[0]
   assert at==end
  assert len(n)==(20911,4270)[bank]
  writers={}
  for reg in (0xb2,0xb3,0xc4,0xc5,0xd1,0xd2,0xe6):
   # Direct byte operand, not bit operand of CLR/SETB.
   rr=f"0x{reg:02X}"
   pattern=re.compile(r"^(?:(?:MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) "+rr+r"(?:,|$)|XCH A,"+rr+r"$)")
   writers[rr]=[{"pc":hx(pc),"instruction":ins} for pc,(_,ins,_) in sorted(n.items()) if pattern.match(ins)]
  pairs=sorted(immediate_pairs(c,n,0xb3,0xb2))
  rows.append({"bank":bank,"candidate_instructions":count,"classified_instructions":len(n),
    "direct_byte_writers":writers,"literal_b3_b2_pairs":[[hx(pc),hx(t)] for pc,t in pairs],
    "distinct_pair_targets":len({t for _,t in pairs}),
    "b2_b3_consumers":[hx(pc) for pc,(_,ins,_) in sorted(n.items()) if ins in ("MOV 0x82,0xB2","MOV 0x83,0xB3")],
    "f69d_dptr_anchors":[hx(pc) for pc,(_,ins,_) in sorted(n.items()) if ins=="MOV DPTR,#0xF69D"],
    "direct_targets_9f62":[hx(pc) for pc,(_,_,t) in sorted(n.items()) if t==0x9f62]})
 out={"baseline_sha256":BASE,"scope":"classified W1 instructions only; literal direct-byte writers and DPTR anchors, not complete dataflow or physical semantics","banks":rows}
 a.output.write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
 print([(x["bank"],x["classified_instructions"],{k:len(v) for k,v in x["direct_byte_writers"].items()},len(x["literal_b3_b2_pairs"]),x["distinct_pair_targets"],x["f69d_dptr_anchors"]) for x in rows])
if __name__=="__main__":main()
