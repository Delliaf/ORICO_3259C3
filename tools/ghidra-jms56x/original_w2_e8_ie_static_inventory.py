#!/usr/bin/env python3
"""Read-only pinned original W2 SFR E8 writer inventory and D713/D724 IE gates."""
import argparse,collections,json,os
from pathlib import Path
from conditional_review import read_plan
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
CODE_SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
PCODE_SHA="26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b"
CFG_SHA="372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8"
SITES={0x0031:("75e803","const:3:1"),0xa968:("75e802","const:2:1"),
       0xd4df:("75e802","const:2:1"),0xd71e:("856ee8","INTMEM:6e:1"),
       0xd72f:("856fe8","INTMEM:6f:1"),0xdc55:("75e802","const:2:1")}
IE_WRITES=(0xd718,0xd71c,0xd729,0xd72d)
CALL_EXPECTED={0xd713:19,0xd724:2}
BR_EXPECTED={0xd713:1,0xd724:5}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 a=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original bytes kept in role-private server scratch")
 os.umask(0o077)
 a.out.mkdir(mode=0o700,exist_ok=False)
 p=a.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pin=json.loads((ROOT/"original-decompile-results.json").read_text())["views"]["w2"]
 code,starts,_=read_plan(p,"w2",pin)
 need(len(code)==0xdf65 and sha(code)==CODE_SHA,"original W2 logical CODE")
 need(len(starts)==29363 and pin["pcode_ops"]==343054,"original P-code count")
 need(sha((p/"export/pcode.tsv").read_bytes())==PCODE_SHA,"original Ghidra P-code TSV SHA")
 need(sha((p/"raw-edges.tsv").read_bytes())==CFG_SHA,"original CFG SHA")
 recorded=collections.defaultdict(list)
 iewrites=set()
 for line in (p/"export/pcode.tsv").open():
  if not line.startswith("P\t"):continue
  f=line.rstrip().split('\t')
  pc=int(f[1])
  if f[4]=="SFR:e8:1":
   recorded[pc].append((f[3],tuple(f[5:])))
  if f[4]=="SFR:a8:1":
   iewrites.add(pc)
 need(set(recorded)==set(SITES),"all explicit original SFR E8 P-code writer sites")
 for pc,(raw,src) in SITES.items():
  need(pc in starts and code[pc:pc+len(raw)//2].hex()==raw,"original E8 exact bytes")
  need(any(op=="COPY" and args==(src,) for op,args in recorded[pc]),"original P-code destination/source for E8")
 need(all(pc in iewrites for pc in IE_WRITES),"original nearby source IE0/EA gate writes Ghidra P-code")
 need(code[0xd713:0xd724].hex()=="30080da20592a8a20492af856ee8c20822","D713 full original standalone subroutine")
 need(code[0xd724:0xd735].hex()=="300b0da20a92a8a20992af856fe8c20b22","D724 full original standalone subroutine")
 incoming=collections.defaultdict(collections.Counter)
 callsites=collections.defaultdict(list)
 for line in (p/"raw-edges.tsv").open():
  x,y,kind=line.rstrip().split('\t')
  src,dst=int(x),int(y)
  if dst in CALL_EXPECTED:
   incoming[dst][kind]+=1
   callsites[dst].append((src,kind))
 for dst in CALL_EXPECTED:
  need(incoming[dst]["call"]==CALL_EXPECTED[dst],"original distinct source direct caller count")
  need(incoming[dst]["branch"]==BR_EXPECTED[dst],"original target branch count")
 evidence={
  "private_original_SFR_E8_Pcode_writes":{
   f"{pc:04X}":{"original_bytes":code[pc:pc+starts[pc][0]].hex(),
                "pcode":[[op,list(args)] for op,args in recorded[pc]]}
   for pc in sorted(recorded)},
  "private_original_direct_incoming_calls":{
   f"{pc:04X}":[[f"{a:04X}",kind] for a,kind in sorted(callsites[pc])]
   for pc in sorted(CALL_EXPECTED)}
 }
 (a.out/"private-e8-inventory.json").write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 result={
  "scope":"original W2 logical CODE 0000..DF64 six classified original SFR E8 writer P-code instructions and separate D713/D724 gate/caller inventory; source-only software evidence",
  "original_code_sha256":CODE_SHA,
  "original_pcode_sha256":PCODE_SHA,
  "original_cfg_sha256":CFG_SHA,
  "original_classified_SFR_E8_writer_count":len(recorded),
  "original_classified_SFR_E8_writer_pcs":[f"{x:04X}" for x in sorted(recorded)],
  "original_E8_immediate_writer_count":4,
  "original_E8_IRAM_writer_count":2,
  "original_D713_source_register":"IRAM6E",
  "original_D724_source_register":"IRAM6F",
  "original_D713_qualifying_flag":"IRAM21.bit0 / software bit08",
  "original_D724_qualifying_flag":"IRAM21.bit3 / software bit0B",
  "original_D713_direct_callsite_count":CALL_EXPECTED[0xd713],
  "original_D724_direct_callsite_count":CALL_EXPECTED[0xd724],
  "actual_original_IE_bit_assignment_sites":[f"{x:04X}" for x in IE_WRITES],
  "Pcode_models_E8_as_ordinary_byte_copy":True,
  "native_software_replay_models_E8_as_unmodeled_peripheral":True,
  "actual_physical_SFR_E8_semantics":"unproved",
  "private_original_source_provenance_sha256":sha((a.out/"private-e8-inventory.json").read_bytes()),
  "limitations":[
   "Original Ghidra SFR E8 COPY is a representation of 8051 instruction, not a physical JMS561U peripheral behavior oracle.",
   "Native strict SFR E8 refusal does not establish a real device crash; it is an intentionally unmodeled register.",
   "Actual IE source/bit binding, physical IRQ timing, E8 peripheral and CPU ROM remain outside this source-only classification.",
   "Classified W2 logical window 57189 bytes not whole separately documented 65520-byte archive/code view, no hardware or firmware qualifications."
  ]
 }
 (a.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print("W2_E8_IE_ORIGINAL_STATIC_PASS E8_writer_sites=6 direct_D713=19 direct_D724=2")
if __name__=="__main__":main()
