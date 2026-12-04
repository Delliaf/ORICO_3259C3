#!/usr/bin/env python3
"""Original W2 8051 all classified DPS writes + twin EA-guarded copy routines.

Source evidence: actual owner original machine code, independently exported
original Ghidra12.2 P-code and original classified CFG; no hardware IRQ claim.
"""
import argparse,collections,json,os
from pathlib import Path
from conditional_review import read_plan
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
CODE_SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
PCODE_SHA="26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b"
CFG_SHA="372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8"
DPS_WRITES={0xab0c:(0x75,"COPY"),0xab0f:(0x05,"INT_ADD"),0xab13:(0x15,"INT_SUB"),
            0xab28:(0x75,"COPY"),0xab2b:(0x05,"INT_ADD"),0xab30:(0x15,"INT_SUB")}
EA_GUARD={
 "AB00":{"entry":0xab00,"save":0xab00,"disable":0xab02,"reset_dps":0xab0c,"inc_dps":0xab0f,
         "data_reade":0xab11,"dec_dps":0xab13,"data_write":0xab15,"restore":0xab19,"ret":0xab1b},
 "AB1C":{"entry":0xab1c,"save":0xab1c,"disable":0xab1e,"reset_dps":0xab28,"inc_dps":0xab2b,
         "data_reade":0xab2e,"dec_dps":0xab30,"data_write":0xab32,"restore":0xab36,"ret":0xab38}}
IE_CODES={0xab00:"a2af",0xab02:"c2af",0xab19:"92af",
          0xab1c:"a2af",0xab1e:"c2af",0xab36:"92af"}
CALL_EXPECTED={0xab00:172,0xab1c:15}
BR_EXPECTED={0xab00:5,0xab1c:1}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 a=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original bytes remain private")
 os.umask(0o077)
 a.out.mkdir(mode=0o700,exist_ok=False)
 p=a.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pin=json.loads((ROOT/"original-decompile-results.json").read_text())["views"]["w2"]
 code,starts,_=read_plan(p,"w2",pin)
 need(len(code)==0xdf65 and sha(code)==CODE_SHA,"original W2 CODE pin")
 need(len(starts)==29363 and pin["pcode_ops"]==343054,"original decoded P-code inventory")
 need(sha((p/"export/pcode.tsv").read_bytes())==PCODE_SHA,"original exported P-code pin")
 need(sha((p/"raw-edges.tsv").read_bytes())==CFG_SHA,"original Ghidra CFG pin")
 dps={}
 ie={}
 pcode_count=0
 for line in (p/"export/pcode.tsv").open():
  if not line.startswith("P\t"):continue
  pcode_count+=1
  f=line.rstrip().split('\t')
  pc=int(f[1])
  if f[4]=="register:86:1":dps.setdefault(pc,[]).append((f[3],tuple(f[5:])))
  if f[4]=="SFR:a8:1":ie.setdefault(pc,[]).append((f[3],tuple(f[5:])))
 need(pcode_count==343054,"original complete Pcode row count")
 need(set(dps)==set(DPS_WRITES),"all original Ghidra W2 DPS register writers exactly 6")
 for pc,(opcode,op) in DPS_WRITES.items():
  need(pc in starts and code[pc]==opcode,"DPS original instruction byte and classification")
  need(any(q==op for q,args in dps[pc]),"actual original Ghidra DPSEL Pcode operation")
 for pc,hexbytes in IE_CODES.items():
  need(code[pc:pc+len(hexbytes)//2].hex()==hexbytes and pc in starts,"original IE/EA guard instructions")
  if pc in (0xab02,0xab1e,0xab19,0xab36):
   need(pc in ie,"original Ghidra Pcode source write at EA masking/restoring")
 need(all(code[pc]==0xa2 for pc in (0xab00,0xab1c)),"original MOV C,EA also source-read")
 need(code[0xab1b]==code[0xab38]==0x22,"original two real RET")
 need(code[0xab0c:0xab11].hex()=="7586000586","AB00 DPS reset/INC pair")
 need(code[0xab28:0xab2d].hex()=="7586000586","AB1C DPS reset/INC pair")
 need(code[0xab13:0xab16].hex()=="1586f0","AB00 DPS decrement before XDATA STORE")
 need(code[0xab30:0xab33].hex()=="1586f0","AB1C DPS decrement before XDATA STORE")
 incoming=collections.defaultdict(collections.Counter)
 callsites=collections.defaultdict(list)
 edges=0
 for line in (p/"raw-edges.tsv").open():
  s,t,kind=line.rstrip().split('\t')
  edges+=1
  s,t=int(s),int(t)
  if t in CALL_EXPECTED:
   incoming[t][kind]+=1
   callsites[t].append((s,kind))
 need(edges==32317,"actual raw original CFG edge total")
 for target in CALL_EXPECTED:
  need(incoming[target]["call"]==CALL_EXPECTED[target],"original call reference count changed")
  need(incoming[target]["branch"]==BR_EXPECTED[target],"original direct branch reference count changed")
 result={
  "scope":"original W2 57189-byte Ghidra CODE pinned six explicit SFR86/DPS writers and EA masking in AB00/AB1C dual-DPTR copy",
  "original_code_sha256":CODE_SHA,
  "original_pcode_sha256":PCODE_SHA,
  "original_raw_cfg_sha256":CFG_SHA,
  "original_pcode_ops":pcode_count,
  "original_original_cfg_edges":edges,
  "all_explicit_original_DPS_writer_count":len(dps),
  "all_explicit_original_DPS_writer_PCs":[f"{x:04X}" for x in sorted(dps)],
  "pair_original_functions":["AB00","AB1C"],
  "original_critical_section_patterns":{
   k:{"MOV_C_EA":f"{v['save']:04X}",
      "CLR_EA":f"{v['disable']:04X}",
      "MOV_DPS_0":f"{v['reset_dps']:04X}",
      "INC_DPS_1":f"{v['inc_dps']:04X}",
      "DEC_DPS_0":f"{v['dec_dps']:04X}",
      "MOV_EA_C":f"{v['restore']:04X}",
      "RET":f"{v['ret']:04X}"} for k,v in EA_GUARD.items()
  },
  "original_direct_call_edges_AB00":CALL_EXPECTED[0xab00],
  "original_direct_call_edges_AB1C":CALL_EXPECTED[0xab1c],
  "original_branch_edges_into_AB00":BR_EXPECTED[0xab00],
  "original_branch_edges_into_AB1C":BR_EXPECTED[0xab1c],
  "original_EA_guard_reset_to_DPS0_before_restore_both":True,
  "limited_original_W2_instruction_decode_census":True,
  "hardware_interrupt_condition":"unproven",
  "limitations":[
   "A bounded original CODE window and Pcode writer inventory cannot exclude ROM, dynamic alias register modifications, actual hardware DPS state or unknown ISR source.",
   "EA bit is conventional 8051 modeled global interrupt enable. Actual physical controller interrupt-source mapping, priority and timing not proven.",
   "AB00 and AB1C force final DPS0 regardless of initial DPS and copy original C=EA to PSW CY. Callers' ABI expectations not proven.",
   "No claims about other routines, all possible callbacks, physical USB/SATA/data integrity, released firmware or W08 target C behavior."
  ]
 }
 evidence={"private_original_DPS_writers":{
    f"{pc:04X}":{"pcode":[[op,list(args)] for op,args in dps[pc]],
                   "byte_string":code[pc:pc+starts[pc][0]].hex()}
    for pc in sorted(dps)},
  "private_original_incoming_calls":{
    f"{pc:04X}":[[f"{a:04X}",kind] for a,kind in sorted(callsites[pc])]
    for pc in sorted(CALL_EXPECTED)}}
 (a.out/"private-source-evidence.json").write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
 result["private_original_Pcode_and_Caller_provenance_SHA256"]=sha((a.out/"private-source-evidence.json").read_bytes())
 (a.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print("W2_ORIGINAL_DPS_EA_GUARD_INVENTORY_PASS explicit_DPS=6 routines=2 incoming_call_edges=187")
if __name__=="__main__":main()
