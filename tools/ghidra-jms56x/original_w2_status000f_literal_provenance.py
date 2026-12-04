#!/usr/bin/env python3
"""Read-only pinned original W2 literal-DPTR and sequential 000F source census.

This is NOT a complete dynamic DPTR alias proof. It documents all literal
MOV DPTR,#000F in the pinned 0..DF64 GHIDRA code view, and five known original
software write fronts including DB7B INC DPTR sequence. Other MOVX sites can
receive dynamic addresses from call/ROM/ISR/indirect DPTR producers.
"""
import argparse,json,os
from pathlib import Path
from conditional_review import read_plan
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
ANCHORS=(0x4afa,0x4b0a,0x712c,0x7144,0x7155,0x9153,0x9166,0x97a7,
         0xb369,0xb375,0xb7f2,0xb7fc,0xce9c)
READS=(0x4afd,0x4b0d,0x712f,0x7147,0x7158,0x9156,0x9169,
       0xb36c,0xb378,0xb7f5,0xb7ff)
DIRECT_WRITES=((0x7144,0x714d,0x01),(0x9166,0x916f,0x01),
               (0x97a7,0x97ac,0x01),(0xce9c,0xcea1,0x20))
SEQUENTIAL=(0xdb7b,0xdb80,0xdb82,0xdb84,0xdb86)
ORIGINAL_CODE_SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
EXPECTED_PCODE_SHA="26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b"

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 a=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in CI")
 os.umask(0o077)
 a.out.mkdir(mode=0o700,exist_ok=False)
 base=a.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pin=json.loads((ROOT/"original-decompile-results.json").read_text())["views"]["w2"]
 code,starts,_=read_plan(base,"w2",pin)
 need(len(code)==0xdf65 and sha(code)==ORIGINAL_CODE_SHA,"owner original CODE size/SHA")
 need(len(starts)==29363 and pin["pcode_ops"]==343054,"classified P-code inventory pin")
 need(pin["pcode_sha256"]==EXPECTED_PCODE_SHA,"historical original P-code output pin")
 need(sha((base/"export/pcode.tsv").read_bytes())==EXPECTED_PCODE_SHA,"original P-code bytes unchanged")
 hits=tuple(i for i in range(len(code)-2) if code[i:i+3]==bytes.fromhex("90000f"))
 need(hits==ANCHORS,"all literal MOV DPTR,#000F bytes, including data false positives")
 need(all(pc in starts and starts[pc][0]==3 for pc in hits),"all original literal DPTR anchors independently classified")
 need(all(pc in starts and starts[pc][0]==1 and code[pc]==0xe0 for pc in READS),"original 000F immediate read starts")
 need(all(code[pc+3]==0xe0 for pc in hits if pc not in (0x97a7,0xce9c)),
      "11 literal DPTR immediately followed by MOVX A,@DPTR")
 need(all(code[pc+3]==0x74 for pc in (0x97a7,0xce9c)),"two direct writer literal anchors")
 for anchor,write,value in DIRECT_WRITES:
    need(code[anchor:anchor+3]==bytes.fromhex("90000f"),"writer root exact literal DPTR")
    need(write in starts and code[write]==0xf0 and starts[write][0]==1,"exact original MOVX writer start")
    need(code[write-2:write]==bytes([0x74,value]),"original pre-write accumulator constant")
 need(code[SEQUENTIAL[0]:SEQUENTIAL[0]+13]==bytes.fromhex("90000c74fff0a3f0a3f0a3f022"),
      "original sequential 000C..000F byte signatures")
 need(all(pc in starts and code[pc]==0xf0 for pc in SEQUENTIAL[1:]),"all DB7B XDATA writes original")
 # Conservative bounded *linear* forward symbolic DPTR from all original
 # classified MOV DPTR,#imm. Does not follow calls, computed JMP, alternate
 # branch outcomes, implicit SFR82/83 writes, or arbitrary unknown registers.
 # The exact five positive hits are anchored separately above; this scan is
 # only a diagnostic source-priority filter, NOT negative proof.
 literal_loads=[pc for pc,(n,_) in starts.items() if n==3 and code[pc]==0x90]
 movx_writes=[pc for pc,(n,_) in starts.items() if n==1 and code[pc]==0xf0]
 bounded=[]
 for origin in sorted(literal_loads):
    ptr=(code[origin+1]<<8)|code[origin+2]
    pc=origin+3
    inc_count=0
    for _ in range(35):
        if pc not in starts:break
        n,_=starts[pc]
        op=code[pc]
        if op==0xf0 and ptr==0x000f:
            bounded.append((origin,pc,inc_count))
        if op==0xa3:
            ptr=(ptr+1)&0xffff
            inc_count+=1
        # Branch edges are deliberately not explored here. Only byte-adjacent
        # fallthrough is retained for conditional branches; stop on transfers.
        if op in (0x90,0x02,0x12,0x22,0x32,0x73,0x80,0x01,0x11,0xf5) or op&0x1f in (0x01,0x11):
            break
        pc+=n
 need(set(bounded)=={(a,w,0) for a,w,v in DIRECT_WRITES}|{(0xdb7b,0xdb86,3)},
      "bounded linear original constant-provenance writer roots changed")
 need(len(bounded)==5,"not five distinct source lanes")
 result={
   "scope":"original Ghidra W2 fixed CODE 0000..DF64 literal-DPTR source provenance and bounded instruction-level constant propagation (not hardware MMIO alias completeness)",
   "logical_w2_code_len":len(code),
   "original_code_sha256":sha(code),
   "original_ghidra_pcode_sha256":EXPECTED_PCODE_SHA,
   "original_classified_instruction_starts":len(starts),
   "literal_mov_dptr_immediate_total":len(literal_loads),
   "original_movx_at_dptr_acc_writer_starts":len(movx_writes),
   "literal_dptr_000f_anchor_count":len(ANCHORS),
   "literal_dptr_000f_cpu_pcs":[f"{x:04X}" for x in ANCHORS],
   "literal_dptr_000f_immediate_movx_reads":len(READS),
   "literal_dptr_000f_direct_conditional_writers":2,
   "literal_dptr_000f_direct_unconditional_writers":2,
   "sequential_inc_dptr_000c_to_000f_original_writer":True,
   "sequential_db7b_write_count":4,
   "qualified_selected_000f_write_sites":[f"{x:04X}" for x in (0x714d,0x916f,0x97ac,0xcea1,0xdb86)],
   "selected_constant_written_000f_values":["01","01","01","20","FF"],
   "bounded_linear_dptr_forward_candidate_sites":len(bounded),
   "all_13_original_anchors_independently_classified_and_pcode_pinned":True,
   "negative_observation":"No literal constant 0x10 written by these selected five original write fronts; no proof that indirect or hardware bit4 status does not exist",
   "limitations":["Bounded linear scan never proves absence of writes through dynamic DPTR, ROM, interrupted stack, calls or independent computed control flow.",
                  "One original Ghidra CPU code window 0000..DF64 and exact P-code pin, not entire padded 65520-byte archive or physical NOR address space.",
                  "XDATA000F read/write behavior is only original 8051 machine code; actual read-only/W1C/ordinary MMIO electrical semantics unknown.",
                  "No actual entry reachability for the five code bodies or hardware status producer established."]
 }
 detailed={
    "private_original_constant_provenance":[{"source_mov_dptr":f"{a:04X}","original_movx_write_pc":f"{w:04X}","inc_dptr":inc} for a,w,inc in sorted(bounded)],
    "original_000f_literal_anchors":[f"{x:04X}" for x in hits],
    "read_sites":[f"{x:04X}" for x in READS],
    "bounded_linear_inference_only":True
 }
 (a.out/"private-source-evidence.json").write_text(json.dumps(detailed,sort_keys=True,indent=2)+"\n")
 result["private_original_provenance_sha256"]=sha((a.out/"private-source-evidence.json").read_bytes())
 (a.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print("W2_STATUS000F_ORIGINAL_LITERAL_SOURCE_CENSUS_PASS anchors=13 classified=13 writes=5 MOVX_total=3012")
if __name__=="__main__":main()
