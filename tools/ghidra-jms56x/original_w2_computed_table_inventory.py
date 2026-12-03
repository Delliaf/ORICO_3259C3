#!/usr/bin/env python3
"""Original-only 8051 W2 indexed JMP @A+DPTR table provenance.

Only nine existing classified original JMP instructions with exact CODE-byte
setup patterns. Table stubs remain structural, not function entries. Index
ranges are bounded by contiguous original classified LJMP stubs; no claim that
the firmware's earlier guards can deliver every synthetic index at runtime.
"""
import argparse,hashlib,json,os
from pathlib import Path
from conditional_review import read_plan
from conditional_branch_island_expansion import previous_covered
from power_region_expansion import plan_bodies
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
TABLE_JUMPS={0x0c86,0x0fb1,0x1bc6,0x43af,0x5dce,0x7742,0x8013,0x81c8,0x954d}
EXPECTED_COUNTS={0x0c86:8,0x0fb1:9,0x1bc6:8,0x43af:13,0x5dce:11,0x7742:13,0x8013:12,0x81c8:9,0x954d:12}
ARITH_PREFIX=bytes.fromhex("75f003a4c58325f0c58373")
THREE_PREFIX=bytes.fromhex("f8282873")
def main():
 a=argparse.ArgumentParser(description=__doc__)
 a.add_argument("scratch",type=Path)
 a.add_argument("--out",type=Path,required=True)
 opt=a.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private CODE cannot run in CI")
 os.umask(0o077)
 opt.out.mkdir(mode=0o700,exist_ok=False)
 pins=json.loads((ROOT/"original-decompile-results.json").read_text())["views"]["w2"]
 d=opt.scratch/"owner-decompile.S2gDec/original-plan/w2"
 code,starts,ordinary,previous=previous_covered("w2",opt.scratch)
 newc=opt.scratch/"cond-islands.UdeWvd/result/w2/plan.tsv"
 cond_report=json.loads((ROOT/"conditional-branch-island-results.json").read_text())["views"]["w2"]
 need(sha(newc.read_bytes())==cond_report["plan_sha256"],"conditional export pin")
 c=plan_bodies(newc)
 reviews=opt.scratch/"cond-partials.EFGB6A/result/w2/review.json"
 review_report=json.loads((ROOT/"conditional-branch-partial-results.json").read_text())["views"]["w2"]
 need(sha(reviews.read_bytes())==review_report["private_review_sha256"],"conditional review pin")
 rr=json.loads(reviews.read_text())["entries"]
 known=previous|set().union(*c.values())|{i["pc"] for r in rr for i in r["members"]}
 need(len(known)==29159,"original W2 preceding structural coverage identity")
 computed={pc for pc,(n,k) in starts.items() if code[pc]==0x73}
 need(len(computed)==13,"original computed inventory unexpected")
 tables=[]
 seen=set()
 for j in sorted(TABLE_JUMPS):
    base=j+1
    if j==0x1bc6:
        prefix=bytes((0x90,base>>8,base&255))+THREE_PREFIX
        origin=j-len(prefix)+1
        need(code[origin:j+1]==prefix,"original triple-ADD setup bytes")
        setup_kind="R0=A; ADD A,R0 twice; low-byte 3*selector (bounded indices)"
    else:
        prefix=bytes((0x90,base>>8,base&255))+ARITH_PREFIX
        origin=j-len(prefix)+1
        need(code[origin:j+1]==prefix,"original MUL AB indexed setup bytes")
        setup_kind="B=3; MUL AB; carry high through DPH; JMP @A+DPTR"
    need(all(x in starts for x in range(origin,j+1) if x==origin or x==j),"setup classified endpoints")
    entries=[]
    pc=base
    while pc in starts and starts[pc][0]==3 and code[pc]==0x02:
        dst=(code[pc+1]<<8)|code[pc+2]
        need(dst in starts,"LJMP target not classified")
        need(pc not in known, "table stub already counted in previous static coverage")
        need(pc not in seen, "overlapping table stub")
        entries.append({"stub_pc":pc,"destination":dst,"destination_already_reviewed":dst in known})
        seen.add(pc)
        pc+=3
    need(len(entries)==EXPECTED_COUNTS[j],"exact table length inventory mismatch")
    need(pc==base+3*len(entries),"table stub length")
    need(all(e["destination_already_reviewed"] for e in entries),
         "claimed computed table dispatch destination not previously reviewed")
    tables.append({"setup_pc":origin,"computed_jump_pc":j,"table_base_pc":base,
                   "selector_count":len(entries),"setup_kind":setup_kind,
                   "stubs":entries,"table_end_exclusive":pc})
 need(TABLE_JUMPS<=computed,"original computed sites identity")
 need(len(tables)==9 and len(seen)==95,"nine exact tables/95 unique stubs")
 result={
   "scope":"original W2 computed arithmetic table structural provenance; synthetic bounded index only",
   "original_w2_code_sha256":sha(code),
   "classified_instruction_starts":len(starts),
   "computed_jump_sites_original_total":len(computed),
   "computed_jump_sites_arithmetic":len(tables),
   "table_stub_instruction_starts_new":len(seen),
   "previous_W2_structural_covered_unique":len(known),
   "combined_W2_structural_with_stub_entries":len(known|seen),
   "previous_global_structural_unique":53689,
   "global_structural_after_stub_entries":53689+len(seen),
   "global_remaining_classified_unreviewed":54544-53689-len(seen),
   "tables":tables,
   "qualifications":["all original table setup bytes exact","all table stubs classified LJMP at exact three-byte alignment",
     "all 95 destination addresses independently classified","all 95 destination instruction starts already in prior structural review",
     "this static reference does not establish producer reachability, selector domain beyond observed stub ranges, or callable ABI"],
   "unresolved_computed_sites":[f"{x:04X}" for x in sorted(computed-TABLE_JUMPS)],
 }
 (opt.out/"private-table-rows.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 aggregate={k:v for k,v in result.items() if k!="tables"}
 aggregate["tables"]=[{k:v for k,v in t.items() if k!="stubs"}|{"unique_stubs":len(t["stubs"])} for t in tables]
 aggregate["private_table_review_sha256"]=sha((opt.out/"private-table-rows.json").read_bytes())
 (opt.out/"summary.json").write_text(json.dumps(aggregate,sort_keys=True,indent=2)+"\n")
 print(json.dumps(aggregate,sort_keys=True))
if __name__=="__main__":main()
