#!/usr/bin/env python3
"""Actual original W2 post-5AE6 CALL continuation P-code review.

Four original classified LCALL 5AE6 instructions have a barrier edge to their
next original instruction, not a validated ordinary return from the helper.
Preserve the bar and hypothetical continuation; never call it runtime-reachable
or invent a call-frame/ROM ABI/USB interrupt completion.
"""
import argparse,json,os
from pathlib import Path

from callback_recovery_expansion import private_bounded_review
from conditional_branch_island_expansion import previous_covered
from conditional_review import read_roots,derive_overlay,pcode_index
from classified_decompiler import SPECIAL,inventory,flow,need,sha
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
SITES={0x6a80:0x6a83,0x771a:0x771d,0x7a12:0x7a15,0xd232:0xd235}
EXPECTED_ADDITIONAL={0x6a83:6,0x771d:5,0x7a15:1,0xd235:3}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 opt=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in CI")
 os.umask(0o077)
 opt.out.mkdir(mode=0o700,exist_ok=False)
 v="w2"
 code,starts,ordinary,old=previous_covered(v,opt.scratch)
 cond_report=json.loads((HERE/"conditional-branch-island-results.json").read_text())["views"][v]
 condplan=opt.scratch/"cond-islands.UdeWvd/result/w2/plan.tsv"
 need(sha(condplan.read_bytes())==cond_report["plan_sha256"],"previous conditional C pin")
 cond=plan_bodies(condplan)
 review=opt.scratch/"cond-partials.EFGB6A/result/w2/review.json"
 review_report=json.loads((HERE/"conditional-branch-partial-results.json").read_text())["views"][v]
 need(sha(review.read_bytes())==review_report["private_review_sha256"],"previous conditional review pin")
 rr=json.loads(review.read_text())["entries"]
 static=json.loads((HERE/"w2-arithmetic-table-results.json").read_text())
 private=opt.scratch/"w2-arithmetic.yQe0T6/result/private-table-rows.json"
 need(sha(private.read_bytes())==static["static_inventory"]["private_table_review_sha256"],
      "computed original table pin")
 tables=json.loads(private.read_text())["tables"]
 stubs={r["stub_pc"] for t in tables for r in t["stubs"]}
 need(len(stubs)==95,"original indexed JMP stub count")
 known=old|set().union(*cond.values())|{i["pc"] for r in rr for i in r["members"]}|stubs
 need(len(known)==29254,"previous W2 structural union")
 roots=read_roots(opt.scratch/"owner-decompile.S2gDec")[v]
 raw,exits,bodies,refused,_=inventory(code,starts,roots|set(SITES.values()),SPECIAL[v])
 records,_=derive_overlay(v,code,starts)
 d=opt.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pin=json.loads((HERE/"original-decompile-results.json").read_text())["views"][v]
 with (d/"export/pcode.tsv").open() as f:index=pcode_index(f,starts,code)
 need(sum(row["operation_count"] for row in index.values())==pin["pcode_ops"],"original pinned P-code")
 entries=[];additional=set()
 for call,root in sorted(SITES.items()):
    need(code[call:call+3]==bytes.fromhex("125ae6"),"original direct LCALL 5AE6 bytes")
    need(root==call+3 and root in starts,"immediate original classified continuation")
    need(root not in known,"continuation already claimed as reviewed")
    need((root,"barrier") in flow(call,code[call:call+3])[0],"original 5AE6 CALL stop/boundary")
    item=private_bounded_review(v,root,starts,raw,exits,records,index)
    item["original_source_call"]=call
    item["original_call_target"]=0x5ae6
    item["original_boundary_kind"]="barrier; no normal return / actual callback ingress proven"
    item["call_frame_and_side_effects"]="unknown"
    item["source_status"]="post-5AE6 hypothetical conditional continuation, P-code review only"
    item["plain_ordinary_ret_shape_beyond_boundary"]=root in bodies
    new={m["pc"] for m in item["members"]}-known
    need(len(new)==EXPECTED_ADDITIONAL[root],"new per-root P-code starts")
    additional|=new
    entries.append(item)
 need(len(additional)==15,"additional distinct post-trampoline structural starts")
 result={
   "scope":"original post-LCALL 5AE6 continuation P-code review, not proved runtime arrival",
   "reviewed_sites":len(SITES),
   "new_reviewed_unique":len(additional),
   "prior_W2_reviewed_unique":len(known),
   "combined_W2_reviewed_unique":len(known|additional),
   "prior_global_structural_unique":static["static_inventory"]["global_structural_after_stub_entries"],
   "combined_global_structural_unique":static["static_inventory"]["global_structural_after_stub_entries"]+len(additional),
   "global_remaining_unreviewed":54544-static["static_inventory"]["global_structural_after_stub_entries"]-len(additional),
   "origin_calls":{"6A80":"6A83","771A":"771D","7A12":"7A15","D232":"D235"},
   "actual_original_5AE6_call_bytes":"12 5A E6",
   "ordinary_ret_shape_continuations":sum(bool(row["plain_ordinary_ret_shape_beyond_boundary"]) for row in entries),
   "new_callable_C":0,"new_semantic_equivalence":0,
   "limitations":["LCALL 5AE6 has an opaque computed-target/return mechanism; no original normal return or real callback delivery proven",
      "Continuation structural review only, not executable C equivalence or physical USB/SATA confirmation",
      "Original W2 IRAM/stack/PSW context and computed callback ingress remain unknown"]
 }
 (opt.out/"review.json").write_text(json.dumps({"entries":entries,"status":result["scope"]},sort_keys=True,indent=2)+"\n")
 result["private_original_Pcode_review_sha256"]=sha((opt.out/"review.json").read_bytes())
 (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
