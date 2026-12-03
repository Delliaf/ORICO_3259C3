#!/usr/bin/env python3
"""Original-only 8051 classified-start provenance gaps after W2 table/5AE6 review.

Produces NO new coverage, NO invented callable roots, and no dynamic call
targets. It enumerates exact remaining original classified starts, incoming
direct successors, zero-inbound candidate islands and strong research priorities.
"""
import argparse,json,os
from collections import Counter,defaultdict
from pathlib import Path
from conditional_branch_island_expansion import previous_covered
from direct_jump_island_expansion import checked_report
from classified_decompiler import flow,need,sha
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
EXPECTED_LEFT={"w1b0":514,"w1b1":137,"w2":94}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 opt=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in CI")
 os.umask(0o077)
 opt.out.mkdir(mode=0o700,exist_ok=False)
 tables=checked_report("w2-arithmetic-table-results.json")
 post=checked_report("w2-trampoline-postcall-results.json")
 need(tables["static_inventory"]["global_structural_after_stub_entries"]==53784,"original9 arithmetic tables pin")
 need(post["combined_global_structural_unique"]==53799,"post trampoline continuation pin")
 summary={}
 alltotal=0
 for view in ("w1b0","w1b1","w2"):
    code,starts,ordinary,old=previous_covered(view,opt.scratch)
    condreport=checked_report("conditional-branch-island-results.json")["views"][view]
    condpath=opt.scratch/"cond-islands.UdeWvd/result"/view/"plan.tsv"
    need(sha(condpath.read_bytes())==condreport["plan_sha256"],"conditional C plan pin")
    cb=plan_bodies(condpath)
    partial=opt.scratch/"cond-partials.EFGB6A/result"/view/"review.json"
    ps=checked_report("conditional-branch-partial-results.json")["views"][view]
    need(sha(partial.read_bytes())==ps["private_review_sha256"],"conditional P-code private pin")
    rr=json.loads(partial.read_text())["entries"]
    covered=old|set().union(*cb.values())|{i["pc"] for r in rr for i in r["members"]}
    if view=="w2":
        original=opt.scratch/"w2-arithmetic.yQe0T6/result/private-table-rows.json"
        need(sha(original.read_bytes())==tables["static_inventory"]["private_table_review_sha256"],"table pin")
        stub={r["stub_pc"] for t in json.loads(original.read_text())["tables"] for r in t["stubs"]}
        need(len(stub)==95,"new stub uniqueness")
        covered|=stub
        newer=opt.scratch/"w2-post5ae6.8CroFe/result/review.json"
        need(sha(newer.read_bytes())==post["private_original_Pcode_review_sha256"],"post trampoline private pin")
        p=json.loads(newer.read_text())["entries"]
        covered|={i["pc"] for r in p for i in r["members"]}
    expected_known={"w1b0":20397,"w1b1":4133,"w2":29269}[view]
    need(len(covered)==expected_known,"coverage union identity")
    missing=set(starts)-covered
    need(len(missing)==EXPECTED_LEFT[view],"remaining original classified start count")
    incoming=defaultdict(list)
    for pc,(n,klass) in starts.items():
        edges,end=flow(pc,code[pc:pc+n])
        for dst,kind in edges:
            if dst in starts:
                incoming[dst].append((pc,kind))
    categories=Counter()
    for pc in missing:
        inp=incoming[pc]
        if not inp:categories["no_direct_classified_inbound"]+=1
        if inp and all(src in missing for src,_ in inp):categories["only_other_remaining_inbound"]+=1
        if any(src in covered for src,_ in inp):categories["has_previously_reviewed_inbound"]+=1
        if any(src in covered and kind=="barrier" for src,kind in inp):categories["reviewed_source_opaque_barrier"]+=1
        categories["original_classification_"+starts[pc][1]]+=1
        op=code[pc]
        if op==0x22:categories["RET"]+=1
        if op==0x32:categories["RETI"]+=1
        if op==0x73:categories["computed_JMP"]+=1
        if op==0x02:categories["LJMP"]+=1
    runs=[];last=[]
    for pc in sorted(missing):
        if last and pc!=last[-1]+starts[last[-1]][0]:
            runs.append(last)
            last=[]
        last.append(pc)
    if last:runs.append(last)
    top=sorted(runs,key=lambda a:(-len(a),a[0]))[:12]
    # The RESET/ISR vector addresses are only ISA candidates in the original
    # machine-code view; actual Mask ROM, hardware vector delivery is unknown.
    vectors=[pc for pc in (0x0000,0x0003,0x000b,0x0013,0x001b,0x0023,0x002b,0x0033,0x003b)
             if pc in missing and code[pc]==0x02]
    detail={
       "view":view,
       "classified_starts":len(starts),
       "previous_structural_covered_unique":len(covered),
       "remaining_unique":len(missing),
       "original_incoming_edge_categories":dict(sorted(categories.items())),
       "separate_contiguous_original_instruction_runs":len(runs),
       "largest_contiguous_unreviewed_runs":[{
          "first_cpu_pc":f"{x[0]:04X}","last_cpu_pc":f"{x[-1]:04X}","classified_starts":len(x),
          "first_opcode_hex":f"{code[x[0]]:02X}",
          "first_start_classification":starts[x[0]][1],
          "direct_classified_inbound_to_first":len(incoming[x[0]]),
          "actual_entry_reachability":"unproven",
        } for x in top],
       "original_ISA_possible_vector_heads":[f"{x:04X}" for x in vectors],
       "limitations":["No original classified incoming is not proof of unreachable code; indirect JMP/ROM/ISR/stack-return can supply entry",
          "Original instruction classification is not real runtime reachability, callable C ABI or hardware vector delivery",
          "No new P-code or Ghidra C export generated by this triage; remains a negative-evidence register"]
    }
    (opt.out/f"{view}-private-root-provenance.json").write_text(json.dumps({
        **detail,
        "remaining_original_instruction_starts":[f"{x:04X}" for x in sorted(missing)],
        "zero_incoming_original_starts":[f"{x:04X}" for x in sorted(missing) if not incoming[x]],
    },sort_keys=True,indent=2)+"\n")
    summary[view]=detail
    alltotal+=len(missing)
 need(alltotal==745,"global remaining count")
 aggregate={
   "scope":"original classified 8051 W1b0/W1b1/W2 entry provenance gaps after table and trampoline reviews",
   "classified_starts_global":54544,
   "structural_covered_global":54544-alltotal,
   "unreviewed_original_classified_starts":alltotal,
   "views":summary,
   "work_priorities":[
     "W1b0: seek original native/ROM/stack/call provenance for separately classified zero-inbound islands, especially multiinstruction 792A/9D22/467D",
     "W1b1: verify isolated-ret and 1AF8 contiguous regions against original boot/secondary callbacks before creating callable C",
     "W2: resolve B748/C922/D042 owners, XDATA or call-frame contexts, plus actual interrupt-vector and orphan classifications",
     "Across all views: retain 8051 reset/vector ISA hypothesis separate from verified silicon Mask ROM and IRQ source delivery"
   ],
   "new_C_fragments":0,"new_semantic_qualifications":0,"new_structural_coverage":0,
 }
 (opt.out/"summary.json").write_text(json.dumps(aggregate,sort_keys=True,indent=2)+"\n")
 print(json.dumps(aggregate,sort_keys=True))
if __name__=="__main__":main()
