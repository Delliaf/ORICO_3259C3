#!/usr/bin/env python3
"""Original P-code anchored review of strictly refused direct-jump diagnostic roots.

Retain raw computed/RETI/opaque boundaries, no invented C, call frame or IRQ
meaning. A graph with no terminating edge is marked cycle_without_terminal.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path

from callback_recovery_expansion import private_bounded_review
from conditional_review import read_roots,read_plan,derive_overlay,pcode_index
from direct_jump_island_expansion import previous,EXPECT,checked_report
from classified_decompiler import SPECIAL,inventory,flow,need,sha
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
EXPECTED_ADDITIONS={"w1b0":458,"w1b1":222,"w2":181}
EXPECTED_REFUSED={"w1b0":21,"w1b1":16,"w2":11}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("jump_island_private",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private output cannot be created in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    pins=checked_report("original-decompile-results.json")["views"]
    published=checked_report("direct-jump-island-results.json")
    roots=read_roots(opt.scratch/"owner-decompile.S2gDec")
    stats={}
    for v,(expected_jumps,expected_c) in EXPECT.items():
        d=opt.scratch/"owner-decompile.S2gDec/original-plan"/v
        code,starts,ordinary=read_plan(d,v,pins[v])
        prevc,prevreviews,_=previous(v,opt.scratch)
        priorbase=set().union(*ordinary.values(),*(b for p in prevc for b in p.values()))
        priorknown=priorbase|{i["pc"] for rr in prevreviews for i in rr["members"]}
        need(len(priorknown)=={"w1b0":14444,"w1b1":3476,"w2":27336}[v],"prior root coverage")
        plan=opt.jump_island_private/v/"plan.tsv"
        need(sha(plan.read_bytes())==published["views"][v]["plan_sha256"],"previous diagnostic plan pin")
        accepted=plan_bodies(plan)
        need(len(accepted)==expected_c,"previous Ghidra C fragment count")
        accepted_coverage=set().union(*accepted.values())
        need(len(accepted_coverage-priorknown)==published["views"][v]["new_unique_over_previous_covered"],"previous diagnostic coverage")
        known=priorknown|accepted_coverage
        direct=set()
        for pc,(n,_) in sorted(starts.items()):
            op=code[pc]
            if op!=2 and op!=0x80 and op&31!=1:continue
            edges,end=flow(pc,code[pc:pc+n])
            need(len(edges)==1 and edges[0][1]=="branch","original direct jump decoding")
            target=edges[0][0]
            if target not in starts or target in priorknown or target==pc+n:continue
            need(pc not in priorknown,"previously covered direct jump source contradiction")
            direct.add(target)
        need(len(direct)==expected_jumps and set(accepted)<=direct,"source jump target identity")
        raw,exits,bodies,refused,_=inventory(code,starts,roots[v]|direct,SPECIAL[v])
        need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary functions changed")
        need(all(bodies[k]==b for k,b in accepted.items()),"previous C fragments changed")
        missing=direct-set(accepted)
        need(len(missing)==EXPECTED_REFUSED[v],"refused root count")
        need(missing.isdisjoint(bodies),"refused roots promoted unexpectedly")
        records,_=derive_overlay(v,code,starts)
        with (d/"export/pcode.tsv").open() as f:index=pcode_index(f,starts,code)
        need(sum(row["operation_count"] for row in index.values())==pins[v]["pcode_ops"],"original pinned P-code count")
        reviews=[]
        for pc in sorted(missing):
            row=private_bounded_review(v,pc,starts,raw,exits,records,index)
            need(row["entry"]==pc and row["status"]=="partial-structural-review-only",
                 "refused review identity")
            row["previous_refusal"]=refused[pc]
            row["not_a_callable_function"]=True
            reviews.append(row)
        newly_reviewed={i["pc"] for r in reviews for i in r["members"]}
        additional=newly_reviewed-known
        need(len(additional)==EXPECTED_ADDITIONS[v],"new structural review coverage")
        boundary=Counter(k for r in reviews for _,k in r["boundaries"])
        summary={
            "classification":"P-code anchored review of originally refused direct jump roots; never executable C",
            "previous_refused_diagnostic_roots":len(missing),
            "partial_review_completed":len(reviews),
            "cycle_without_terminal":sum(bool(r["cycle_without_terminal"]) for r in reviews),
            "review_memberships":sum(len(r["members"]) for r in reviews),
            "review_unique_in_view":len(newly_reviewed),
            "review_unique_additional_over_all_previous":len(additional),
            "boundary_types":dict(sorted(boundary.items())),
            "original_refusal_reasons":dict(sorted(Counter(refused[pc] for pc in missing).items())),
            "combined_structural_covered_unique":len(known|newly_reviewed),
            "private_review_sha256":None,
        }
        out=opt.out/v
        out.mkdir()
        (out/"review.json").write_text(json.dumps({"view":v,"entries":reviews,"notes":"original P-code indexed, no call or ABI proof"},sort_keys=True,indent=2)+"\n")
        summary["private_review_sha256"]=sha((out/"review.json").read_bytes())
        (out/"summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
        stats[v]=summary
    old=published["global"]
    total=old["combined_structural_unique"]+sum(s["review_unique_additional_over_all_previous"] for s in stats.values())
    result={
       "scope":"original refused jump roots P-code review only, no new C or semantic claims",
       "views":stats,
       "global":{
           "classified_starts":old["classified_starts"],
           "prior_structural_unique":old["combined_structural_unique"],
           "partial_review_roots":sum(s["partial_review_completed"] for s in stats.values()),
           "partial_review_additional_unique":sum(s["review_unique_additional_over_all_previous"] for s in stats.values()),
           "combined_structural_unique":total,
           "remaining_classified_outside_review":old["classified_starts"]-total,
           "new_c_functions":0,
           "new_c_fragments":0,
           "previous_callable_candidates":old["previous_proven_callable_candidates"],
           "previous_diagnostic_fragments":old["new_diagnostic_fragment_entries"],
       },
    }
    need(total==sum(s["combined_structural_covered_unique"] for s in stats.values()),"global union")
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
