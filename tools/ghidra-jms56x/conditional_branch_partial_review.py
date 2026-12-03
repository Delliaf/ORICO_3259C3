#!/usr/bin/env python3
"""Original P-code anchored review of refused conditional-branch destination
fragments, never a new standalone C function or an inferred dynamic target.
"""
import argparse
from collections import Counter,defaultdict
import json
import os
from pathlib import Path
from callback_recovery_expansion import private_bounded_review
from conditional_branch_island_expansion import previous_covered,EXPECTED
from conditional_review import read_roots,read_plan,derive_overlay,pcode_index
from classified_decompiler import SPECIAL,inventory,flow,COND,need,sha
from direct_jump_island_expansion import checked_report
from power_region_expansion import plan_bodies

EXPECTED_UNIQUE={"w1b0":258,"w1b1":6,"w2":12}
EXPECTED_REVIEW={"w1b0":20,"w1b1":2,"w2":3}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("conditional_private",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    published=checked_report("conditional-branch-island-results.json")
    pins=checked_report("original-decompile-results.json")["views"]
    roots=read_roots(opt.scratch/"owner-decompile.S2gDec")
    stats={}
    for view,(expected_entries,expected_c,expected_new) in EXPECTED.items():
        code,starts,ordinary,prior=previous_covered(view,opt.scratch)
        priorstats=published["views"][view]
        priv=opt.conditional_private/view
        need(sha((priv/"plan.tsv").read_bytes())==priorstats["plan_sha256"],"prior conditional plan pin")
        accepted=plan_bodies(priv/"plan.tsv")
        need(len(accepted)==expected_c,"previous C diagnostics count")
        covered=prior|set().union(*accepted.values())
        need(len(covered)==priorstats["combined_structural_covered_unique"],"previous C structural union")
        candidates=defaultdict(list)
        for pc,(n,_) in sorted(starts.items()):
            if code[pc] not in COND:continue
            for dst,etype in flow(pc,code[pc:pc+n])[0]:
                if etype!="branch" or dst not in starts or dst in prior:continue
                need(pc not in prior,"previously covered source to unreviewed conditional root")
                candidates[dst].append(pc)
        need(len(candidates)==expected_entries,"incoming conditional root count")
        missing=set(candidates)-set(accepted)
        need(len(missing)==EXPECTED_REVIEW[view],"refused conditional root count")
        raw,exits,bodies,refused,_=inventory(code,starts,roots[view]|set(candidates),SPECIAL[view])
        need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary functions changed")
        need(all(bodies[k]==b for k,b in accepted.items()),"new C diagnostic fragment changed")
        need(missing.isdisjoint(bodies.keys()),"refused root unexpectedly accepted as ordinary C")
        records,_=derive_overlay(view,code,starts)
        base=opt.scratch/"owner-decompile.S2gDec/original-plan"/view
        with (base/"export/pcode.tsv").open() as f:index=pcode_index(f,starts,code)
        need(sum(row["operation_count"] for row in index.values())==pins[view]["pcode_ops"],"original pinned P-code count")
        reviews=[];additional=set()
        for pc in sorted(missing):
            row=private_bounded_review(view,pc,starts,raw,exits,records,index)
            row["previous_refusal"]=refused[pc]
            row["original_conditional_incoming_sites"]=candidates[pc]
            row["not_a_callable_function"]=True
            reviews.append(row)
            additional|={m["pc"] for m in row["members"]}-covered
        need(len(additional)==EXPECTED_UNIQUE[view],"additional refused conditional review count")
        out=opt.out/view
        out.mkdir()
        (out/"review.json").write_text(json.dumps({
            "view":view,"entries":reviews,
            "status":"non-executable original P-code diagnostic review; no ordinary return/caller frame inferred",
        },sort_keys=True,indent=2)+"\n")
        boundary=Counter(k for r in reviews for _,k in r["boundaries"])
        summary={
            "conditional_destinations_refused_ordinary_C":len(missing),
            "new_reviewed_unique":len(additional),
            "review_memberships":sum(len(r["members"]) for r in reviews),
            "without_demonstrated_terminal":sum(bool(r["cycle_without_terminal"]) for r in reviews),
            "original_refusal_reasons":dict(sorted(Counter(refused[pc] for pc in missing).items())),
            "boundary_types":dict(sorted(boundary.items())),
            "combined_structural_covered_unique":len(covered|additional),
            "private_review_sha256":sha((out/"review.json").read_bytes()),
            "new_C_fragments":0,"new_verified_semantics":0,
        }
        stats[view]=summary
        (out/"summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
    globalstats={
        "classified_starts":published["global"]["classified_starts"],
        "previous_structural_unique":published["global"]["combined_structural_unique"],
        "conditional_refused_roots_reviewed":sum(x["conditional_destinations_refused_ordinary_C"] for x in stats.values()),
        "additional_structural_unique":sum(x["new_reviewed_unique"] for x in stats.values()),
        "combined_structural_unique":sum(x["combined_structural_covered_unique"] for x in stats.values()),
        "remaining_outside_review":published["global"]["classified_starts"]-sum(x["combined_structural_covered_unique"] for x in stats.values()),
        "new_C_fragments":0,"new_qualified_callable_functions":0,
    }
    need(globalstats["combined_structural_unique"]==globalstats["previous_structural_unique"]+globalstats["additional_structural_unique"],"global structural union")
    result={"scope":"original refused conditional destination P-code review only, no executable C or runtime claim",
            "views":stats,"global":globalstats}
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
