#!/usr/bin/env python3
"""Read-only original direct LCALL/ACALL target P-code review after jump islands.

Previously refused original callable *syntax* targets remain review-only:
special inline helper, no RET path or computed branch is not normal C ABI.
No firmware code mutation, no claimed runtime or target build.
"""
import argparse
from collections import Counter,defaultdict
import json
import os
from pathlib import Path

from callback_recovery_expansion import private_bounded_review
from conditional_review import read_roots,read_plan,derive_overlay,pcode_index
from direct_jump_island_expansion import previous,EXPECT,checked_report
from classified_decompiler import SPECIAL,inventory,flow,need,sha
from power_region_expansion import plan_bodies

EXPECTED_ROOTS={"w1b0":5,"w1b1":3,"w2":7}
EXPECTED_NEW={"w1b0":227,"w1b1":108,"w2":66}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("jump_island_private",type=Path)
    a.add_argument("jump_partial_private",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","owner-private inputs unavailable in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    pin=checked_report("original-decompile-results.json")["views"]
    jumps=checked_report("direct-jump-island-results.json")
    partial=checked_report("direct-jump-partial-results.json")
    originalroots=read_roots(opt.scratch/"owner-decompile.S2gDec")
    summaries={}
    for v in EXPECT:
        d=opt.scratch/"owner-decompile.S2gDec/original-plan"/v
        code,starts,ordinary=read_plan(d,v,pin[v])
        prevc,prevreviews,_=previous(v,opt.scratch)
        priorbase=set().union(*ordinary.values(),*(b for p in prevc for b in p.values()))
        priorreview={i["pc"] for rr in prevreviews for i in rr["members"]}
        need(len(priorbase|priorreview)=={"w1b0":14444,"w1b1":3476,"w2":27336}[v],"prior coverage identity")
        jumpplan=opt.jump_island_private/v/"plan.tsv"
        need(sha(jumpplan.read_bytes())==jumps["views"][v]["plan_sha256"],"jump diagnostic plan")
        diag=plan_bodies(jumpplan)
        need(len(diag)==jumps["views"][v]["new_diagnostic_c_candidates"],"jump diag count")
        prevpart=opt.jump_partial_private/v/"review.json"
        need(sha(prevpart.read_bytes())==partial["views"][v]["private_review_sha256"],"jump review digest")
        jrev=json.loads(prevpart.read_text())["entries"]
        known=priorbase|priorreview|set().union(*diag.values())|{i["pc"] for rr in jrev for i in rr["members"]}
        need(len(known)==partial["views"][v]["combined_structural_covered_unique"],"recent unique coverage")
        caller=defaultdict(list)
        for pc,(n,_) in sorted(starts.items()):
            edges,end=flow(pc,code[pc:pc+n])
            for t,kind in edges:
                if kind=="call" and t in starts and t not in known:
                    caller[t].append(pc)
        need(len(caller)==EXPECTED_ROOTS[v],"unreviewed direct call target count")
        raw,exits,bodies,refused,_=inventory(code,starts,originalroots[v],SPECIAL[v])
        need(all(bodies[k]==b for k,b in ordinary.items()),"previous ordinary root changed")
        need(not (set(caller)&bodies.keys()),"unexpected ordinary return root promotion")
        records,_=derive_overlay(v,code,starts)
        with (d/"export/pcode.tsv").open() as f:index=pcode_index(f,starts,code)
        need(sum(row["operation_count"] for row in index.values())==pin[v]["pcode_ops"],"original pinned P-code")
        records_out=[];new=set()
        for pc,refs in sorted(caller.items()):
            rec=private_bounded_review(v,pc,starts,raw,exits,records,index)
            rec["previous_refusal"]=refused[pc]
            rec["original_direct_callers"]=refs
            rec["ordinary_callable_function"]=False
            records_out.append(rec)
            new|={i["pc"] for i in rec["members"]}-known
        need(len(new)==EXPECTED_NEW[v],"direct call reviewed instructions")
        out=opt.out/v
        out.mkdir()
        (out/"review.json").write_text(json.dumps({
            "view":v,"entries":records_out,
            "status":"non-executable direct-call-refused P-code review; caller frame/context unknown",
        },sort_keys=True,indent=2)+"\n")
        boundaries=Counter(k for r in records_out for _,k in r["boundaries"])
        summary={
            "original_unreviewed_direct_call_target_roots":len(caller),
            "original_direct_caller_sites":sum(len(r) for r in caller.values()),
            "reviewed_refused_roots":len(records_out),
            "memberships":sum(len(r["members"]) for r in records_out),
            "new_reviewed_unique":len(new),
            "without_demonstrated_terminal":sum(bool(r["cycle_without_terminal"]) for r in records_out),
            "refusal_reasons":dict(sorted(Counter(refused[t] for t in caller).items())),
            "boundary_types":dict(sorted(boundaries.items())),
            "combined_structural_unique":len(known|new),
            "private_review_sha256":sha((out/"review.json").read_bytes()),
            "new_c_functions":0,
            "special_inline_helpers_not_promoted_to_C":True,
        }
        summaries[v]=summary
        (out/"summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
    globalstats={
        "classified_starts":partial["global"]["classified_starts"],
        "previous_structural_unique":partial["global"]["combined_structural_unique"],
        "reviewed_refused_call_roots":sum(s["reviewed_refused_roots"] for s in summaries.values()),
        "additional_structural_unique":sum(s["new_reviewed_unique"] for s in summaries.values()),
        "combined_structural_unique":sum(s["combined_structural_unique"] for s in summaries.values()),
        "previous_rooted_C_candidates":jumps["global"]["previous_proven_callable_candidates"],
        "previous_diagnostic_C_fragments":jumps["global"]["new_diagnostic_fragment_entries"],
        "new_C_fragments":0,
        "new_semantic_qualifications":0,
    }
    need(globalstats["combined_structural_unique"]==globalstats["previous_structural_unique"]+globalstats["additional_structural_unique"],"global union")
    result={"scope":"refused ORIGINAL direct CALL root P-code review with explicit limits; no runnable C",
            "views":summaries,
            "global":globalstats}
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
