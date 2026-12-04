#!/usr/bin/env python3
"""Verify original W1 adjacent MOV callback-pointer producers and export new
ordinary-return roots; preserve conditional/computed flows as private reviews.

Literal target provenance is structural. It does NOT prove execution or that
the producer/consumer pair is reachable as an actual asynchronous callback.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil

from callback_recovery_expansion import private_bounded_review
from conditional_review import read_roots, read_plan, derive_overlay, pcode_index, review_region
from classified_decompiler import SPECIAL, inventory, need, sha
from classified_semantic_flow import conditional_regions
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
VIEWS={"w1b0": (81,58,52,3),"w1b1":(31,20,19,0)}


def literal_targets(code, starts):
    sites=[]
    for pc,(n,_) in sorted(starts.items()):
        if n!=3 or starts.get(pc+3,(0,))[0]!=3:
            continue
        b=code[pc:pc+6]
        if len(b)==6 and b[0]==b[3]==0x75 and b[1] in (0xA3,0xB3) and b[4]==b[1]-1:
            t=(b[2]<<8)|b[5]
            need(t in starts,"literal pointer outside classified instruction boundary")
            sites.append((pc,t,b[1]))
    return sites


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("historical",type=Path)
    a.add_argument("previous_review",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    pin=json.loads((HERE/"original-decompile-results.json").read_text())["views"]
    latest=json.loads((HERE/"callback-recovery-results.json").read_text())["views"]
    roots=read_roots(opt.scratch)
    summaries={}
    for v,(sites_expected,targets_expected,ordinary_expected,cond_expected) in VIEWS.items():
        d=opt.scratch/"original-plan"/v
        code,starts,ordinary=read_plan(d,v,pin[v])
        prior=json.loads((opt.previous_review/v/"review.json").read_text())
        need(sha((opt.previous_review/v/"review.json").read_bytes())==latest[v]["private_review_sha256"],"previous review identity")
        need(sha((opt.previous_review/v/"plan.tsv").read_bytes())==latest[v]["plan_sha256"],"previous plan identity")
        historical=json.loads((opt.historical/f"{v}.json").read_text())["regions"]
        baseline=set().union(*ordinary.values(),*plan_bodies(opt.previous_review/v/"plan.tsv").values())
        prior_cond={i["pc"] for r in historical+prior["conditional"] for i in r["members"]}
        prior_partial={i["pc"] for r in prior["partial"] for i in r["members"]}
        known=baseline|prior_cond|prior_partial
        need(len(known)==latest[v]["total_with_partial_unique"],"previous coverage identity")
        sites=literal_targets(code,starts)
        targets={t for _,t,_ in sites}
        need((len(sites),len(targets))==(sites_expected,targets_expected),"literal producer inventory")
        eligible=targets-known
        raw,exits,bodies,refused,_=inventory(code,starts,roots[v]|eligible,SPECIAL[v])
        need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary bodies changed")
        new={pc:bodies[pc] for pc in sorted(eligible&bodies.keys())}
        need(len(new)==ordinary_expected,"ordinary count")
        records,_=derive_overlay(v,code,starts)
        cond,rejected=conditional_regions(code,starts,roots[v]|eligible,SPECIAL[v],records)
        new_cond={pc:cond[pc] for pc in sorted(eligible&cond.keys())}
        need(len(new_cond)==cond_expected,"conditional count")
        out=opt.out/v
        out.mkdir()
        with (d/"export/pcode.tsv").open() as pcode:
            index=pcode_index(pcode,starts,code)
        need(sum(row["operation_count"] for row in index.values())==pin[v]["pcode_ops"],"P-code count")
        reviews=[review_region(v,pc,b,u,raw,exits,records,index)
                 for pc,(b,u) in new_cond.items()]
        partial, deferred=[],[]
        for pc in sorted(eligible-new.keys()-new_cond.keys()):
            try:
                partial.append(private_bounded_review(v,pc,starts,raw,exits,records,index))
            except ValueError as exc:
                deferred.append({"entry":pc,"reason":str(exc),"status":"deferred-no-coverage"})
        need(len(eligible)==len(new)+len(new_cond)+len(partial)+len(deferred),"literal root partition")
        ni=set().union(*new.values()) if new else set()
        ci={i["pc"] for r in reviews for i in r["members"]}
        pi={i["pc"] for r in partial for i in r["members"]}
        after_ordinary=baseline|ni
        after_cond=after_ordinary|prior_cond|ci
        after=after_cond|prior_partial|pi
        review={"scope":"new W1 literal callback candidate structural review only",
                "conditional":reviews,"partial":partial,"deferred":deferred}
        (out/"review.json").write_text(json.dumps(review,sort_keys=True,indent=2)+"\n")
        rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
        rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(body))) for pc,body in new.items())
        (out/"plan.tsv").write_text("\n".join(rows)+"\n")
        (out/"code.bin").write_bytes(code)
        shutil.copyfile(d/"raw-edges.tsv",out/"raw-edges.tsv")
        stats={
            "literal_producer_sites":len(sites),
            "unique_literal_targets":len(targets),
            "target_roots_previously_covered":len(targets&known),
            "eligible_new_roots":len(eligible),
            "new_ordinary_entries":len(new),
            "new_ordinary_memberships":sum(map(len,new.values())),
            "new_ordinary_unique":len(ni-baseline),
            "new_ordinary_over_prior_all":len(ni-known),
            "new_conditional_entries":len(reviews),
            "new_conditional_unique":len(ci-(known|ni)),
            "new_partial_entries":len(partial),
            "new_partial_unique":len(pi-(known|ni|ci)),
            "deferred_entries":len(deferred),
            "partial_boundary_types":dict(sorted(Counter(k for r in partial for _,k in r["boundaries"]).items())),
            "prior_total_unique":len(known),
            "total_ordinary_unique":len(after_ordinary),
            "total_ordinary_conditional_unique":len(after_cond),
            "total_with_partial_unique":len(after),
            "plan_sha256":sha((out/"plan.tsv").read_bytes()),
            "private_review_sha256":sha((out/"review.json").read_bytes()),
            "provenance":"adjacent original classified MOV direct,#imm high then low, SFR A3/A2 or B3/B2; no dynamic/IRQ execution claim",
        }
        summaries[v]=stats
        (out/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    prev=json.loads((HERE/"callback-recovery-results.json").read_text())["global"]
    result={"scope":"original W1 literal callback roots only, structural evidence not semantic equivalence",
            "views":summaries,
            "global":{
                "classified_starts":prev["classified_starts"],
                "ordinary_c_regions":prev["ordinary_c_regions"]+sum(x["new_ordinary_entries"] for x in summaries.values()),
                "ordinary_unique":prev["ordinary_unique"]+sum(x["new_ordinary_unique"] for x in summaries.values()),
                "ordinary_conditional_unique":prev["ordinary_conditional_unique"]+sum(x["total_ordinary_conditional_unique"]-latest[v]["total_ordinary_conditional_unique"] for v,x in summaries.items()),
                "including_partial_unique":prev["including_partial_unique"]+sum(x["total_with_partial_unique"]-latest[v]["total_with_partial_unique"] for v,x in summaries.items()),
            }}
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
