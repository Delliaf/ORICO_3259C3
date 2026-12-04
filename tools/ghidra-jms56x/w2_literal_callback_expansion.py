#!/usr/bin/env python3
"""Read-only W2 original adjacent literal callback pointer provenance and new
ordinary-return C candidate inventory. No executable callback reachability claim.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
from callback_recovery_expansion import private_bounded_review
from conditional_review import read_roots,read_plan,derive_overlay,pcode_index,review_region
from classified_decompiler import SPECIAL,inventory,need,sha
from classified_semantic_flow import conditional_regions
from power_region_expansion import plan_bodies
from w2_callback_prefixes import SITES

HERE=Path(__file__).resolve().parent
VIEW="w2"


def writer_sites(code,starts):
    pairs={s[2] for s in SITES}
    need(pairs=={0x54,0x58,0x5c,0x60,0x68,0x6c} and len(SITES)==9,
         "W2 callback source pair catalog")
    for entry,call,pair,copy,gate,skip in SITES:
        need(call in starts and code[call] in (0x02,0x12) and code[call+1:call+3]==bytes.fromhex("5ae6"),
             "documented direct dispatch transfer")
    out=[]
    for pc,(n,kind) in sorted(starts.items()):
        if n!=3 or starts.get(pc+3,(0,))[0]!=3:continue
        b=code[pc:pc+6]
        if len(b)==6 and b[0]==b[3]==0x75 and b[1] in pairs and b[4]==b[1]+1:
            target=(b[2]<<8)|b[5]
            need(target in starts,"literal points outside classified instruction boundary")
            scope="primary" if kind=="candidate-code" and starts[pc+3][1]=="candidate-code" else "orphan-involved"
            out.append((pc,target,b[1],scope))
    return out


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("historical",type=Path)
    a.add_argument("command_review",type=Path)
    a.add_argument("power_review",type=Path)
    a.add_argument("scheduler_review",type=Path)
    a.add_argument("callback_review",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    pin=json.loads((HERE/"original-decompile-results.json").read_text())["views"][VIEW]
    command=json.loads((HERE/"command-region-expansion-results.json").read_text())
    power=json.loads((HERE/"power-region-expansion-results.json").read_text())
    scheduler=json.loads((HERE/"scheduler-region-expansion-results.json").read_text())
    callback=json.loads((HERE/"callback-recovery-results.json").read_text())["views"][VIEW]
    last=json.loads((HERE/"w1-literal-results.json").read_text())["global"]
    need(sha((opt.command_review/"review.json").read_bytes())==command["new_command_review"]["private_review_sha256"],"command review identity")
    need(sha((opt.power_review/"review.json").read_bytes())==power["private_review_sha256"],"power review identity")
    need(sha((opt.scheduler_review/"plan.tsv").read_bytes())==scheduler["plan_sha256"],"scheduler identity")
    need(sha((opt.callback_review/"review.json").read_bytes())==callback["private_review_sha256"],"callback review identity")
    need(sha((opt.callback_review/"plan.tsv").read_bytes())==callback["plan_sha256"],"callback plan identity")
    d=opt.scratch/"original-plan"/VIEW
    code,starts,ordinary=read_plan(d,VIEW,pin)
    hist=json.loads((opt.historical/"w2.json").read_text())["regions"]
    cr=json.loads((opt.command_review/"review.json").read_text())
    pr=json.loads((opt.power_review/"review.json").read_text())
    lr=json.loads((opt.callback_review/"review.json").read_text())
    baseline=set().union(*ordinary.values(),*(b for p in (opt.command_review,opt.power_review,opt.scheduler_review,opt.callback_review)
                                               for b in plan_bodies(p/"plan.tsv").values()))
    prior_cond={i["pc"] for r in hist+cr["conditional"]+lr["conditional"] for i in r["members"]}
    prior_partial={i["pc"] for r in cr["partial"]+pr["partial"]+lr["partial"] for i in r["members"]}
    known=baseline|prior_cond|prior_partial
    need(len(known)==callback["total_with_partial_unique"],"previous W2 coverage identity")
    sites=writer_sites(code,starts)
    primary=[x for x in sites if x[3]=="primary"]
    orphan=[x for x in sites if x[3]=="orphan-involved"]
    need((len(primary),len(orphan),len(sites))==(374,14,388),"historical primary plus orphan producer counts")
    need(len({(p,t) for _,t,p,_ in primary})==178,"historical pair-specific literal targets")
    targets={t for _,t,_,_ in sites}
    need(len(targets)==182,"all-classified literal target union")
    eligible=targets-known
    raw,exits,bodies,refused,_=inventory(code,starts,read_roots(opt.scratch)[VIEW]|eligible,SPECIAL[VIEW])
    need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary functions changed")
    new={pc:bodies[pc] for pc in sorted(eligible&bodies.keys())}
    need(len(new)==108,"new ordinary candidate count")
    records,_=derive_overlay(VIEW,code,starts)
    cond,rejected=conditional_regions(code,starts,read_roots(opt.scratch)[VIEW]|eligible,SPECIAL[VIEW],records)
    new_cond={pc:cond[pc] for pc in sorted(eligible&cond.keys())}
    need(not new_cond,"unexpected conditional qualification")
    with (d/"export/pcode.tsv").open() as f:
        index=pcode_index(f,starts,code)
    need(sum(row["operation_count"] for row in index.values())==pin["pcode_ops"],"historical P-code operation count")
    partial,deferred=[],[]
    for pc in sorted(eligible-new.keys()):
        try:
            partial.append(private_bounded_review(VIEW,pc,starts,raw,exits,records,index))
        except ValueError as exc:
            deferred.append({"entry":pc,"reason":str(exc),"status":"deferred-no-coverage"})
    need(len(eligible)==len(new)+len(partial)+len(deferred),"literal root partition")
    ni=set().union(*new.values())
    pi={i["pc"] for r in partial for i in r["members"]}
    after_ordinary=baseline|ni
    after_cond=after_ordinary|prior_cond
    after=after_cond|prior_partial|pi
    review={"scope":"new W2 literal callback roots non-executable structural review only",
            "conditional":[],"partial":partial,"deferred":deferred}
    (opt.out/"review.json").write_text(json.dumps(review,sort_keys=True,indent=2)+"\n")
    rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
    rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(body))) for pc,body in new.items())
    (opt.out/"plan.tsv").write_text("\n".join(rows)+"\n")
    (opt.out/"code.bin").write_bytes(code)
    shutil.copyfile(d/"raw-edges.tsv",opt.out/"raw-edges.tsv")
    stat={
        "paired_writer_sites_primary":len(primary),
        "paired_writer_sites_orphan_involved":len(orphan),
        "distinct_literal_targets_per_pair_primary":178,
        "distinct_literal_targets_all":len(targets),
        "target_roots_previously_covered":len(targets&known),
        "eligible_new_roots":len(eligible),
        "new_ordinary_entries":len(new),
        "new_ordinary_memberships":sum(map(len,new.values())),
        "new_ordinary_unique":len(ni-baseline),
        "new_ordinary_over_prior_all":len(ni-known),
        "new_conditional_entries":0,
        "new_partial_entries":len(partial),
        "new_partial_unique":len(pi-(known|ni)),
        "deferred_entries":len(deferred),
        "partial_boundary_types":dict(sorted(Counter(k for r in partial for _,k in r["boundaries"]).items())),
        "prior_total_unique":len(known),
        "total_ordinary_unique":len(after_ordinary),
        "total_ordinary_conditional_unique":len(after_cond),
        "total_with_partial_unique":len(after),
        "plan_sha256":sha((opt.out/"plan.tsv").read_bytes()),
        "private_review_sha256":sha((opt.out/"review.json").read_bytes()),
        "provenance":"documented W2 six IRAM high+low pairs from actual 5AE6 dispatch, classified adjacent MOV high then low, including14 orphan-involved sites",
    }
    (opt.out/"summary.json").write_text(json.dumps(stat,sort_keys=True,indent=2)+"\n")
    result={"scope":"original W2 literal callback roots only, no runtime or semantic equivalence",
        "w2":stat,
        "global":{
            "classified_starts":last["classified_starts"],
            "ordinary_c_regions":last["ordinary_c_regions"]+stat["new_ordinary_entries"],
            "ordinary_unique":last["ordinary_unique"]+stat["new_ordinary_unique"],
            "ordinary_conditional_unique":last["ordinary_conditional_unique"]+stat["total_ordinary_conditional_unique"]-callback["total_ordinary_conditional_unique"],
            "including_partial_unique":last["including_partial_unique"]+stat["total_with_partial_unique"]-callback["total_with_partial_unique"],
        }}
    (opt.out/"global.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
