#!/usr/bin/env python3
"""Read-only expansion of already evidenced power-management entry coverage.

Outputs private review metadata and a plan for the existing Ghidra export.
No firmware changes, hardware execution, or inferred physical state.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
from conditional_review import read_roots, read_plan, derive_overlay, pcode_index
from classified_decompiler import SPECIAL, inventory, need, sha
from command_region_expansion import bounded_region

HERE = Path(__file__).resolve().parent
VIEW = "w2"
# Existing documented stock paths from CLASSIC EXP02 and DIAG.8g-k.
GROUPS = {
    "timer": [0x6a76,0x6a99,0x6b37,0x8da3,0x7cdd,0xd912,0xd921],
    "idle_scheduling": [0xb82a,0xd38b,0xdd9a,0xc27d,0xc329,0xbf2c,0xd1b3,0xd375,0xd349,0xd0a7],
    "report_reload": [0x3dca,0x8b2e,0x33a2,0x33bf],
    "detach_reconnect": [0xb899,0xd53f,0xc428,0x721d,0xaa01,0x917e,0x9616,0xc76c,0xd2db,0xbb21,0xaa50],
}


def plan_bodies(path):
    out = {}
    for line in path.read_text().splitlines():
        f = line.split("\t")
        if f[0]=="F":
            need(int(f[1]) not in out,"duplicate function")
            out[int(f[1])]=set(map(int,f[2].split(",")))
    return out


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("historical_conditional",type=Path)
    a.add_argument("command_review",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    d=opt.scratch/"original-plan"/VIEW
    pins=json.loads((HERE/"original-decompile-results.json").read_text())["views"][VIEW]
    code,starts,ordinary=read_plan(d,VIEW,pins)
    prev=json.loads((HERE/"command-region-expansion-results.json").read_text())
    # Exact private review digests from the preceding actual checkpoint.
    need(sha(opt.historical_conditional.read_bytes())==prev["historical_conditional_review"]["views"][VIEW]["private_review_sha256"],"conditional review identity")
    need(sha((opt.command_review/"review.json").read_bytes())==prev["new_command_review"]["private_review_sha256"],"command review identity")
    need(sha((opt.command_review/"plan.tsv").read_bytes())==prev["new_command_review"]["plan_sha256"],"command plan identity")
    prior_cond=json.loads(opt.historical_conditional.read_text())["regions"]
    cr=json.loads((opt.command_review/"review.json").read_text())
    prior_command=plan_bodies(opt.command_review/"plan.tsv")
    base=set().union(*ordinary.values(),*prior_command.values())
    cond={i["pc"] for r in prior_cond+cr["conditional"] for i in r["members"]}
    partial={i["pc"] for r in cr["partial"] for i in r["members"]}
    known=base|cond|partial
    need(len(known)==prev["new_command_review"]["combined_with_partial_unique"],"prior coverage")
    selected=set(x for xs in GROUPS.values() for x in xs)
    need(selected<=starts.keys(),"unclassified selected start")
    extra=selected-known
    raw,exits,bodies,refused,_=inventory(code,starts,read_roots(opt.scratch)[VIEW]|extra,SPECIAL[VIEW])
    need(all(bodies[k]==b for k,b in ordinary.items()),"ordinary plan changed")
    new={pc:bodies[pc] for pc in sorted(extra & bodies.keys())}
    need(len(new)==22 and len(extra)==24,"power entry scope")
    records,_=derive_overlay(VIEW,code,starts)
    with (d/"export/pcode.tsv").open() as f:
        index=pcode_index(f,starts,code)
    need(sum(r["operation_count"] for r in index.values())==pins["pcode_ops"],"P-code count")
    reviews=[bounded_region(p,starts,raw,exits,records,index) for p in sorted(extra-new.keys())]
    nu=set().union(*new.values())
    pu={i["pc"] for r in reviews for i in r["members"]}
    after=base|nu|cond
    all_members=after|partial|pu
    need(selected<=all_members,"missing selected start")
    rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
    rows.extend(f"F\t{p}\t"+",".join(map(str,sorted(b))) for p,b in new.items())
    (opt.out/"plan.tsv").write_text("\n".join(rows)+"\n")
    (opt.out/"code.bin").write_bytes(code)
    shutil.copyfile(d/"raw-edges.tsv",opt.out/"raw-edges.tsv")
    detail={"scope":"non-executable power review; existing documented entries only","partial":reviews}
    (opt.out/"review.json").write_text(json.dumps(detail,sort_keys=True,indent=2)+"\n")
    stats={
        "scope":"original structural coverage, not runtime equivalence",
        "selected_starts":len(selected),
        "previously_covered_starts":len(selected&known),
        "new_ordinary_candidates":len(new),
        "new_ordinary_memberships":sum(map(len,new.values())),
        "new_ordinary_unique":len(nu),
        "ordinary_delta":len(nu-base),
        "new_unique_over_previous_all":len(nu-known),
        "new_partial_regions":len(reviews),
        "new_partial_memberships":sum(len(r["members"]) for r in reviews),
        "partial_new_unique":len(pu-(known|nu)),
        "combined_ordinary_unique":len(base|nu),
        "combined_ordinary_conditional_unique":len(after),
        "combined_with_partial_unique":len(all_members),
        "all_selected_starts_represented":True,
        "groups":{k:{"selected":len(xs),"previously_covered":len(set(xs)&known),"new_ordinary":len(set(xs)&new.keys()),"partial":len((set(xs)&extra)-new.keys())} for k,xs in GROUPS.items()},
        "plan_sha256":sha((opt.out/"plan.tsv").read_bytes()),
        "private_review_sha256":sha((opt.out/"review.json").read_bytes()),
    }
    (opt.out/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    print(json.dumps(stats,sort_keys=True))


if __name__=="__main__":
    main()
