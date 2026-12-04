#!/usr/bin/env python3
"""Owner-local bounded review of W2 command-handling coverage.

Ordinary candidates use the existing classified Ghidra export contract.
Conditional and unresolved regions retain raw edges and explicit boundaries;
this is review metadata, not executable C or an independent behavior oracle.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
from conditional_review import read_roots, read_plan, derive_overlay, pcode_index, review_region
from classified_decompiler import SPECIAL, inventory, need, sha
from classified_semantic_flow import conditional_regions

ROOTS = {0x55d1,0x7710,0x7b0d,0x8aae,0x48ea,0x5db6,0xdf45,0xa58d,0xb974,0x551c,0x7ff5,0xcc0f}
VIEW = "w2"
HERE = Path(__file__).resolve().parent


def bounded_region(root, starts, raw, exits, records, index):
    todo = [root]
    seen, rows, boundaries = set(), [], []
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        need(pc in starts, "unclassified root")
        seen.add(pc)
        need(len(seen) <= 4096, "bounded review budget")
        edges = raw[pc]
        row = {"pc": pc, "raw_edges": edges, "pcode": index[pc], "exit": exits[pc]}
        rows.append(row)
        if pc in records:
            r = records[pc]
            row["conditional_overlay"] = {
                "kind": r["kind"], "continuations": r["continuations"],
                "assumptions": ["valid logical call frame", "historical helper context", "DPS0"],
                "helper_effects": "not modeled here",
            }
            todo.extend(x["target"] for x in r["continuations"])
            continue
        if exits[pc] in ("ret", "reti", "computed", "opaque"):
            boundaries.append((pc, exits[pc]))
            continue
        calls = [t for t,k in edges if k == "call"]
        if any(t not in starts or t in SPECIAL[VIEW] for t in calls):
            boundaries.append((pc,"opaque-call"))
            continue
        if calls:
            row["call_effects"] = "opaque; normal return assumed for review"
        for t,k in edges:
            if k == "call":
                continue
            if t not in starts:
                boundaries.append((pc,"unclassified-successor"))
            else:
                todo.append(t)
    need(bool(boundaries), "no explicit boundary")
    return {"entry":root,"status":"partial-structural-review-only",
            "members":sorted(rows,key=lambda x:x["pc"]),
            "boundaries":sorted(set(boundaries)),
            "termination":"not proved"}


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("conditional",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    d=opt.scratch/"original-plan"/VIEW
    pins=json.loads((HERE/"original-decompile-results.json").read_text())["views"][VIEW]
    code,starts,ordinary=read_plan(d,VIEW,pins)
    roots=read_roots(opt.scratch)[VIEW]
    raw,exits,bodies,refused,_=inventory(code,starts,roots|ROOTS,SPECIAL[VIEW])
    need(all(bodies[k]==b for k,b in ordinary.items()),"ordinary plan changed")
    new={pc:bodies[pc] for pc in sorted(ROOTS & bodies.keys())}
    need(len(new)==8 and not (new.keys() & ordinary.keys()),"new ordinary count")
    records,opaque=derive_overlay(VIEW,code,starts)
    regions,rejected=conditional_regions(code,starts,roots|ROOTS,SPECIAL[VIEW],records)
    new_cond={pc:r for pc,r in regions.items() if pc in ROOTS}
    need(len(new_cond)==1,"new conditional count")
    with (d/"export/pcode.tsv").open() as f:
        index=pcode_index(f,starts,code)
    need(sum(r["operation_count"] for r in index.values())==pins["pcode_ops"],"P-code count")
    prior_cond=json.loads(opt.conditional.read_text())
    need(prior_cond["pcode_sha256"]==pins["pcode_sha256"],"conditional identity")
    prior_members={i["pc"] for r in prior_cond["regions"] for i in r["members"]}
    base=set().union(*ordinary.values())
    need(not (ROOTS & (base|prior_members)),"selected start already covered")
    ordinary_members=set().union(*new.values())
    cond_reviews=[review_region(VIEW,p,b,u,raw,exits,records,index)
                  for p,(b,u) in sorted(new_cond.items())]
    partial=[bounded_region(p,starts,raw,exits,records,index)
             for p in sorted(ROOTS-new.keys()-new_cond.keys())]
    need(len(partial)==3,"partial candidate count")
    cond_members={i["pc"] for r in cond_reviews for i in r["members"]}
    partial_members={i["pc"] for r in partial for i in r["members"]}
    initial=base|prior_members
    after=initial|ordinary_members
    after_cond=after|cond_members
    total=after_cond|partial_members
    rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
    rows.extend(f"F\t{p}\t"+",".join(map(str,sorted(b))) for p,b in new.items())
    (opt.out/"plan.tsv").write_text("\n".join(rows)+"\n")
    (opt.out/"code.bin").write_bytes(code)
    shutil.copyfile(d/"raw-edges.tsv",opt.out/"raw-edges.tsv")
    detail={"scope":"non-executable review","conditional":cond_reviews,"partial":partial}
    (opt.out/"review.json").write_text(json.dumps(detail,sort_keys=True,indent=2)+"\n")
    stats={
        "scope":"structural review, not new semantic equivalence",
        "selected_starts":len(ROOTS),"ordinary_candidates":len(new),
        "ordinary_memberships":sum(map(len,new.values())),
        "new_ordinary_unique":len(ordinary_members-initial),
        "new_conditional_regions":len(cond_reviews),
        "new_conditional_memberships":sum(len(r["members"]) for r in cond_reviews),
        "new_conditional_unique":len(cond_members-after),
        "partial_regions":len(partial),
        "partial_memberships":sum(len(r["members"]) for r in partial),
        "partial_new_unique":len(partial_members-after_cond),
        "partial_boundary_types":dict(sorted(Counter(k for r in partial for _,k in r["boundaries"]).items())),
        "prior_combined_unique":len(initial),
        "combined_ordinary_conditional_unique":len(after_cond),
        "combined_with_partial_unique":len(total),
        "all_selected_starts_represented":ROOTS<=total,
        "plan_sha256":sha((opt.out/"plan.tsv").read_bytes()),
        "private_review_sha256":sha((opt.out/"review.json").read_bytes()),
    }
    need(stats["all_selected_starts_represented"],"missing selected start")
    (opt.out/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    print(json.dumps(stats,sort_keys=True))

if __name__=="__main__":
    main()
