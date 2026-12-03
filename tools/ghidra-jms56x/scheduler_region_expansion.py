#!/usr/bin/env python3
"""Read-only structural expansion of documented normal W2 lifecycle entries.

Only already classified, ordinary-return candidates are exported.
No new code classification, computed-target inference or firmware modification.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
from conditional_review import read_roots, read_plan
from classified_decompiler import SPECIAL, inventory, need, sha
from power_region_expansion import plan_bodies

HERE = Path(__file__).resolve().parent
VIEW = "w2"
GROUPS = {
    "startup": [0xdb95,0xad44,0x8618,0x7f5d,0xc177,0xb6d4,0xdb2d,0xd873,0xd2f1,0x8477,0xd6cb],
    "discovery": [0x8e9b,0xac68,0x9689,0xd883,0xd307,0xb539,0xba16,0xc1a3,0xd31d,0xc2fe,0xdb54,0xa3e2,0x9ba3,0xc4ce,0xdb61,0xc1cf],
    "identify": [0xbc88,0x4b5d,0xc452,0xa11d,0xb70e,0x738c,0x8c73,0xce0f,0xc8fe,0x4c42,0x7868,0x666a],
    "next_admission": [0xc7b7],
}


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("historical_conditional",type=Path)
    a.add_argument("command_review",type=Path)
    a.add_argument("power_review",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    d=opt.scratch/"original-plan"/VIEW
    pins=json.loads((HERE/"original-decompile-results.json").read_text())["views"][VIEW]
    code,starts,ordinary=read_plan(d,VIEW,pins)
    prev=json.loads((HERE/"command-region-expansion-results.json").read_text())
    power=json.loads((HERE/"power-region-expansion-results.json").read_text())
    need(sha(opt.historical_conditional.read_bytes())==prev["historical_conditional_review"]["views"][VIEW]["private_review_sha256"],"conditional identity")
    need(sha((opt.command_review/"review.json").read_bytes())==prev["new_command_review"]["private_review_sha256"],"command review identity")
    need(sha((opt.command_review/"plan.tsv").read_bytes())==prev["new_command_review"]["plan_sha256"],"command plan identity")
    need(sha((opt.power_review/"review.json").read_bytes())==power["private_review_sha256"],"power review identity")
    need(sha((opt.power_review/"plan.tsv").read_bytes())==power["plan_sha256"],"power plan identity")
    hc=json.loads(opt.historical_conditional.read_text())["regions"]
    cr=json.loads((opt.command_review/"review.json").read_text())
    pr=json.loads((opt.power_review/"review.json").read_text())
    base=set().union(*ordinary.values(),*plan_bodies(opt.command_review/"plan.tsv").values(),*plan_bodies(opt.power_review/"plan.tsv").values())
    cond={i["pc"] for r in hc+cr["conditional"] for i in r["members"]}
    partial={i["pc"] for r in cr["partial"]+pr["partial"] for i in r["members"]}
    known=base|cond|partial
    need(len(known)==power["combined_with_partial_unique"],"prior coverage")
    selected={p for xs in GROUPS.values() for p in xs}
    extra=selected-known
    eligible=extra&starts.keys()
    _,_,bodies,refused,_=inventory(code,starts,read_roots(opt.scratch)[VIEW]|eligible,SPECIAL[VIEW])
    need(all(bodies[k]==b for k,b in ordinary.items()),"ordinary plan changed")
    new={p:bodies[p] for p in sorted(eligible&bodies.keys())}
    need(len(selected)==40 and len(new)==34,"scope mismatch")
    nu=set().union(*new.values())
    rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
    rows.extend(f"F\t{p}\t"+",".join(map(str,sorted(b))) for p,b in new.items())
    (opt.out/"plan.tsv").write_text("\n".join(rows)+"\n")
    (opt.out/"code.bin").write_bytes(code)
    shutil.copyfile(d/"raw-edges.tsv",opt.out/"raw-edges.tsv")
    after=base|nu|cond
    all_members=after|partial
    stats={
        "scope":"original ordinary structural coverage; no new runtime equivalence",
        "selected_starts":len(selected),
        "previously_covered_starts":len(selected&known),
        "unclassified_selected_starts":len(selected-starts.keys()),
        "deferred_selected_starts":len(selected-all_members),
        "new_ordinary_candidates":len(new),
        "new_ordinary_memberships":sum(map(len,new.values())),
        "new_ordinary_unique":len(nu),
        "ordinary_delta":len(nu-base),
        "new_unique_over_previous_all":len(nu-known),
        "combined_ordinary_unique":len(base|nu),
        "combined_ordinary_conditional_unique":len(after),
        "combined_with_partial_unique":len(all_members),
        "groups":{k:{"selected":len(xs),"previously_covered":len(set(xs)&known),"new_ordinary":len(set(xs)&new.keys()),"deferred":len(set(xs)-all_members)} for k,xs in GROUPS.items()},
        "plan_sha256":sha((opt.out/"plan.tsv").read_bytes()),
    }
    (opt.out/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    print(json.dumps(stats,sort_keys=True))


if __name__=="__main__":
    main()
