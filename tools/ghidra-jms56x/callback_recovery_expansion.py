#!/usr/bin/env python3
"""Original-only W1 callback and W2 IRQ/recovery region coverage extension.

The original 8051 C exports are confined to ordinary-return bodies. ISR, computed
dispatch and special entry origins receive private P-code anchored review records,
never executable C or fabricated implicit successor edges. No firmware mutation.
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
from power_region_expansion import plan_bodies

HERE = Path(__file__).resolve().parent
GROUPS = {
    "w1b0": {
        "sfr_callback_wrappers": [0xab27,0xab39,0xab4b,0xac1e,0xac2d,0xac3c,0xac4b,0x58cb],
        "linked_callback_scheduler": [0x93c0,0x93eb,0x93c3,0x9a62,0x9cb1,0x95a5,0xac0f,
                                      0xa0fb,0x7dc5,0xa480,0x598f,0x5998,0x5d0d,0x5d14,
                                      0x5d1b,0x5d6e],
        "failure_completion": [0xa7aa,0xa430,0x73f4,0x76a6,0x9fd7,0xaa22,0x9cea],
    },
    "w1b1": {
        "sfr_callback_wrappers": [0x255b,0x25e1,0x25fb,0x2736,0x1441,0x1444],
        "linked_callback_scheduler": [0x1e0c,0x1e37],
    },
    "w2": {
        "event_vectors": [0x0043,0x8721,0x976a,0x6e5d,0x97c5,0x97ad,0x6efa,0x6f0d],
        "usb_config": [0x2ced,0xa48f,0x7448,0xbcbb],
        "reset_recovery": [0xaf33,0xdec9,0xdf15,0x72c8,0x9186,0xc781,0xdba1,0x9104,
                           0xc0c7,0xc0f3,0xb3cd,0xdf2d,0xc09b,0xd5da,0xd4ef,0xcd42,
                           0x91f8,0x9251,0xd735,0xd0d9,0xd10b,0xd903,0xdf21,0xdc55,
                           0xd0f2,0xdc97,0xc6ac,0x70a1],
        "suspend_callbacks": [0x76ee,0x76b5,0x769f,0x7660,0x76f1,0x76b8,0xdadf,0xc746],
        "rw_scheduler": [0x7cc0,0x5ae6,0xb085,0xb18f,0xdcc3,0xdb3a,0xdb47,0x5ccb,
                         0xb907,0xc2fe,0xbe41,0xd695,0xd887,0xbe70],
    },
}
EXPECTED_NEW_ORDINARY = {"w1b0": 11, "w1b1": 0, "w2": 5}
EXPECTED_NEW_CONDITIONAL = {"w1b0": 0, "w1b1": 0, "w2": 1}


def private_bounded_review(view, root, starts, raw, exits, records, index):
    todo = [root]
    seen, rows, boundaries = set(), [], []
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        need(pc in starts, "unclassified review root")
        seen.add(pc)
        need(len(seen) <= 4096, "review budget")
        edges = raw[pc]
        row = {"pc": pc, "raw_edges": edges, "pcode": index[pc], "exit": exits[pc]}
        rows.append(row)
        if pc in records:
            r = records[pc]
            row["conditional_overlay"] = {
                "kind": r["kind"], "continuations": r["continuations"],
                "assumptions": ["valid logical call frame", "historical helper context"]
                               + (["DPS0"] if view == "w2" else []),
                "helper_effects": "opaque; original raw CALL retained",
            }
            todo.extend(x["target"] for x in r["continuations"])
            continue
        if exits[pc] in ("ret", "reti", "computed", "opaque"):
            boundaries.append((pc, exits[pc]))
            continue
        calls = [t for t, kind in edges if kind == "call"]
        if any(t not in starts or t in SPECIAL[view] for t in calls):
            boundaries.append((pc, "opaque-call"))
            continue
        if calls:
            row["call_effects"] = "opaque; normal return assumed only for structural traversal"
        for t, kind in edges:
            if kind == "call":
                continue
            if t not in starts:
                boundaries.append((pc, "unclassified-successor"))
            else:
                todo.append(t)
    return {
        "entry": root,
        "status": "partial-structural-review-only",
        "members": sorted(rows, key=lambda x:x["pc"]),
        "boundaries": sorted(set(boundaries)),
        "termination": "not proved",
        "cycle_without_terminal": not bool(boundaries),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("historical", type=Path)
    parser.add_argument("command_review", type=Path)
    parser.add_argument("power_review", type=Path)
    parser.add_argument("scheduler_review", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    opt = parser.parse_args()
    need(os.environ.get("GITHUB_ACTIONS", "").lower() != "true", "private inputs forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700, exist_ok=False)
    pins = json.loads((HERE/"original-decompile-results.json").read_text())["views"]
    csum = json.loads((HERE/"command-region-expansion-results.json").read_text())
    psum = json.loads((HERE/"power-region-expansion-results.json").read_text())
    ssum = json.loads((HERE/"scheduler-region-expansion-results.json").read_text())
    need(sha((opt.command_review/"review.json").read_bytes()) == csum["new_command_review"]["private_review_sha256"], "command review identity")
    need(sha((opt.power_review/"review.json").read_bytes()) == psum["private_review_sha256"], "power review identity")
    need(sha((opt.scheduler_review/"plan.tsv").read_bytes()) == ssum["plan_sha256"], "scheduler plan identity")
    need(sha((opt.command_review/"plan.tsv").read_bytes()) == csum["new_command_review"]["plan_sha256"], "command plan identity")
    need(sha((opt.power_review/"plan.tsv").read_bytes()) == psum["plan_sha256"], "power plan identity")

    original_roots = read_roots(opt.scratch)
    summaries, counts = {}, []
    for view, groups in GROUPS.items():
        d = opt.scratch/"original-plan"/view
        code, starts, ordinary = read_plan(d,view,pins[view])
        hpath = opt.historical/f"{view}.json"
        need(sha(hpath.read_bytes()) == csum["historical_conditional_review"]["views"][view]["private_review_sha256"],
             "historical conditional identity")
        hist = json.loads(hpath.read_text())["regions"]
        baseline = set().union(*ordinary.values())
        historical_extra = {i["pc"] for r in hist for i in r["members"]}
        previous_cond = hist[:]
        previous_partial = []
        if view == "w2":
            previous_ordinary = [plan_bodies(opt.command_review/"plan.tsv"),
                                 plan_bodies(opt.power_review/"plan.tsv"),
                                 plan_bodies(opt.scheduler_review/"plan.tsv")]
            baseline.update(*(body for collection in previous_ordinary for body in collection.values()))
            cr=json.loads((opt.command_review/"review.json").read_text())
            pr=json.loads((opt.power_review/"review.json").read_text())
            previous_cond += cr["conditional"]
            previous_partial += cr["partial"]+pr["partial"]
        prior_cond = {i["pc"] for r in previous_cond for i in r["members"]}
        prior_partial = {i["pc"] for r in previous_partial for i in r["members"]}
        prior_all = baseline | prior_cond | prior_partial
        selected = {x for xs in groups.values() for x in xs}
        eligible = (selected-prior_all) & starts.keys()
        raw, exits, bodies, refused, _ = inventory(code,starts,original_roots[view]|eligible,SPECIAL[view])
        need(all(bodies[k] == body for k, body in ordinary.items()), "historical ordinary bodies changed")
        new = {pc:bodies[pc] for pc in sorted(eligible & bodies.keys())}
        need(len(new) == EXPECTED_NEW_ORDINARY[view], "ordinary scope mismatch")
        records, _ = derive_overlay(view,code,starts)
        cond, rejected = conditional_regions(code,starts,original_roots[view]|eligible,SPECIAL[view],records)
        new_cond = {pc:cond[pc] for pc in sorted(eligible&cond.keys())}
        need(len(new_cond) == EXPECTED_NEW_CONDITIONAL[view], "conditional scope mismatch")
        vout = opt.out/view
        vout.mkdir()
        with (d/"export/pcode.tsv").open() as pcode:
            index = pcode_index(pcode,starts,code)
        need(sum(row["operation_count"] for row in index.values())==pins[view]["pcode_ops"], "historical P-code count")
        cond_review = [review_region(view,pc,b,u,raw,exits,records,index)
                       for pc,(b,u) in new_cond.items()]
        partial, deferred = [], []
        for pc in sorted(eligible-new.keys()-new_cond.keys()):
            try:
                partial.append(private_bounded_review(view,pc,starts,raw,exits,records,index))
            except ValueError as exc:
                deferred.append({"entry":pc, "reason":str(exc), "status":"deferred-no-coverage"})
        for pc in sorted(selected-starts.keys()):
            deferred.append({"entry":pc, "reason":"unclassified", "status":"deferred-no-coverage"})
        ordinary_members = set().union(*new.values()) if new else set()
        cond_members = {i["pc"] for r in cond_review for i in r["members"]}
        partial_members = {i["pc"] for r in partial for i in r["members"]}
        before = prior_all
        after_ordinary = baseline|ordinary_members
        after_cond = after_ordinary|prior_cond|cond_members
        after = after_cond|prior_partial|partial_members
        review = {"scope":"non-executable, original P-code referenced",
                  "conditional":cond_review, "partial":partial, "deferred":deferred}
        (vout/"review.json").write_text(json.dumps(review,sort_keys=True,indent=2)+"\n")
        rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
        rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(body))) for pc,body in new.items())
        (vout/"plan.tsv").write_text("\n".join(rows)+"\n")
        if new:
            (vout/"code.bin").write_bytes(code)
            shutil.copyfile(d/"raw-edges.tsv",vout/"raw-edges.tsv")
        stats = {
            "selected":len(selected),"previously_covered_roots":len(selected&prior_all),
            "new_ordinary_entries":len(new),
            "new_ordinary_memberships":sum(map(len,new.values())),
            "new_ordinary_unique":len(ordinary_members-baseline),
            "new_ordinary_over_prior_all":len(ordinary_members-before),
            "new_conditional_entries":len(cond_review),
            "new_conditional_unique":len(cond_members-(before|ordinary_members)),
            "new_partial_entries":len(partial),
            "new_partial_unique":len(partial_members-(before|ordinary_members|cond_members)),
            "deferred_entries":len(deferred),
            "partial_boundary_types":dict(sorted(Counter(k for r in partial for _,k in r["boundaries"]).items())),
            "prior_total_unique":len(prior_all),
            "total_ordinary_unique":len(after_ordinary),
            "total_ordinary_conditional_unique":len(after_cond),
            "total_with_partial_unique":len(after),
            "plan_sha256":sha((vout/"plan.tsv").read_bytes()),
            "private_review_sha256":sha((vout/"review.json").read_bytes()),
            "group_roots":{k:len(xs) for k,xs in groups.items()},
        }
        summaries[view]=stats
        counts.append(len(after))
        (vout/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    allstats = {"scope":"new original structural coverage only; not semantic equivalence",
                "views":summaries,
                "global":{
                    "classified_starts":54544,
                    "ordinary_c_regions":1254+sum(x["new_ordinary_entries"] for x in summaries.values()),
                    "ordinary_unique":sum(x["total_ordinary_unique"] for x in summaries.values()),
                    "ordinary_conditional_unique":sum(x["total_ordinary_conditional_unique"] for x in summaries.values()),
                    "including_partial_unique":sum(counts),
                }}
    (opt.out/"summary.json").write_text(json.dumps(allstats,sort_keys=True,indent=2)+"\n")
    print(json.dumps(allstats,sort_keys=True))


if __name__=="__main__":
    main()
