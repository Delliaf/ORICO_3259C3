#!/usr/bin/env python3
"""Read-only diagnostic expansion of structurally linked direct-jump islands.

A direct LJMP/AJMP/SJMP destination in verified original code is a basic-block
entry, NOT necessarily a callable function entry. Ghidra outputs here are
diagnostic bounded fragments, not replacement-ready C functions. Each seed
must have a classified direct branch precursor, itself outside previous review.
"""
import argparse
from collections import Counter,defaultdict
import json
import os
from pathlib import Path
import shutil

from conditional_review import read_roots,read_plan
from classified_decompiler import SPECIAL,inventory,flow,need,sha
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
EXPECT={"w1b0":(158,137),"w1b1":(29,13),"w2":(127,116)}

def checked_report(name):
    return json.loads((HERE/name).read_text())

def previous(view,root):
    ordinary_sources={
        "w1b0":["callback-recovery.adbFL9/result/w1b0","w1-literal.5srwR6/result/w1b0"],
        "w1b1":["callback-recovery.adbFL9/result/w1b1","w1-literal.5srwR6/result/w1b1"],
        "w2":["command-review.XzvHSk/result","power-regions.Y87RoM/result",
              "scheduler-regions.wvi1lc/result","callback-recovery.adbFL9/result/w2",
              "w2-literal.0wovAu/result"],
    }[view]
    reports={
        "w1b0":[("callback-recovery-results.json","views","w1b0"),("w1-literal-results.json","views","w1b0")],
        "w1b1":[("callback-recovery-results.json","views","w1b1"),("w1-literal-results.json","views","w1b1")],
        "w2":[("command-region-expansion-results.json","new_command_review",None),
              ("power-region-expansion-results.json",None,None),
              ("scheduler-region-expansion-results.json",None,None),
              ("callback-recovery-results.json","views","w2"),
              ("w2-literal-results.json","w2",None)],
    }[view]
    csets=[]; reviews=[]; pinned={}
    histfile=root/"conditional-complete.1SCkA2/review"/f"{view}.json"
    command=checked_report("command-region-expansion-results.json")
    need(sha(histfile.read_bytes())==command["historical_conditional_review"]["views"][view]["private_review_sha256"],"historical review pin")
    reviews+=json.loads(histfile.read_text())["regions"]
    for folder,spec in zip(ordinary_sources,reports):
        d=root/folder
        report=checked_report(spec[0])
        if spec[1]=="views": stat=report[spec[1]][spec[2]]
        elif spec[1]:stat=report[spec[1]]
        else:stat=report
        if folder.endswith("scheduler-regions.wvi1lc/result"):pass
        need(sha((d/"plan.tsv").read_bytes())==stat["plan_sha256"],"prior expansion plan pin "+folder)
        csets.append(plan_bodies(d/"plan.tsv"))
        r=d/"review.json"
        if r.exists():
            need(sha(r.read_bytes())==stat["private_review_sha256"],"prior expansion review pin "+folder)
            obj=json.loads(r.read_text())
            reviews+=obj.get("conditional",[])+obj.get("partial",[])
        pinned[folder]=stat["plan_sha256"]
    return csets,reviews,pinned

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scratch",type=Path)
    ap.add_argument("--out",type=Path,required=True)
    opt=ap.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","owner-private inputs unavailable in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    pin=checked_report("original-decompile-results.json")["views"]
    latest=checked_report("w2-literal-results.json")["global"]
    roots=read_roots(opt.scratch/"owner-decompile.S2gDec")
    summaries={}
    for view,(expected_jumps,expected_ordinary) in EXPECT.items():
        d=opt.scratch/"owner-decompile.S2gDec/original-plan"/view
        code,starts,ordinary=read_plan(d,view,pin[view])
        csets,reviews,pinned=previous(view,opt.scratch)
        base=set().union(*ordinary.values(),*(b for p in csets for b in p.values()))
        existing=base|{i["pc"] for r in reviews for i in r["members"]}
        need(len(existing)=={"w1b0":14444,"w1b1":3476,"w2":27336}[view],"previous covered total")
        jump=defaultdict(list)
        for pc,(n,kind) in sorted(starts.items()):
            # Only original direct unconditional control-transfer instructions.
            op=code[pc]
            typ="ljmp" if op==0x02 else "ajmp" if (op&31)==1 else "sjmp" if op==0x80 else None
            if typ is None:continue
            edges,end=flow(pc,code[pc:pc+n])
            need(len(edges)==1 and edges[0][1]=="branch","jump opcode classification")
            dst=edges[0][0]
            if dst not in starts or dst in existing or dst==pc+n:continue
            need(pc not in existing,"previously covered source would have covered successor")
            jump[dst].append((pc,typ))
        allseeds=set(jump)
        need(len(allseeds)==expected_jumps,"direct target inventory count")
        raw,exits,bodies,refused,_=inventory(code,starts,roots[view]|allseeds,SPECIAL[view])
        need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary bodies changed")
        accepted={pc:bodies[pc] for pc in sorted(allseeds&bodies.keys())}
        need(len(accepted)==expected_ordinary,"diagnostic ordinary-return fragment count")
        unique=set().union(*accepted.values()) if accepted else set()
        refused_by_reason=Counter(refused.get(r,"missing-rejection") for r in (allseeds-accepted.keys()))
        need("missing-rejection" not in refused_by_reason,"unaccounted diagnostic root")
        out=opt.out/view
        out.mkdir()
        (out/"code.bin").write_bytes(code)
        rows=[x for x in (d/"plan.tsv").read_text().splitlines() if x.startswith(("H\t","I\t"))]
        rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(body))) for pc,body in accepted.items())
        (out/"plan.tsv").write_text("\n".join(rows)+"\n")
        shutil.copyfile(d/"raw-edges.tsv",out/"raw-edges.tsv")
        stats={
            "classification":"unconditional direct jump linked diagnostic fragments; not proved callable",
            "classified_starts":len(starts),
            "previously_covered_unique":len(existing),
            "jump_destinations_not_prior_covered":len(allseeds),
            "jump_edges_not_prior_covered":sum(map(len,jump.values())),
            "jump_opcode_counts":dict(sorted(Counter(t for rows in jump.values() for _,t in rows).items())),
            "new_diagnostic_c_candidates":len(accepted),
            "new_diagnostic_memberships":sum(map(len,accepted.values())),
            "new_diagnostic_unique_in_same_view":len(unique),
            "new_unique_over_previous_covered":len(unique-existing),
            "refused":dict(sorted(refused_by_reason.items())),
            "combined_covered_unique_without_refused":len(existing|unique),
            "plan_sha256":sha((out/"plan.tsv").read_bytes()),
            "baseline_pin_sha256":pin[view]["code_sha256"] if "code_sha256" in pin[view] else sha(code),
            "provenance":"Each novel root has >=1 original classified LJMP/AJMP/SJMP source, source itself not previously reviewed. Entry call/stack ABI NOT proven.",
        }
        summaries[view]=stats
        (out/"summary.json").write_text(json.dumps(stats,sort_keys=True,indent=2)+"\n")
    globalstats={
        "prior_structural_unique":latest["including_partial_unique"],
        "new_diagnostic_fragment_entries":sum(x["new_diagnostic_c_candidates"] for x in summaries.values()),
        "new_structural_unique":sum(x["new_unique_over_previous_covered"] for x in summaries.values()),
        "combined_structural_unique":sum(x["combined_covered_unique_without_refused"] for x in summaries.values()),
        "classified_starts":latest["classified_starts"],
        "previous_proven_callable_candidates":latest["ordinary_c_regions"],
        "new_verified_callable_functions":0,
    }
    need(globalstats["prior_structural_unique"]==45256,"previous checkpoint total")
    need(globalstats["combined_structural_unique"]==globalstats["prior_structural_unique"]+globalstats["new_structural_unique"],"view-wise delta")
    result={"scope":"original direct jump targets, structural diagnostic C ONLY; no new function entry/ABI proof",
            "views":summaries,"global":globalstats}
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
