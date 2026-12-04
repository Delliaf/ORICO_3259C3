#!/usr/bin/env python3
"""Read-only diagnostic original 8051 conditional-branch destination C fragments.

A CJNE/DJNZ/JB/etc direct conditional branch destination is a basic-block
destination, not a provably callable function entry. Keep C as diagnostic
output without semantic/ABI/runtime promotion. Do not invent flow overrides.
"""
import argparse
from collections import Counter,defaultdict
import json
import os
from pathlib import Path
import shutil
from conditional_review import read_roots,read_plan
from classified_decompiler import SPECIAL,inventory,flow,COND,need,sha
from direct_jump_island_expansion import previous,checked_report
from power_region_expansion import plan_bodies

HERE=Path(__file__).resolve().parent
EXPECTED={"w1b0":(155,135,1046),"w1b1":(35,33,265),"w2":(8,5,23)}

def previous_covered(view,scratch):
    d=scratch/"owner-decompile.S2gDec/original-plan"/view
    code,starts,ordinary=read_plan(d,view,checked_report("original-decompile-results.json")["views"][view])
    csets,review,_=previous(view,scratch)
    known=set().union(*ordinary.values(),*(b for p in csets for b in p.values()))
    known|={i["pc"] for r in review for i in r["members"]}
    for folder,result,expected_key in [
        ("jump-islands.eDkOI4/result","direct-jump-island-results.json","new_diagnostic_c_candidates"),
        ("jump-partials.7XIgZn/result","direct-jump-partial-results.json","partial_review_completed"),
        ("refused-call.QBaKwl/result","refused-call-pcode-results.json","reviewed_refused_roots"),
    ]:
        priv=scratch/folder/view
        pub=checked_report(result)["views"][view]
        if expected_key=="new_diagnostic_c_candidates":
            need(sha((priv/"plan.tsv").read_bytes())==pub["plan_sha256"],"previous jump plan digest")
            prev=plan_bodies(priv/"plan.tsv")
            need(len(prev)==pub[expected_key],"previous diagnostic C root count")
            known.update(*(b for b in prev.values()))
        else:
            need(sha((priv/"review.json").read_bytes())==pub["private_review_sha256"],"previous review digest "+folder)
            rr=json.loads((priv/"review.json").read_text())["entries"]
            need(len(rr)==pub[expected_key],"previous review root count")
            known|={i["pc"] for r in rr for i in r["members"]}
    need(len(known)=={"w1b0":19093,"w1b1":3862,"w2":29124}[view],"previous covered unique identity")
    return code,starts,ordinary,known

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("scratch",type=Path)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in Actions")
    os.umask(0o077)
    opt.out.mkdir(mode=0o700,exist_ok=False)
    roots=read_roots(opt.scratch/"owner-decompile.S2gDec")
    stats={}
    for view,(expected_entries,expected_c,expected_new) in EXPECTED.items():
        code,starts,ordinary,known=previous_covered(view,opt.scratch)
        edges_in=defaultdict(list)
        for pc,(n,kind) in sorted(starts.items()):
            if code[pc] not in COND:continue
            edges,end=flow(pc,code[pc:pc+n])
            for target,etype in edges:
                if etype!="branch" or target not in starts or target in known:
                    continue
                need(pc not in known, "covered source cannot have uncovered branch successor")
                edges_in[target].append(pc)
        entries=set(edges_in)
        need(len(entries)==expected_entries,"conditional destination scope mismatch")
        raw,exits,bodies,refused,_=inventory(code,starts,roots[view]|entries,SPECIAL[view])
        need(all(bodies[k]==b for k,b in ordinary.items()),"historical ordinary bodies changed")
        accepted={pc:bodies[pc] for pc in sorted(entries&bodies.keys())}
        need(len(accepted)==expected_c,"new diagnostic C fragment count")
        uni=set().union(*accepted.values()) if accepted else set()
        need(len(uni-known)==expected_new,"extra unique structural instruction count")
        vout=opt.out/view
        vout.mkdir()
        (vout/"code.bin").write_bytes(code)
        base=opt.scratch/"owner-decompile.S2gDec/original-plan"/view
        rows=[l for l in (base/"plan.tsv").read_text().splitlines() if l.startswith(("H\t","I\t"))]
        rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(body))) for pc,body in accepted.items())
        (vout/"plan.tsv").write_text("\n".join(rows)+"\n")
        shutil.copyfile(base/"raw-edges.tsv",vout/"raw-edges.tsv")
        rej=Counter(refused.get(r,"missing-rejection") for r in entries-accepted.keys())
        need("missing-rejection" not in rej,"unaccounted root rejection")
        s={
            "classification":"original conditional-control direct destination diagnostic C; NOT callable function",
            "previous_covered_unique":len(known),
            "unreviewed_original_conditional_destinations":len(entries),
            "incoming_direct_conditional_edges":sum(len(r) for r in edges_in.values()),
            "diagnostic_c_fragment_roots":len(accepted),
            "diagnostic_c_memberships":sum(map(len,accepted.values())),
            "diagnostic_c_distinct_in_view":len(uni),
            "diagnostic_c_unique_additional":len(uni-known),
            "original_refused_destinations":len(entries)-len(accepted),
            "refused_reasons":dict(sorted(rej.items())),
            "combined_structural_covered_unique":len(known|uni),
            "plan_sha256":sha((vout/"plan.tsv").read_bytes()),
            "no_new_qualifed_callable_functions":True,
            "original_CODE_sha256":sha(code),
        }
        stats[view]=s
        (vout/"summary.json").write_text(json.dumps(s,sort_keys=True,indent=2)+"\n")
    globalstats={
        "classified_starts":54544,
        "previous_structural_unique":52079,
        "new_diagnostic_c_fragments":sum(s["diagnostic_c_fragment_roots"] for s in stats.values()),
        "new_structural_unique":sum(s["diagnostic_c_unique_additional"] for s in stats.values()),
        "refused_roots":sum(s["original_refused_destinations"] for s in stats.values()),
        "combined_structural_unique":sum(s["combined_structural_covered_unique"] for s in stats.values()),
        "previous_rooted_C_candidates":1449,
        "previous_jump_diagnostic_C_fragments":266,
        "new_qualified_callable_functions":0,
    }
    need(globalstats["combined_structural_unique"]==globalstats["previous_structural_unique"]+globalstats["new_structural_unique"],"global union")
    result={"scope":"new original conditional branch destinations, diagnostic C ONLY; no call or ABI claim",
             "views":stats,"global":globalstats}
    (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
