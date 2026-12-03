#!/usr/bin/env python3
"""Read-only original W2 code/plan for selected real byte-backed gateway roots.

DADF and 7702 are original body entry hypotheses (RET-shaped closures) with
synthetic caller frames. The original source executable proof is limited to
bounded software IRAM/XDATA effects, never hardware or actual ingress.
"""
import argparse,json,os
from pathlib import Path
import shutil
from conditional_review import read_roots,read_plan
from classified_decompiler import SPECIAL,inventory,need,sha

HERE=Path(__file__).resolve().parent
SITES={0x7702:13,0xdadf:6}
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 opt=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in CI")
 os.umask(0o077)
 opt.out.mkdir(mode=0o700,exist_ok=False)
 base=opt.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pins=json.loads((HERE/"original-decompile-results.json").read_text())["views"]["w2"]
 code,starts,ordinary=read_plan(base,"w2",pins)
 allroots=read_roots(opt.scratch/"owner-decompile.S2gDec")["w2"]
 raw,exits,bodies,refused,_=inventory(code,starts,allroots|set(SITES),SPECIAL["w2"])
 need(all(bodies[k]==b for k,b in ordinary.items()),"prior original ordinary body mutated")
 for pc,n in SITES.items():
    need(pc in bodies and len(bodies[pc])==n,"selected original C closed body")
    need(pc not in ordinary,"selected entry already in old rooted original source plan")
    need(all(x in starts for x in bodies[pc]),"unclassified candidate body member")
    need(any(code[x]==0x22 for x in bodies[pc]),"missing original RET")
    need(pc not in refused,"unexpected original classified refusal")
 shutil.copyfile(base/"code.bin",opt.out/"code.bin")
 shutil.copyfile(base/"raw-edges.tsv",opt.out/"raw-edges.tsv")
 rows=[s for s in (base/"plan.tsv").read_text().splitlines() if s.startswith(("H\t","I\t"))]
 rows.extend(f"F\t{pc}\t"+",".join(map(str,sorted(bodies[pc]))) for pc in sorted(SITES))
 (opt.out/"plan.tsv").write_text("\n".join(rows)+"\n")
 result={"scope":"original W2 selected gateways C export from decoded RET-shaped closures; real entry/ABI unknown",
         "original_code_sha256":sha(code),
         "original_classified_starts":len(starts),
         "entry_body_original_instruction_memberships":{f"{pc:04X}":n for pc,n in SITES.items()},
         "new_diagnostic_entry_c_candidates":len(SITES),
         "not_new_structural_unique":True,
         "source_abi_and_real_ingress":"not proven",
         "plan_sha256":sha((opt.out/"plan.tsv").read_bytes()),
         "original_full_raw_edges_sha256":sha((opt.out/"raw-edges.tsv").read_bytes())}
 (opt.out/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print("ORIGINAL_W2_GATEWAY_DECOMP_PLAN_PASS entries=2 7702=13 DADF=6")
if __name__=="__main__":main()
