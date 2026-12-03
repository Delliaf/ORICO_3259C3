#!/usr/bin/env python3
"""W05 bounded W2 instruction-inventory audit; no raw firmware output."""
import argparse, csv, hashlib, importlib.util, json
from pathlib import Path
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
PINS={"audit.py":"c22a078ac603dedd87a0f234bd91f8a93f80eb3b",
      "w2_gaps.csv":"62a38313bc173e67f141f0bfa6ec9b77b87960ca",
      "w2_orphans.csv":"2fc40d642ec92aed472e4dfd297cec7b8f684628"}
def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def ranges(p):
    with p.open() as f:
        return [(int(r["start"],16),int(r["end_exclusive"],16)) for r in csv.DictReader(f)]
def check(ok,why):
    if not ok: raise ValueError(why)
def audit(raw,inputs):
    check(len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE,"baseline")
    for n,h in PINS.items():
        check(blob((inputs/n).read_bytes())==h,"input blob "+n)
    spec=importlib.util.spec_from_file_location("pinned_decoder",inputs/"audit.py")
    decoder=importlib.util.module_from_spec(spec);spec.loader.exec_module(decoder)
    code=raw[0x10000:0x1df65];check(code==raw[0x30000:0x3df65],"W2 mirror")
    gaps=ranges(inputs/"w2_gaps.csv");orphans=ranges(inputs/"w2_orphans.csv")
    bounds={};occupied=set()
    def fill(a,end):
        while a<end:
            n,t,j=decoder.dec(code,a)
            check(n>0 and a+n<=end and t not in ("DB","RESERVED") and not occupied.intersection(range(a,a+n)),f"boundary {a:04X}")
            bounds[a]=(n,t,j);occupied.update(range(a,a+n));a+=n
        check(a==end,"end")
    cursor=0
    for start,end in gaps+[(len(code),len(code))]:
        check(cursor<=start<=end<=len(code),"gap ordering")
        fill(cursor,start);cursor=end
    primary=len(bounds)
    for start,end in orphans:
        check(any(a<=start<end<=b for a,b in gaps),"orphan outside gap")
        fill(start,end)
    check(len(bounds)==29363 and len(bounds)-primary==410,"inventory")
    check(all(j is None or j in bounds for n,t,j in bounds.values()),"unresolved direct target")
    def refs(target):
        return sorted(a for a,(n,t,j) in bounds.items() if j==target)
    def fmt(a):return f"{a:04X}"
    def literal(a):
        h=bounds[a-4][1];l=bounds[a-2][1]
        check(h.startswith("MOV R6,#0x") and l.startswith("MOV R7,#0x"),"literal prefix")
        return int(h[-2:],16)*256+int(l[-2:],16)
    pushes=[]
    for a in refs(0xbe41):
        check(bounds[a][1]=="LCALL 0xBE41","unexpected transfer")
        targets=[literal(a)]
        if a==0x5d6e:
            check(bounds[0x5d5b][2]==a and bounds[0x5d68][2]==a,"5D6E merge")
            targets += [literal(0x5d5b),literal(0x5d68)]
        if a==0xa428:
            check(bounds[0xa422][2]==a,"A428 merge")
            targets += [literal(0xa422)]
        check(all(t in bounds for t in targets),"push target outside inventory")
        pushes.append({"call":fmt(a),"conditional_literal_targets":[fmt(t) for t in sorted(set(targets))]})
    count=[]
    for a,(n,t,j) in sorted(bounds.items()):
        op,_,arg=t.partition(" ")
        if "0x45" in arg.split(","):
            count.append({"pc":fmt(a),"operation":t})
    stack=[fmt(a) for a,(n,t,j) in sorted(bounds.items())
           if t.startswith("MOV DPTR,#0x") and 0x3424<=int(t[-4:],16)<=0x3429]
    check(len(pushes)==35 and len(refs(0xd695))==21 and refs(0xbe70)==[0xd887],"direct inventory")
    return {"baseline_sha256":BASE,"w01_pin":"be1911a5b38cbee2285ccfd412b58954469e9133",
            "classified_instruction_boundaries":len(bounds),"primary":primary,"orphan_candidates":len(bounds)-primary,
            "direct_targets_outside_inventory":0,"direct_push_sites":pushes,
            "direct_clear_sites":[fmt(a) for a in refs(0xd695)],
            "direct_pop_sites":[fmt(a) for a in refs(0xbe70)],
            "direct_count_operand_sites":count,"literal_stack_dptr_sites":stack,
            "scope":"conditional static inventory, literal inputs including two local joins, not all-path reachability or indirect/alias closure"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("baseline",type=Path);p.add_argument("inputs",type=Path);a=p.parse_args()
    print(json.dumps(audit(a.baseline.read_bytes(),a.inputs),sort_keys=True,indent=2))
