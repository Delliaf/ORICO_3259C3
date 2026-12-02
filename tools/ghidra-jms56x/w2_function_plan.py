#!/usr/bin/env python3
"""W2 conservative function intake. Both original W2 views are byte identical.
Names describe bounded software observations, not physical hardware contracts.
Shared entries are reported, not automatically converted to calls or thunks.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import pcode_flow as p
from w1_function_plan import partition
from w1_flow_plan import blob
SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
PIN="9f0e09df631660c869782569be7763a225c6f3e8"
EVIDENCE={
 "REPORT_DIAG6B.md":"1f2c761c66c945eeda8314ff53cd189641ff2dfa",
 "REPORT_DIAG6D.md":"9720ca28355c8cdc677ef34cd5719fe48dfdcb37",
 "BOUNDED_ABI.md":"3b061e79dcffa839721fd4d725321f9147652525"
}
NAMES={
 0x59f7:("jm_typed_read","BOUNDED_ABI.md"),
 0x5a10:("jm_typed_write","BOUNDED_ABI.md"),
 0xab00:("jm_copy_xdata","BOUNDED_ABI.md"),
 0xab1c:("jm_copy_code","BOUNDED_ABI.md"),
 0xa58d:("jm_status_continuation","REPORT_DIAG6D.md"),
 0xa001:("jm_status_header_init","REPORT_DIAG6D.md"),
 0x935f:("jm_status_prepare_fragment","REPORT_DIAG6D.md"),
 0xb974:("jm_cleanup_continuation","REPORT_DIAG6D.md"),
 0x551c:("jm_input_queue_fragment","REPORT_DIAG6D.md"),
 0x48ea:("jm_opcode_dispatch_fragment","REPORT_DIAG6B.md"),
 0x0c69:("jm_vendor_state_dispatch_fragment","REPORT_DIAG6B.md"),
 0xd6b7:("jm_fatal_loop_fragment","REPORT_DIAG6D.md")
}
def require(b,msg):
    if not b:raise ValueError(msg)
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("evidence",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();require(len(code)==0xdf65 and hashlib.sha256(code).hexdigest()==SHA,"W2 identity")
    g=p.load(o.pcode,code);require("JM_DPSEL" in g[1] and "JM_DPTR1" in g[1],"W2 register model")
    labels={}
    for t,(name,file) in NAMES.items():
        raw=(o.evidence/file).read_bytes();require(blob(raw)==EVIDENCE[file],"evidence blob")
        require(f"{t:04X}" in raw.decode(),"report address")
        if t in g[3]:labels[t]=(name,(PIN if file!="BOUNDED_ABI.md" else "540ff3f6d21dce715b88a505e538dda10f0c4f1a")+":"+file)
    # Only ordinary CALL targets are seeded as functions. Do not assert
    # callback/IRQ/fragment labels are standalone entry points.
    bodies,rejected=partition(code,g,())
    lengths={}
    with o.pcode.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    o.out.mkdir(mode=0o700,exist_ok=False)
    # Common file shape: view index zero, exact W2 hash distinguishes W1.
    lines=[f"H\t0\t{SHA}\t{hashlib.sha256(o.pcode.read_bytes()).hexdigest()}"]
    for t,(name,source) in sorted(labels.items()):lines.append(f"L\t{t}\t{name}\t{source}\tbounded-software")
    for t,body in sorted(bodies.items()):
        name=labels.get(t,(f"w2_{t:04x}",""))[0]
        spans=",".join(f"{pc}:{lengths[pc]}" for pc in sorted(body))
        lines.append(f"F\t{t}\t{name}\t{spans}")
    plan=o.out/"functions.tsv";plan.write_text("\n".join(lines)+"\n")
    # Locate cross-entry edges and overlapping candidate tails for manual review.
    # This is an edge inventory, not evidence that these are proper tail calls.
    entries={t for es in g[4].values() for t,k in es if k=="call"}
    shared=[]
    for pc,es in sorted(g[4].items()):
        for t,k in es:
            if k in ("branch","fall") and t in entries and pc!=t:shared.append((pc,t,k))
    (o.out/"cross-entry.tsv").write_text("source\ttarget\tkind\n"+"".join(f"{pc:04X}\t{t:04X}\t{k}\n" for pc,t,k in shared))
    (o.out/"rejected.tsv").write_text("entry\treason\n"+"".join(f"{t:04X}\t{reason}\n" for t,reason in sorted(rejected.items())))
    summary={"functions":len(bodies),"instructions":sum(map(len,bodies.values())),"labels":len(labels),"named_functions":len(set(bodies)&set(labels)),
      "rejected":dict(Counter(rejected.values())),"cross_entry_edges":len(shared),"plan_sha256":hashlib.sha256(plan.read_bytes()).hexdigest()}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("W2_FUNCTION_PLAN_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
