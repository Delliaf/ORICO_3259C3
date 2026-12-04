#!/usr/bin/env python3
"""Provenance-bound W1 ordinary-function candidates for local Ghidra export.
No guessed ABI, tail-call resolution, IRQ, physical CODE map or complete CFG.
"""
import argparse
from collections import Counter,defaultdict
import hashlib
import json
from pathlib import Path
import pcode_flow as p
from w1_flow_plan import CODE,rows,blob

W01="b3274898468abeb7d930ac4d724b321e19950512"
E4B="cbbffb4fae8e35783ef46ab7d142b235e6b4e78b"
OLD="205f39661faeb761c238b75e47b43b8e4801e534"
EVIDENCE={
 "REPORT_22A6e.md":("ad49ab422885837246925b075e3caa4dbca6963f",W01),
 "E4B_FINALIZER.md":("e60c08d8a3c4badc784400e0aef2b7e36fc06541",E4B),
 "E4B_COMPLETION.md":("b0239c369bfb67774f4deb4a5c8b79dcd04674a8","ec7a7e63477229ab1269054cfe20d07877579c3f"),
}
# Names denote bounded observed software behavior, not hardware meaning.
NAMES={
 0x7c9d:("jm_read_be32","REPORT_22A6e.md"),
 0x7ca9:("jm_write_be32","REPORT_22A6e.md"),
 0x72c6:("jm_transfer_prepare_fragment","REPORT_22A6e.md"),
 0x8311:("jm_bit4_scan_entry","REPORT_22A6e.md"),
 0xa61a:("jm_aux_queue_gate","REPORT_22A6e.md"),
 0xa4a7:("jm_alternate_cleanup","REPORT_22A6e.md"),
 0x7fd2:("jm_advance_fragment","REPORT_22A6e.md"),
 0x99a2:("jm_pending_packet_dispatch","E4B_FINALIZER.md"),
 0x8272:("jm_response_finalize","E4B_FINALIZER.md"),
 0xa7aa:("jm_f7_marker_update","E4B_COMPLETION.md"),
 0xa430:("jm_fd_marker_update","E4B_COMPLETION.md"),
 0x73f4:("jm_f7_marker_dispatch","E4B_COMPLETION.md"),
 0x76a6:("jm_fd_marker_dispatch","E4B_COMPLETION.md"),
}
def require(b,msg):
    if not b:raise ValueError(msg)
def partition(code,g,extra):
    spaces,regs,roots,ops,edges,issues=g
    targets={t for es in edges.values() for t,k in es if k=="call"}
    entries=targets|set(extra)
    issue={pc for pc,k in issues}
    accepted={};rejected={}
    for entry in sorted(entries):
        if entry not in ops:rejected[entry]="entry-not-decoded";continue
        todo=[entry];body=set();ret=0;reason=None
        while todo:
            pc=todo.pop()
            if pc in body:continue
            if pc not in ops or pc in issue:reason="unresolved";break
            if pc!=entry and pc in entries:reason="cross-entry";break
            body.add(pc)
            if len(body)>4096:reason="body-limit";break
            es=edges.get(pc,[])
            if not es:
                if code[pc]!=0x22:reason="nonordinary-exit";break
                ret+=1;continue
            if any(k=="barrier" for t,k in es):
                # Ordinary CALL with a local continuation only; inline and
                # computed return structures remain unpartitioned.
                ca=[t for t,k in es if k=="call"]
                co=[t for t,k in es if k=="barrier"]
                length=3 if code[pc]==0x12 else 2 if code[pc]&31==17 else 0
                if len(es)!=2 or len(ca)!=1 or len(co)!=1 or not length or co[0]!=pc+length:
                    reason="special-continuation";break
                todo.append(co[0])
            elif any(k not in ("fall","branch") for t,k in es):
                reason="unsupported-edge";break
            else:todo.extend(t for t,k in es)
        if reason or not ret:rejected[entry]=reason or "no-ret";continue
        accepted[entry]=body
    # Reject all overlapping candidates, not an arbitrary winner.
    owners=defaultdict(list)
    for entry,body in accepted.items():
        for pc in body:owners[pc].append(entry)
    overlap={t for v in owners.values() if len(v)>1 for t in v}
    for t in overlap:del accepted[t];rejected[t]="overlap"
    return accepted,rejected
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("evidence",type=Path);a.add_argument("out",type=Path);a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    code=o.code.read_bytes();digest=hashlib.sha256(code).hexdigest();require((len(code),digest)==CODE[o.bank],"baseline")
    g=p.load(o.pcode,code);labels={}
    for r in rows(o.evidence,"orphan_functions.csv"):
        if int(r["bank"])!=o.bank:continue
        t=int(r["entry"],16);z=int(r["end_exclusive"],16)
        require(hashlib.sha256(code[t:z]).hexdigest()==r["sha256"],"orphan body")
        labels[t]=("jm_"+r["description"],OLD+":phase13/orphan_functions.csv","orphan-candidate")
    if o.bank==0:
        for t,(name,file) in NAMES.items():
            raw=(o.evidence/file).read_bytes();h,pin=EVIDENCE[file]
            require(h is not None and blob(raw)==h,"report blob "+file)
            require(f"{t:04X}" in raw.decode(),"report address "+name)
            labels[t]=(name,pin+":"+file,"bounded-software")
    # Fragment labels must not seed function entries.
    extra={t for t,(name,_,kind) in labels.items() if "fragment" not in name}
    bodies,rejected=partition(code,g,extra)
    o.out.mkdir(mode=0o700,exist_ok=False)
    lines=[f"H\t{o.bank}\t{digest}\t{hashlib.sha256(o.pcode.read_bytes()).hexdigest()}"]
    # Instruction lengths are exported in I rows; validate nonoverlap.
    lengths={}
    with o.pcode.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    for t,(name,source,kind) in sorted(labels.items()):
        if t in g[3]:lines.append(f"L\t{t}\t{name}\t{source}\t{kind}")
    for t,body in sorted(bodies.items()):
        name=labels.get(t,(f"w1b{o.bank}_{t:04x}","",""))[0]
        spans=",".join(f"{pc}:{lengths[pc]}" for pc in sorted(body))
        lines.append(f"F\t{t}\t{name}\t{spans}")
    plan=o.out/"functions.tsv";plan.write_text("\n".join(lines)+"\n")
    summary={"bank":o.bank,"functions":len(bodies),"instructions":sum(map(len,bodies.values())),
             "labels":sum(t in g[3] for t in labels),"rejected":dict(Counter(rejected.values())),
             "named_functions":sum(t in labels for t in bodies),"plan_sha256":hashlib.sha256(plan.read_bytes()).hexdigest()}
    (o.out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print("W1_FUNCTION_PLAN_PASS",json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
