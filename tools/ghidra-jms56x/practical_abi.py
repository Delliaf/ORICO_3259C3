#!/usr/bin/env python3
"""Hash-bound ABI registry and W08 replacement-region boundary audit.
No new physical memory meanings, inferred universal ABI or firmware modification.
Outputs contain original-derived graph information: keep owner-local.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from collections import Counter
import pcode_flow as p
from w2_function_plan import SHA

# Existing bounded, independently reviewed evidence; these are analysis-only
# storage declarations, not general calling conventions or replacement approval.
REGISTRY = {
    "59F7": {"name":"jm_typed_read_b0","profile":"b0","convention":"__jm_read_b0","args":[["mem_type","R3"],["addr_hi","R2"],["addr_lo","R1"]],"return":"ACC","condition":"bank0; prior Phase15 bounded helper domain","evidence":"BOUNDED_ABI.md"},
    "5A10": {"name":"jm_typed_write_b0","profile":"b0","convention":"__jm_write_b0","args":[["mem_type","R3"],["base_hi","R2"],["base_lo","R1"],["offset","DPTR"],["value","ACC"]],"return":"void","condition":"bank0; prior Phase15 bounded helper domain","evidence":"BOUNDED_ABI.md"},
    "AB00": {"name":"jm_copy_xdata_b0","profile":"b0","convention":"__jm_copy_b0","args":[["length_code","R3"],["dst_hi","R4"],["dst_lo","R5"],["src_hi","R6"],["src_lo","R7"]],"return":"void","condition":"bank0; prior Phase15 bounded helper domain","evidence":"BOUNDED_ABI.md"},
    "AB1C": {"name":"jm_copy_code_b0","profile":"b0","convention":"__jm_copy_b0","args":[["length_code","R3"],["dst_hi","R4"],["dst_lo","R5"],["src_hi","R6"],["src_lo","R7"]],"return":"void","condition":"bank0; prior Phase15 bounded helper domain; CODE not XDATA source","evidence":"BOUNDED_ABI.md; W01 DIAG6J"},
    "CA3C": {"name":"jm_zero4_a","profile":"dynamic","convention":"__stdcall","args":[],"return":"PSW","condition":"CY bit7 is semantic predicate; PSW byte storage only; implicit DPS/bank/memory","evidence":"ABI_CONTRACTS.md"},
    "CAA2": {"name":"jm_zero4_b","profile":"dynamic","convention":"__stdcall","args":[],"return":"PSW","condition":"CY bit7 is semantic predicate; PSW byte storage only; implicit DPS/bank/memory","evidence":"ABI_CONTRACTS.md"},
    "C685": {"name":"jm_event_scan_b0","profile":"b0","convention":"__jm_unknown","args":[],"return":"R7","condition":"bank0 at entry and throughout; no explicit C arguments; implicit DPS/XDATA; R7 index or FF","evidence":"W08.3; original bounded return and CFG checks"}
}
SPANS = {
    "status_dispatch":(0xa178,0xa1cc,"da73a31da0b7cef100e0e7ec28cd90087d744b7a15aac40c6b2c227a615e3ebd"),
    "event_scan":(0xc685,0xc6ab,"8d87487da0914832826a33ee9a19b442ebec207e21238a833f4598402236fe64"),
    "unmap_prefix_and_guard":(0x308a,0x3167,"76c382c62fc24a515348473f1b3038c3135e2efd52db778ee1cb5b475bf4f3b9"),
    "unmap_replacement_span":(0x30d4,0x3167,"71fa24129669cd9fe561a9b2eebf78134bad7b2069228e907a4edb8209d12948")
}
ENDS={"59F7":0x5a10,"5A10":0x5a32,"AB00":0xab1c,"AB1C":0xab39,"CA3C":0xca5e,"CAA2":0xcac4,"C685":0xc6ac}
def require(cond,msg):
    if not cond:raise ValueError(msg)
def audit_span(code,g,lengths,start,end,digest):
    require(hashlib.sha256(code[start:end+1]).hexdigest()==digest,"span hash")
    inside={pc for pc in g[3] if start<=pc<=end}
    covered=set()
    for pc in inside:
        require(pc+lengths[pc]-1<=end,"instruction crosses end")
        covered.update(range(pc,pc+lengths[pc]))
    require(covered==set(range(start,end+1)),"span not completely represented by graph")
    incoming=sorted((pc,t,k) for pc,es in g[4].items() if pc not in inside for t,k in es if t in inside)
    outgoing=sorted((pc,t,k) for pc in inside for t,k in g[4].get(pc,[]) if t not in inside)
    roots=sorted(inside&g[2]);issues=sorted((pc,k) for pc,k in g[5] if pc in inside)
    terminal=sorted(pc for pc in inside if not g[4].get(pc))
    return {"start":start,"end_inclusive":end,"sha256":digest,"instructions":len(inside),"incoming":incoming,"outgoing":outgoing,"roots":roots,"issues":issues,"terminals":terminal,"interior_incoming":[x for x in incoming if x[1]!=start],"interior_roots":[pc for pc in roots if pc!=start],"whole_function_candidate":bool(terminal) and all(code[pc]==0x22 for pc in terminal) and not outgoing and not issues and not roots and not any(t!=start for pc,t,k in incoming),"scope":"known graph only; unknown indirect edges and IRQ not excluded"}
def plan(code,g,lengths,profile):
    rows=["H\t"+SHA+"\t"+profile]
    for key,s in REGISTRY.items():
        if s["profile"]!=profile:continue
        start=int(key,16);end=ENDS[key];pc=start;body=[]
        while pc<end:
            require(pc in lengths and pc+lengths[pc]<=end,"unverified instruction body")
            body.append((pc,lengths[pc]));pc+=lengths[pc]
        require(pc==end,"body end")
        starts={pc for pc,n in body}
        require(not any(pc in starts for pc,k in g[5]),"unresolved instruction")
        for pc,n in body:
            require(all(t in starts and k in ("branch","fall") for t,k in g[4].get(pc,[])),"nonlocal body")
            if not g[4].get(pc):require(code[pc]==0x22,"ordinary return required")
        args=",".join(n+":"+loc for n,loc in s["args"]) or "-"
        rows.append("\t".join(["F",str(start),s["name"],s["convention"],s["return"],args,",".join(f"{pc}:{n}" for pc,n in body),s["condition"],s["evidence"]]))
    return "\n".join(rows)+"\n"
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();require(len(code)==0xdf65 and hashlib.sha256(code).hexdigest()==SHA,"baseline")
    g=p.load(o.pcode,code);lengths={}
    with o.pcode.open() as f:
        for line in f:
            a=line.rstrip("\n").split("\t")
            if a[0]=="I":lengths[int(a[1])]=int(a[2])
    report={k:audit_span(code,g,lengths,*v) for k,v in SPANS.items()}
    o.out.mkdir(mode=0o700,exist_ok=False)
    for profile in ("dynamic","b0"):(o.out/f"abi-{profile}.tsv").write_text(plan(code,g,lengths,profile))
    (o.out/"registry.json").write_text(json.dumps({"code_sha256":SHA,"graph_sha256":hashlib.sha256(o.pcode.read_bytes()).hexdigest(),"overrides":REGISTRY,"scope":"bounded analysis only; no universal ABI or hardware proof"},indent=2,sort_keys=True)+"\n")
    (o.out/"w08-boundaries.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("PRACTICAL_ABI_PLAN_PASS overrides="+str(len(REGISTRY)))
    for k,v in report.items():
        print(k,"instructions="+str(v["instructions"]),"incoming="+str(len(v["incoming"])),"interior="+str(len(v["interior_incoming"])),"outgoing="+str(len(v["outgoing"])),"roots="+str(len(v["roots"])),"ordinary="+str(v["whole_function_candidate"]))
if __name__=="__main__":main()
