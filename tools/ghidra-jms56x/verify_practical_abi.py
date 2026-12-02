#!/usr/bin/env python3
"""Check practical ABI exports, original caller evidence and W08 boundary audit."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from practical_abi import REGISTRY,SPANS,SHA
def need(ok,msg):
    if not ok:raise ValueError(msg)
def table(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("plan",type=Path);a.add_argument("dynamic",type=Path);a.add_argument("bank0",type=Path);o=a.parse_args()
    code=o.code.read_bytes();need(hashlib.sha256(code).hexdigest()==SHA,"baseline")
    need(code[0x4500:0x450b].hex()=="12c685904b08eff0bfff02","caller R7 use")
    reg=json.loads((o.plan/"registry.json").read_text())
    need(reg["code_sha256"]==SHA and reg["overrides"]==REGISTRY,"registry")
    expected={"59F7":("ACC:1",4,16),"5A10":("<UNASSIGNED>",0,23),"AB00":("<UNASSIGNED>",0,16),"AB1C":("<UNASSIGNED>",0,17),"CA3C":("PSW:1",1,22),"CAA2":("PSW:1",1,22),"C685":("JM_R7:1",5,22)}
    seen=set()
    for profile,root in (("dynamic",o.dynamic),("b0",o.bank0)):
        for r in table(root/"functions.tsv"):
            k=r["entry"];need(k not in seen and k in expected,"entry")
            seen.add(k);s=REGISTRY[k];storage,returns,n=expected[k]
            need(r["profile"]==profile==s["profile"] and r["name"]==s["name"] and r["convention"]==s["convention"],"profile")
            need(int(r["params"])==len(s["args"]) and r["return_storage"]==storage and int(r["high_return_values"])==returns and int(r["instructions"])==n,"signature")
            c=(root/(s["name"]+".c")).read_text()
            need(c.startswith("/* ANALYSIS ONLY.") and s["name"] in c,"C warning")
        actual=table(root/"storage.tsv")
        need(len(actual)==sum(len(s["args"]) for s in REGISTRY.values() if s["profile"]==profile),"arg inventory")
        for r in actual:
            s=REGISTRY[r["entry"]];location=dict(s["args"])[r["argument"]]
            expected_loc="JM_"+location+":1" if location.startswith("R") else location+(":2" if location=="DPTR" else ":1")
            need(r["storage"]==expected_loc,"argument location")
    need(seen==set(REGISTRY),"missing ABI")
    report=json.loads((o.plan/"w08-boundaries.json").read_text())
    expected_counts={"status_dispatch":(42,8,12,False),"event_scan":(22,1,0,True),"unmap_prefix_and_guard":(143,1,2,False),"unmap_replacement_span":(95,4,1,False)}
    need(report.keys()==SPANS.keys(),"W08 inventory")
    for k,r in report.items():
        start,end,digest=SPANS[k]
        need((r["start"],r["end_inclusive"],r["sha256"])==(start,end,digest),"span identity")
        need(hashlib.sha256(code[start:end+1]).hexdigest()==digest,"span digest")
        need((r["instructions"],len(r["incoming"]),len(r["outgoing"]),r["whole_function_candidate"])==expected_counts[k],"boundary counts")
        need(not r["interior_incoming"] and not r["interior_roots"] and not r["issues"],"unexpected interior or unresolved site")
    need(report["event_scan"]["incoming"]==[[0x4500,0xc685,"call"]],"event caller")
    c=(o.bank0/"jm_event_scan_b0.c").read_text()
    for x in ("0","1","2","3","0xff"):need("return "+x+";" in c,"event result "+x)
    print("PRACTICAL_ABI_VERIFY_PASS entries=7 params=18 event_returns=5 w08_spans=4")
if __name__=="__main__":main()
