#!/usr/bin/env python3
"""Baseline-only W2 dispatch analysis. Validate Phase20 evidence against actual SPI bytes.
Writes local analysis plans, never modifies firmware or infers physical mapping.
"""
import argparse
import csv
import hashlib
import json
import os
from collections import defaultdict
from pathlib import Path
from import_spi import BASELINE, parser

PIN="6a340aac9139de81f9c72957af0015ae91e7da89"
EVIDENCE={
    "inline_sites.csv":"90d5130dd9a330e64ac19f940768dab19b566485",
    "switch_targets.csv":"d45d678109310ac5039eddc05599cd6c4e67f60b",
    "callback_sources.csv":"c1261985158ed1495a5c779e30de4ad223cb5491",
    "callback_literal_pairs.csv":"37077246218d90f03762eb4dc7916a53227b1d3a",
    "callback_other_writes.csv":"dc13e19db72c36995ce42f9165461375d859dbe5",
    "movc_origins.csv":"2fa0237e3a7e2ea24d07ba1eef178681f6cb1b21",
}

def require(condition,reason):
    if not condition: raise ValueError(reason)

def sha(b): return hashlib.sha256(b).hexdigest()
def blob(b): return hashlib.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()
def num(s): return int(s,16)

def read_evidence(root):
    out={}
    for name,digest in EVIDENCE.items():
        b=(root/name).read_bytes()
        require(blob(b)==digest,"evidence blob mismatch: "+name)
        out[name]=list(csv.DictReader(b.decode("utf-8").splitlines()))
    return out

def analyze(code,ev):
    require(len(code)==0xdf65,"incorrect W2 candidate extent")
    def at(p,n):
        require(type(p) is int and 0<=p<=len(code)-n,"CODE out of bounds")
        return code[p:p+n]
    def call(p,target,op=0x12):
        require(at(p,3)==bytes([op,target>>8,target&255]),f"transfer mismatch at {p:04X}")
    def be(p,n): return int.from_bytes(at(p,n),"big")
    copies=[];switches=[];callbacks=[];data=[];edges=[]
    for row in ev["inline_sites.csv"]:
        p,start,end=map(num,(row["call"],row["code_data_start"],row["continuation"]))
        call(p,0x5a62)
        require(start==p+3 and end==p+7 and end<len(code),"invalid inline extent")
        require(sha(at(start,4))==row["literal_sha256"],"inline literal hash mismatch")
        copies.append({"call":p,"start":start,"end":end,"helper":0x5a62,"literal_sha256":row["literal_sha256"]})
        data.append((start,end))
        edges.append({"from":p,"to":end,"kind":"inline-continuation","complete_local":True})
    groups=defaultdict(list)
    for row in ev["switch_targets.csv"]: groups[num(row["call"])].append(row)
    for p,rows in sorted(groups.items()):
        width=int(rows[0]["key_bits"])//8
        require(width in (1,2) and all(int(r["key_bits"])==width*8 for r in rows),"bad key width")
        helper=0x5a93 if width==1 else 0x5ab9
        call(p,helper)
        start=q=p+3;cases=[];keys=set();default=None
        for i,row in enumerate(rows):
            target=be(q,2);q+=2
            if row["key"]=="default":
                require(target==0 and i==len(rows)-1,"bad switch terminator")
                target=be(q,2);q+=2
                require(target==num(row["target"]),"default target mismatch")
                default=target
            else:
                key=be(q,width);q+=width
                require(target!=0 and target==num(row["target"]) and key==num(row["key"]) and key not in keys,"switch record mismatch")
                keys.add(key);cases.append({"key":key,"target":target})
            require(0<=target<len(code),"switch target outside CODE")
        require(default is not None,"missing default")
        switches.append({"call":p,"start":start,"end":q,"helper":helper,"key_bits":width*8,"cases":cases,"default":default})
        data.append((start,q))
        for c in cases: edges.append({"from":p,"to":c["target"],"kind":"inline-switch-case","key":c["key"],"complete_local":True})
        edges.append({"from":p,"to":default,"kind":"inline-switch-default","complete_local":True})
    candidates=defaultdict(set);writers=defaultdict(int);other=defaultdict(int)
    for row in ev["callback_literal_pairs.csv"]:
        hi,lo=map(num,row["source_pair"].split(":"))
        p,target=map(num,(row["writer"],row["candidate_target"]))
        require(lo==hi+1 and 0<=target<len(code),"invalid callback candidate")
        # Adjacent MOV direct,#imm stores; accept either ordering of the fixed pair.
        a,b=at(p,3),at(p+3,3)
        expected={bytes([0x75,hi,target>>8]),bytes([0x75,lo,target&255])}
        require({a,b}==expected,"callback literal writer mismatch")
        candidates[(hi,lo)].add(target);writers[(hi,lo)]+=1
    for row in ev["callback_other_writes.csv"]: other[tuple(map(num,row["source_pair"].split(":")))]+=1
    for row in ev["callback_sources.csv"]:
        p=num(row["call"]);hi,lo=map(num,row["source_pair"].split(":"));th,tl=map(num,row["temporary_pair"].split(":"))
        transfer=row["transfer"]
        require(transfer in ("LCALL","LJMP"),"unknown transfer")
        call(p,0x5ae6,0x12 if transfer=="LCALL" else 0x02)
        require(at(p-10,10)==bytes([0x85,hi,th,0x85,lo,tl,0xaa,th,0xa9,tl]),"callback source prefix mismatch")
        targets=sorted(candidates[(hi,lo)])
        require(targets,"no candidate callback target")
        callbacks.append({"call":p,"helper":0x5ae6,"transfer":transfer,"source_pair":[hi,lo],"temporary_pair":[th,tl],
                          "candidate_targets":targets,"literal_writer_count":writers[(hi,lo)],
                          "other_direct_writer_count":other[(hi,lo)],"complete":False})
        for target in targets: edges.append({"from":p,"to":target,"kind":"callback-candidate","complete_local":False})
    end=0
    for a,b in sorted(data):
        require(end<=a<b<=len(code),"overlapping inline ranges");end=b
    for p in [x["call"] for x in copies+switches+callbacks]+[e["to"] for e in edges]:
        require(not any(a<=p<b for a,b in data),"flow enters inline data")
    require((len(copies),len(switches),sum(len(s["cases"]) for s in switches),len(callbacks),sum(writers.values()))==(17,4,47,9,388),"unexpected Phase20 counts")
    movc=[]
    for row in ev["movc_origins.csv"]:
        if row["context"]!="W2both": continue
        p=num(row["cpu"])
        require(at(p,1)[0] in (0x83,0x93),"MOVC opcode mismatch")
        movc.append({"address":p,"class":row["origin_class"],"evidence":row["conditional_evidence"]})
    require(len(movc)==43,"W2 MOVC count mismatch")
    return {"copies":copies,"switches":switches,"callbacks":callbacks,"movc":movc,"edges":edges}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("spi",type=Path)
    a.add_argument("--emulator-root",type=Path,required=True)
    a.add_argument("--evidence",type=Path,required=True)
    a.add_argument("--out",type=Path,required=True)
    o=a.parse_args()
    os.umask(0o077)
    m=parser(o.emulator_root.resolve())
    im=m.parse(m.read_source(o.spi),BASELINE)
    ev=read_evidence(o.evidence)
    code=im.code(0,2)[:0xdf65]
    require(code==im.code(1,2)[:0xdf65],"W2 bank views differ")
    plan=analyze(code,ev)
    plan.update({"schema":1,"baseline":im.digest,"w01_pin":PIN,"w2_sha256":sha(code),"banks":[0,1],"physical_mapping_verified":False})
    o.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    (o.out/"dispatch.json").write_text(json.dumps(plan,indent=2)+"\n")
    lines=[f"H\t{plan['w2_sha256']}\t{len(code)}"]
    for c in plan["copies"]: lines.append(f"C\t{c['call']}\t{c['start']}\t{c['end']}\t{c['helper']}")
    for c in plan["switches"]:
        lines.append(f"S\t{c['call']}\t{c['start']}\t{c['end']}\t{c['helper']}\t{c['key_bits']}\t{c['default']}\t"+",".join(f"{r['key']}:{r['target']}" for r in c["cases"]))
    for c in plan["callbacks"]:
        lines.append(f"D\t{c['call']}\t{c['helper']}\t{c['transfer']}\t"+":".join(f"{v:02X}" for v in c["source_pair"])+"\t"+",".join(str(t) for t in c["candidate_targets"]))
    for c in plan["movc"]:
        lines.append(f"M\t{c['address']}\t{c['class']}\t{c['evidence'].replace(chr(9),' ')}")
    (o.out/"dispatch.tsv").write_text("\n".join(lines)+"\n")
    print(json.dumps({"status":"PHASE20_PLAN_PASS","copies":len(plan["copies"]),"switches":len(plan["switches"]),"switch_records":sum(len(x["cases"]) for x in plan["switches"]),"callbacks":len(plan["callbacks"]),"movc":len(plan["movc"]),"edges":len(plan["edges"]),"both_w2_views_match":True,"code_sha256":sha(code)}))
if __name__=="__main__": main()
