#!/usr/bin/env python3
"""Build a W1 logical-origin graph intake from pinned W01 evidence.

The W01 classification constrains candidate decoding, not physical mapping
or execution. No new firmware image, no arbitrary linear sweep.
"""
import argparse
import csv
import hashlib
from pathlib import Path
from collections import defaultdict
PIN="205f39661faeb761c238b75e47b43b8e4801e534"
CODE={0:(44540,"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac"),
      1:(10236,"dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac")}
BLOBS={"gap_map.csv":"8ec48ff2e3efee95d413cd0573d13ca35b3207f4",
       "switch_cases.csv":"ad7949d927324b4b6a262149cba284d977424c90",
       "indirect_sites.csv":"f207ec3032caa69314f9dc4e9fe6e2db08e31abb",
       "orphan_functions.csv":"deb4b8155e4432c0e0fb338c15bf72f02a6d9080",
       "new_roots.csv":"7573a63cec01897b8364924e6fde48859de56468"}
def require(b,msg):
    if not b:raise ValueError(msg)
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\x00"+b).hexdigest()
def rows(folder,name):
    f=folder/name;b=f.read_bytes();require(blob(b)==BLOBS[name],"evidence blob mismatch "+name)
    return list(csv.DictReader(b.decode().splitlines()))
def h(s):return int(s,16)
def build(code,bank,folder):
    size,digest=CODE[bank];require(len(code)==size and hashlib.sha256(code).hexdigest()==digest,"W1 CODE mismatch")
    gaps=[];roots={0:"origin"};special={};orphans={}
    for r in rows(folder,"gap_map.csv"):
        if int(r["bank"])!=bank:continue
        a,b=h(r["start"]),h(r["end_exclusive"]);kind=r["classification"]
        require(0<=a<b<=size and b-a==int(r["bytes"]),"gap range")
        gaps.append((a,b,kind))
        if kind=="inline-constant-data":
            require(bank==0 and code[a-3:a]==bytes.fromhex("12 7c b5") and b-a==4,"inline constant")
            special[a-3]=(a,b,[b])
    gaps.sort()
    require(all(gaps[i-1][1]<=gaps[i][0] for i in range(1,len(gaps))),"overlap gaps")
    # Only non-orphan gaps are excluded; classified orphan regions have their
    # own unknown-state roots, and are not claimed reachable.
    excluded=[(a,b,k) for a,b,k in gaps if k!="orphan-code-shaped"]
    groups=defaultdict(list)
    for r in rows(folder,"switch_cases.csv"):groups[h(r["call"])].append(r)
    if bank==0:
        for call,rs in groups.items():
            a,b=h(rs[0]["table_start"]),h(rs[0]["table_end"])
            require(code[call:call+3]==bytes.fromhex("12 7c e6") and a==call+3,"switch call")
            require((a,b,"inline-switch-data") in gaps,"switch gap")
            expected=[];p=a
            while p+2<=b:
                t=int.from_bytes(code[p:p+2],"big");p+=2
                if t==0:
                    require(p+2==b,"switch terminator")
                    expected.append(("default",int.from_bytes(code[p:p+2],"big")));p+=2;break
                require(p<b,"truncated switch");expected.append((f"{code[p]:02X}",t));p+=1
            require(p==b and expected==[(r["key"],h(r["target"])) for r in rs],"switch table mismatch")
            special[call]=(a,b,sorted({t for k,t in expected}))
    for r in rows(folder,"indirect_sites.csv"):
        if int(r["bank"])!=bank:continue
        pc=h(r["site"]);require(code[pc]==0x73,"indirect opcode")
        if r["source"].startswith("inline"):continue
        targets=[h(x) for x in r["literal_targets"].split(";") if x]
        require(len(targets)==int(r["literal_targets_count"]),"candidate count")
        for t in targets:roots[t]="literal-candidate"
    for r in rows(folder,"new_roots.csv"):
        if int(r["bank"])==bank:roots[h(r["target"])]="W01-candidate"
    for r in rows(folder,"orphan_functions.csv"):
        if int(r["bank"])!=bank:continue
        a,b=h(r["entry"]),h(r["end_exclusive"])
        require(hashlib.sha256(code[a:b]).hexdigest()==r["sha256"],"orphan body mismatch")
        roots[a]="orphan";orphans[a]=b
    # Each non-gap region start is a classification root, not a proven caller.
    # No automatic root inside a data range or orphan body.
    last=0
    for a,b,k in gaps:
        if last<a:roots.setdefault(last,"classified-region")
        last=b
    if last<size:roots.setdefault(last,"classified-region")
    for a,b,k in gaps:
        if k=="orphan-code-shaped":roots.setdefault(a,"orphan-region")
    def valid(t):return 0<=t<size and not any(a<=t<b for a,b,k in excluded)
    require(all(map(valid,roots)),"root in excluded data")
    require(all(valid(t) for a,b,ts in special.values() for t in ts),"special target in data")
    lines=[f"H\t{bank}\t{size}\t{digest}"]
    for a,b,k in excluded:lines.append(f"D\t{a}\t{b}\t{k}")
    for t,k in sorted(roots.items()):lines.append(f"R\t{t}\t{k}")
    for pc,(a,b,ts) in sorted(special.items()):lines.append(f"C\t{pc}\t{a}\t{b}\t"+",".join(map(str,ts)))
    return lines,len(roots),len(special),sum(b-a for a,b,k in excluded)
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("evidence",type=Path);a.add_argument("out",type=Path);a.add_argument("--bank",type=int,choices=(0,1),required=True);o=a.parse_args()
    lines,roots,special,excluded=build(o.code.read_bytes(),o.bank,o.evidence)
    with o.out.open("x") as f:f.write("\n".join(lines)+"\n")
    print(f"W1_PLAN_PASS bank={o.bank} roots={roots} special={special} excluded_bytes={excluded}")
if __name__=="__main__":main()
