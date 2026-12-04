#!/usr/bin/env python3
"""Compare simple paged MOVX hypotheses against explicitly supplied observations.
Does not collect hardware observations or promote any model to silicon truth.
"""
import argparse
import json
from pathlib import Path
from page_hypothesis import valid_sfr

OPS={0xe2:("read",0),0xe3:("read",1),0xf2:("write",0),0xf3:("write",1)}

def uint(v,maximum,label):
    if type(v) is not int or not 0<=v<=maximum:
        raise ValueError(f"invalid {label}")
    return v

def evaluate(doc):
    if not isinstance(doc,dict) or doc.get("schema")!=1:
        raise ValueError("schema 1 required")
    if doc.get("window")!=2 or type(doc.get("bank")) is not int or doc["bank"] not in (0,1):
        raise ValueError("one explicit W2 bank required")
    baseline=doc.get("spi_sha256","")
    if not isinstance(baseline,str) or len(baseline)!=64 or any(c not in "0123456789abcdef" for c in baseline):
        raise ValueError("SPI SHA-256 required")
    candidates=doc.get("candidate_sfrs")
    if not isinstance(candidates,list) or not candidates or any(not valid_sfr(v) for v in candidates) or len(candidates)!=len(set(candidates)):
        raise ValueError("explicit distinct supported SFR candidates required")
    rows=doc.get("observations")
    if not isinstance(rows,list) or not rows:
        raise ValueError("nonempty observations required")
    normalized=[]
    for row in rows:
        if not isinstance(row,dict): raise ValueError("observation object required")
        opcode=uint(row["opcode"],255,"opcode")
        if opcode not in OPS: raise ValueError("not a paged MOVX opcode")
        if not isinstance(row.get("source"),str) or not row["source"].strip():
            raise ValueError("observation provenance required")
        pc=uint(row["pc"],65535,"PC")
        offset=uint(row["ri_value"],255,"Ri value")
        target=uint(row["xdata_address"],65535,"XDATA address")
        sfrs=row.get("sfr_before")
        if not isinstance(sfrs,dict): raise ValueError("SFR snapshot required")
        parsed={}
        for key,value in sfrs.items():
            address=uint(int(key,0),255,"SFR address")
            if address<0x80 or address in parsed: raise ValueError("invalid or duplicate SFR address")
            parsed[address]=uint(value,255,"SFR byte")
        normalized.append((opcode,pc,offset,target,parsed))
    results=[]
    def score(name,lookup):
        matched=missing=contradictions=0
        for _,_,offset,target,sfrs in normalized:
            # Even without a page observation, a low-byte mismatch refutes this family.
            if target&255!=offset:
                contradictions+=1;continue
            page=lookup(sfrs)
            if page is None: missing+=1
            elif (page<<8)|offset==target: matched+=1
            else: contradictions+=1
        status="rejected" if contradictions else "incomplete" if missing else "consistent"
        results.append({"candidate":name,"matched":matched,"missing":missing,"contradictions":contradictions,"status":status})
    for sfr in candidates: score(f"SFR:0x{sfr:02X}",lambda values,s=sfr:values.get(s))
    # Compare every possible fixed high byte, not only page zero.
    for constant in range(256): score(f"constant:0x{constant:02X}",lambda values,c=constant:c)
    consistent=[r["candidate"] for r in results if r["status"]=="consistent"]
    incomplete=[r["candidate"] for r in results if r["status"]=="incomplete"]
    pages=sorted({target>>8 for _,_,_,target,_ in normalized})
    opcodes=sorted({opcode for opcode,*_ in normalized})
    sufficient=len(pages)>=2 and set(opcodes)==set(OPS)
    status=("unique-consistent-within-tested-family" if sufficient and len(consistent)==1 and not incomplete
            else "no-consistent-tested-candidate" if not consistent and not incomplete
            else "unresolved")
    return {"schema":1,"spi_sha256":baseline,"bank":doc["bank"],"window":2,
            "status":status,"physical_mapping_verified":False,"observation_count":len(normalized),
            "coverage":{"pages":pages,"opcodes":opcodes,"sufficient_for_unique_label":sufficient},
            "consistent":consistent,"incomplete":incomplete,
            "candidates":results,
            "limit":"Only high-byte=SFR or constant tested. No silicon proof, aliasing or other page functions tested."}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("observations",type=Path)
    o=a.parse_args()
    print(json.dumps(evaluate(json.loads(o.observations.read_text())),indent=2))
if __name__=="__main__": main()
