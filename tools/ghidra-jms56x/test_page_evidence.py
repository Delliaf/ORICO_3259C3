#!/usr/bin/env python3
"""Synthetic candidate discrimination, including incomplete and contradictory evidence."""
import copy
from page_evidence import evaluate
def make():
    d={"schema":1,"window":2,"bank":0,"spi_sha256":"0"*64,"candidate_sfrs":[0xa0,0x96],"observations":[]}
    for page in [0x12,0x34]:
        for op in [0xe2,0xe3,0xf2,0xf3]:
            off=(page+op)&255
            d["observations"].append({"source":"synthetic fixture only","pc":0x100+op,"opcode":op,"ri_value":off,
                "xdata_address":page*256+off,"sfr_before":{"0xa0":page,"0x96":page^0x80}})
    return d

def run():
    d=make()
    r=evaluate(d)
    assert r["status"]=="unique-consistent-within-tested-family" and r["consistent"]==["SFR:0xA0"]
    assert not r["physical_mapping_verified"]
    assert len(r["candidates"])==258
    ambiguous=copy.deepcopy(d)
    for row in ambiguous["observations"]: row["sfr_before"]["0x96"]=row["sfr_before"]["0xa0"]
    r=evaluate(ambiguous)
    assert r["status"]=="unresolved" and len(r["consistent"])==2
    missing=copy.deepcopy(d)
    for row in missing["observations"]: row["sfr_before"].pop("0x96")
    r=evaluate(missing)
    assert r["status"]=="unresolved" and r["incomplete"]==["SFR:0x96"]
    bad=copy.deepcopy(d)
    bad["observations"][0]["xdata_address"]^=1
    assert evaluate(bad)["status"]=="no-consistent-tested-candidate"
    low=copy.deepcopy(d);low["observations"]=low["observations"][:1]
    assert evaluate(low)["status"]=="unresolved"
    bad=copy.deepcopy(d);bad["observations"][0]["opcode"]=0x90
    try: evaluate(bad)
    except ValueError: pass
    else: raise AssertionError("nonpaged opcode accepted")
    bad=copy.deepcopy(d);bad["candidate_sfrs"]=[0x86]
    try: evaluate(bad)
    except ValueError: pass
    else: raise AssertionError("aliased candidate accepted")
    print("PAGE_EVIDENCE_PASS cases=7")
if __name__=="__main__":run()
