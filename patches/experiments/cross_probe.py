"""Exact cross-window adapter: independently validated code views, no new model."""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse
from cross_views import validate

def require(ok,msg):
    if not ok:raise ValueError(msg)

def main():
    require(__debug__,"assertions disabled")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("candidate",type=Path)
    p.add_argument("sha");p.add_argument("manifest",type=Path)
    p.add_argument("suite",choices=("startup","c09b"))
    a=p.parse_args();raw=a.original.read_bytes();packed=a.candidate.read_bytes()
    orig=parse(raw,BASELINE);cand=parse(packed,a.sha)
    validate(orig,cand,json.loads(a.manifest.read_text())["edits"],require)
    for off in (0,0x20000):
        require(raw[off+0x400:off+0x1000]==packed[off+0x400:off+0x1000],"config")
    require(raw[0x40000:]==packed[0x40000:],"suffix")
    if a.suite=="startup":
        from abi15_probe import exercise
        old=exercise(raw,orig);new=exercise(raw,cand)
        require(old==new,"booted service difference")
        rows=new["services"]
        r={"w1_boots":len(new["w1_boots"]),"negative_boots":len(new["negative_boots"]),
           "w2_prefixes":len(new["w2_prefixes"]),"sessions":len(rows),
           "successful_commands":sum(v["successes"] for v in rows),
           "faulted_commands":len(rows),"loop_turns":sum(v["loop_turns"] for v in rows),
           "background_turns":sum(v["background_turns"] for v in rows),
           "external_entries":sum(v["external_entries"] for v in rows),
           "entry_waits":sum(v["entry_waits"] for v in rows)}
        require(r=={"w1_boots":4,"negative_boots":8,"w2_prefixes":2,"sessions":8,
                    "successful_commands":104,"faulted_commands":8,"loop_turns":1936,
                    "background_turns":592,"external_entries":216,"entry_waits":52},"startup matrix")
    else:
        from emulator.tools import w2_c09b as c
        cases=((None,None),(0,None),(0,0),(0x80,0),(0xff,0),(0x55,0),(0,1),(0xff,255))
        old=[c.run_case(orig,b,*x) for b in (0,1) for x in cases]
        new=[c.run_case(cand,b,*x) for b in (0,1) for x in cases]
        require(old==new and len(new)==16,"C09B regression")
        r={"cases":len(new),"replays":len(new),"rows":new}
    print(json.dumps({**r,"digest":hashlib.sha256(json.dumps(new,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
        "identical_results":True,"hardware_validated":False,"physical_transport_proven":False},sort_keys=True))
if __name__=="__main__":main()
