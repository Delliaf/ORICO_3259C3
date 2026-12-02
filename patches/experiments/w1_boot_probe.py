"""W1b0 init experiment: replay the unchanged upstream ABI15 oracle."""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse
from abi15_probe import exercise,require

def main():
    require(__debug__,"assertions disabled")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("candidate",type=Path)
    p.add_argument("sha");p.add_argument("edits",type=Path)
    a=p.parse_args()
    raw=a.original.read_bytes();packed=a.candidate.read_bytes()
    orig=parse(raw,BASELINE);cand=parse(packed,a.sha)
    expected=bytearray(orig.code(0,1))
    for edit in json.loads(a.edits.read_text()):
        require(edit["window"]=="W1" and edit["bank"]==0,"unexpected experiment window")
        off=int(edit["offset"],16);old=bytes.fromhex(edit["expected"]);new=bytes.fromhex(edit["replacement"])
        require(expected[off:off+len(old)]==old and len(old)==len(new),"invalid edit")
        expected[off:off+len(old)]=new
    require(bytes(expected)==cand.code(0,1),"unexpected decoded W1 change")
    require(orig.code(1,1)==cand.code(1,1) and all(orig.code(i,2)==cand.code(i,2) for i in (0,1)),
            "other code view changed")
    require(raw[0x400:0x1000]==packed[0x400:0x1000] and raw[0x20000:]==packed[0x20000:],"config/bank1 changed")
    old=exercise(raw,orig);new=exercise(raw,cand)
    require(old==new,"W1 startup/service oracle differs")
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
                "background_turns":592,"external_entries":216,"entry_waits":52},"incomplete startup matrix")
    print(json.dumps({**r,"identical_results":True,
        "digest":hashlib.sha256(json.dumps(new,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
        "adapter":"exact validated W1b0 edits only; unmodified upstream exercise",
        "hardware_validated":False,"physical_reset_proven":False,"transport_complete":False},sort_keys=True))
if __name__=="__main__":main()
