"""Compare exact packed cross-window image at original W2 foreground boundary."""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse
from emulator.tools import w2_foreground_entry as f
from cross_policy import check_hashes,require,JOINT
from cross_views import validate
def main():
    require(__debug__,"upstream assertions disabled")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("candidate",type=Path);p.add_argument("manifest",type=Path)
    a=p.parse_args();raw=a.original.read_bytes();packed=a.candidate.read_bytes()
    check_hashes(raw,packed)
    old=parse(raw,BASELINE);new=parse(packed,JOINT)
    validate(old,new,json.loads(a.manifest.read_text())["edits"],require)
    cases=((False,()),(True,()),(True,(0,)),(True,(0,0)),(True,(0,0,0)),
           (True,(0,0,1)),(True,(0,0,0,0)),(True,(0,0,1,0)),
           (True,(255,255,0,255)),(True,(255,255,255,255)),
           (True,(0x80,0x55,0,0xaa)),(True,(0x55,0x80,0x80,0x55)))
    x=[f.run_case(old,b,*c) for b in (0,1) for c in cases]
    y=[f.run_case(new,b,*c) for b in (0,1) for c in cases]
    require(x==y and len(y)==24 and sum(r["foreground_entry"] for r in y)==12,"240B mismatch")
    print(json.dumps({"cases":24,"replays":24,"foreground_entries":12,"expected_omitted_traps":12,
          "identical_results":True,"rows":y,
          "digest":hashlib.sha256(json.dumps(y,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
          "physical_readback_proven":False,"foreground_iteration_proven":False,"hardware_validated":False},sort_keys=True))
if __name__=="__main__":main()
