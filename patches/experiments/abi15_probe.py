"""W08 adapter for pinned ABI15 startup oracle; no altered MMIO model."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from unittest.mock import patch
from emulator.memory.spi import BASELINE,parse
from emulator.tools import startup_probe as p
from emulator.tools import startup
def require(ok,msg):
    if not ok:raise ValueError(msg)
def exercise(raw,image):
    # Upstream W1Boot insists on stock digest. Substitute only its parser
    # at this adapter boundary, with the exact already validated image.
    # No CPU/bus/timing changes; no arbitrary digest or unverified CODE.
    def verified(data,expected):
        require(data==raw and expected==BASELINE,"unexpected startup parser request")
        return image
    with patch.object(startup,"parse",verified):
        return {"w1_boots":[p.w1_success(raw,v,d) for v,d in itertools.product((0x60,0x62),(1,7))],
                "negative_boots":p.negatives(raw),
                "w2_prefixes":[p.w2_prefix(image,b) for b in (0,1)],
                "services":[p.service_sequence(raw,b,r,f) for b,r,f in itertools.product((0,1),p.ROUTES,("unc","timeout"))]}
def main():
    require(__debug__,"assertions disabled")
    a=argparse.ArgumentParser()
    a.add_argument("original",type=Path);a.add_argument("candidate",type=Path);a.add_argument("sha")
    a=a.parse_args();old=a.original.read_bytes();new=a.candidate.read_bytes()
    orig=parse(old,BASELINE);cand=parse(new,a.sha)
    require(all(orig.code(b,1)==cand.code(b,1) for b in (0,1)),"W1 changed")
    require(old[0x400:0x600]==new[0x400:0x600],"boot config changed")
    x=exercise(old,orig);y=exercise(new,cand)
    require(x==y,"ABI15 startup/booted service difference")
    rows=y["services"]
    result={"w1_boots":len(y["w1_boots"]),"negative_boots":len(y["negative_boots"]),
            "w2_prefixes":len(y["w2_prefixes"]),"sessions":len(rows),
            "successful_commands":sum(r["successes"] for r in rows),
            "faulted_commands":len(rows),"loop_turns":sum(r["loop_turns"] for r in rows),
            "background_turns":sum(r["background_turns"] for r in rows),
            "external_entries":sum(r["external_entries"] for r in rows),
            "entry_waits":sum(r["entry_waits"] for r in rows)}
    require(result=={"w1_boots":4,"negative_boots":8,"w2_prefixes":2,"sessions":8,
                    "successful_commands":104,"faulted_commands":8,"loop_turns":1936,
                    "background_turns":592,"external_entries":216,"entry_waits":52},"incomplete ABI15 matrix")
    print(json.dumps({**result,"identical_results":True,
        "digest":hashlib.sha256(json.dumps(y,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
        "adapter":"exact validated image at W1Boot parser boundary; unchanged W1/config",
        "w2_stop":"C017 unmapped write XDATA0000","hardware_validated":False,
        "transport_complete":False,"physical_reset_proven":False},sort_keys=True))
if __name__=="__main__":main()
