"""Run the pinned ABI14 upstream main-loop oracle on actual packed images."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse
from emulator.memory.code_map import CodeMap
from emulator.tools import main_loop_probe as m

def require(ok,message):
    if not ok:raise ValueError(message)

def execute(image):
    code=CodeMap.image_view(image,0,1)
    loops=m.loop_matrix(code);writers=m.writer_matrix(code)
    rows=[]
    for bank,route,failure,guard in itertools.product((0,1),m.ROUTES,("unc","timeout"),(0,255)):
        rows.append(m.sequence(code,CodeMap.image_view(image,bank,2),route,failure,guard)|{"bank":bank,"guard":guard})
    return {"loop_matrix":loops,"guard_writers":writers,"rows":rows}

def main():
    require(__debug__,"upstream assertions disabled")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("candidate",type=Path);p.add_argument("sha")
    p.add_argument("--cross-manifest",type=Path)
    a=p.parse_args()
    raw=a.original.read_bytes();packed=a.candidate.read_bytes()
    stock=parse(raw,BASELINE);candidate=parse(packed,a.sha)
    if a.cross_manifest:
        from cross_policy import check_hashes
        from cross_views import validate
        check_hashes(raw,packed)
        validate(stock,candidate,json.loads(a.cross_manifest.read_text())["edits"],require)
    else:
        require(all(stock.code(b,1)==candidate.code(b,1) for b in (0,1)),"unexpected W1 change")
    old=execute(stock);new=execute(candidate)
    require(old==new,"ABI14 main-loop original/candidate mismatch")
    rows=new["rows"]
    result={"sessions":len(rows),"successful_commands":sum(r["successes"] for r in rows),
            "faulted_commands":len(rows),"loop_turns":sum(r["loop_turns"] for r in rows),
            "external_entries":sum(r["external_entries"] for r in rows),
            "entry_waits":sum(r["waits"] for r in rows),"guard_waits":sum(r["guard_waits"] for r in rows)}
    require(result=={"sessions":16,"successful_commands":240,"faulted_commands":16,"loop_turns":2992,
                     "external_entries":496,"entry_waits":120,"guard_waits":8},"ABI14 incomplete matrix")
    require(new["loop_matrix"]["turns"]==512 and new["guard_writers"]["replays"]==274,"ABI14 helper matrix")
    digest=hashlib.sha256(json.dumps(new,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    print(json.dumps({**result,"loop_matrix":new["loop_matrix"],"guard_writers":new["guard_writers"],
                      "scenario_digest":digest,"identical_results":True,
                      "scope":"original W1 loop, explicit receive/completion producer entries and virtual media",
                      "hardware_validated":False,"physical_transport_proven":False,"full_recovery_proven":False},sort_keys=True))

if __name__=="__main__":main()
