"""Executed inside a verified, isolated emulator checkout (ABI8/9)."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from emulator.memory.spi import parse,BASELINE
from emulator.memory.code_map import CodeMap
from emulator.tools import taskfile_probe as t, event_probe as e

def require(ok,message):
    if not ok:raise ValueError(message)

def run(image):
    code=CodeMap.image_view(image,0,1)
    rows=[];events=[]
    for bank,route,base,port in itertools.product((0,1),(t.F7,t.FD),(0xd200,0xd400),(0,1)):
        w2=CodeMap.image_view(image,bank,2)
        for args in t.scenarios():
            rows.append(t.chain(code,w2,route,base,port,*args)|{"w2_bank":bank})
    for bank in (0,1):
        w2=CodeMap.image_view(image,bank,2)
        for mode in ("parallel-success","ata-error","timeout","port1-error"):
            events.append(e.one(w2,mode)|{"bank":bank})
    return rows,events

def queue(image):
    from emulator.tools import queue_probe as q
    code=CodeMap.image_view(image,0,1)
    matrix=q.helper_matrix(code);rows=[]
    for bank,route,base,nodes,port in itertools.product((0,1),q.ROUTES,(0xd200,0xd400),
                    ((q.POOL[0],),(q.POOL[1],q.POOL[0])),(0,1)):
        w2=CodeMap.image_view(image,bank,2)
        for op,mode in itertools.product((q.IDENTIFY,q.SMART,q.READ_DMA_EXT),(0,2)):
            rows.append(q.lifecycle(code,w2,route,base,nodes,port,op,mode,None)|{"bank":bank})
        for failure in ("unc","timeout"):
            rows.append(q.lifecycle(code,w2,route,base,nodes,port,q.READ_DMA_EXT,0,failure)|{"bank":bank})
    return matrix,rows

def main():
    require(__debug__,"upstream assertions must remain enabled")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path);p.add_argument("candidate",type=Path);p.add_argument("sha");p.add_argument("abi",type=int,choices=(8,9))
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
        require(all(stock.code(b,1)==candidate.code(b,1) for b in (0,1)),"W1 changed")
    old,old_events=run(stock);new,new_events=run(candidate)
    require(old==new and old_events==new_events,"ABI8 packed behavior mismatch")
    require(len(new)==176 and len(new_events)==8,"incomplete ABI8 scenario count")
    failed=[x for x in new if x["mode"] in ("bounds","unc","timeout")]
    success=[x for x in new if x not in failed]
    require(len(failed)==48 and len(success)==128,"unexpected scenario distribution")
    require(all(x["replay"] is True for x in new+new_events),"replay missing")
    canonical=json.dumps({"chains":new,"events":new_events},sort_keys=True,separators=(",",":")).encode()
    result={"chain_pairs":len(new),"success_pairs":len(success),"expected_failure_pairs":len(failed),
        "event_pairs":len(new_events),"healthy_port_pending_pairs":sum(x["case"]!="parallel-success" for x in new_events),
        "identical_results":True,"replay_verified":True,"scenario_digest":hashlib.sha256(canonical).hexdigest(),
        "scope":"explicit packet/port/data and separate W1/W2 sessions; virtual media only",
        "physical_port_isolation_proven":False,"firmware_error_recovery_proven":False,
        "physical_durability_proven":False,"hardware_validated":False}
    if a.abi==9:
        om,oq=queue(stock);nm,nq=queue(candidate)
        require(om==nm and oq==nq,"original/candidate queue regression mismatch")
        require(len(nq)==256,"queue count")
        successes=[r for r in nq if r["failure"] is None]
        failures=[r for r in nq if r["failure"] is not None]
        require(len(successes)==192 and len(failures)==64 and
                all(not r["queue_retained"] for r in successes) and
                all(r["queue_retained"] for r in failures),"queue oracle")
        digest=hashlib.sha256(json.dumps(nq,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        result["queue_regression"]={"pairs":len(nq),"successful_local_cleanup":len(successes),
            "faulted_queue_retained":len(failures),"helper_matrix":nm,"scenario_digest":digest,
            "identical_results":True,"host_completion_proven":False,"error_cleanup_proven":False}
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
