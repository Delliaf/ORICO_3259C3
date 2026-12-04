"""Verify the exact session emulator sources, build in a temporary directory, run actual packed code."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import build as base

HERE=Path(__file__).resolve().parent
PIN="cb64d4659ccf38b504fec5d64272adf61df440da"
PIN9="fc689dda5c1cd5aed792ffe8a16d839095659054"
PINS={8:(PIN,31),9:(PIN9,33)}

def load_pins(abi):
    pin,count=PINS[abi]
    pins=json.loads((HERE/f"abi{abi}-pins.json").read_text())
    base.require(pins["commit"]==pin and len(pins["files"])==count,"session source pin mismatch")
    return pins

def select_abi(root):
    data=(root/"emulator/runner.py").read_bytes()
    blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    matches=[abi for abi in PINS if load_pins(abi)["files"]["emulator/runner.py"]==blob]
    base.require(len(matches)==1,"unknown session ABI source; use exact pinned checkout")
    return matches[0]

def verified_sources(root,dest,abi=8):
    pins=load_pins(abi)
    for path,sha in pins["files"].items():
        p=Path(path)
        base.require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","invalid dependency path")
        data=(root/p).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                     "unpinned session dependency: "+path)
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)

def gate(raw,packed,root,*,manifest=None,taskfile_source=None,capacity=False,cross_window=False):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"session baseline")
    base.packer.verify(packed)
    abi=select_abi(root.resolve())
    with tempfile.TemporaryDirectory(prefix="orico-w08-session-") as directory:
        td=Path(directory);verified_sources(root.resolve(),td,abi)
        shutil.copyfile(HERE/"session_probe.py",td/"session_probe.py")
        args=[]
        if cross_window:
            import cross_policy
            cross_policy.check(raw,packed,manifest)
            for name in ("cross_policy.py","cross_views.py"):
                shutil.copyfile(HERE/name,td/name)
            (td/"cross.json").write_text(json.dumps(manifest))
            args=["--cross-manifest","cross.json"]
        (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
        base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
        result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"session_probe.py","original.bin","candidate.bin",
                                   base.legacy.sha(packed),str(abi),*args],td,timeout=300))
        base.require(result["chain_pairs"]==176 and result["success_pairs"]==128 and
                     result["expected_failure_pairs"]==48 and result["event_pairs"]==8 and
                     result["healthy_port_pending_pairs"]==6 and result["identical_results"] is True and
                     result["replay_verified"] is True,"session gate incomplete")
        if abi==9:
            q=result.get("queue_regression",{})
            base.require(q.get("pairs")==256 and q.get("successful_local_cleanup")==192 and
                         q.get("faulted_queue_retained")==64 and q.get("helper_matrix")==
                         {"insert":76,"remove":208,"guard":260,"replays":260,"instructions":20612}
                         and q.get("identical_results") is True,"queue gate incomplete")
        if taskfile_source is not None:
            import taskfile_guard
            result["w05_taskfile_regression"]=taskfile_guard.gate(raw,packed,manifest,taskfile_source,
                                                                  td/"emulator/core",td)
        if capacity:
            import capacity_guard
            result["capacity_provenance"]=capacity_guard.gate(raw,packed,manifest,td/"emulator/core",td,checked=capacity=="checked") if abi==9 else {"status":"not-run","reason":"ABI9 capacity oracle required"}
    return {"emulator_pin":PINS[abi][0],"session_abi":abi,"cross_window_exception":cross_window,**result}
