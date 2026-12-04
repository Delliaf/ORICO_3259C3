"""Separate current-emulator qualification; historical ABI8/9 remains intact."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import build as base
import carry_zero
HERE=Path(__file__).resolve().parent
PIN="421105e38e4d206bfb615e1d39eadcce5cecbde0"
ABI=14
COUNT=47

def verify_sources(root,dest):
    pins=json.loads((HERE/"abi14-pins.json").read_text())
    base.require(pins["commit"]==PIN and len(pins["files"])==COUNT,"latest dependency manifest")
    for path,sha in pins["files"].items():
        p=Path(path)
        base.require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","invalid emulator path")
        data=(root/p).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"latest emulator mismatch: "+path)
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)
    return {name:pins["files"]["emulator/core/"+name] for name in ("cpu.c","cpu.h","w1_cpu.h")}

def gate(raw,packed,root,carry=False,*,manifest=None,taskfile_source=None,capacity=None,cross_window=False):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"latest baseline")
    base.packer.verify(packed)
    with tempfile.TemporaryDirectory(prefix="orico-w08-abi14-") as directory:
        td=Path(directory);core=verify_sources(root.resolve(),td)
        shutil.copyfile(HERE/"latest_probe.py",td/"latest_probe.py")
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
        result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"latest_probe.py","original.bin","candidate.bin",
                                   base.legacy.sha(packed),*args],td,timeout=300))
        base.require(result["sessions"]==16 and result["successful_commands"]==240 and
                     result["faulted_commands"]==16 and result["loop_turns"]==2992 and
                     result["identical_results"] is True,"latest main-loop gate incomplete")
        if carry:
            work=td/"carry";work.mkdir()
            result["carry_regression"]=carry_zero.packed_diff(base.verify_original(raw),
                [packed[p:p+base.LIMIT] for p in base.packer.W2],td,work,core_pins=core,pin=PIN)
        if taskfile_source is not None:
            import taskfile_guard
            result["w05_taskfile_regression"]=taskfile_guard.gate(raw,packed,manifest,taskfile_source,td/"emulator/core",td)
        if capacity is not None:
            import capacity_guard
            result["capacity_provenance"]=capacity_guard.gate(raw,packed,manifest,td/"emulator/core",td,checked=capacity)
    return {"emulator_pin":PIN,"session_abi":ABI,"cross_window_exception":cross_window,**result}
