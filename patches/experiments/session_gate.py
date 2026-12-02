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

def verified_sources(root,dest):
    pins=json.loads((HERE/"abi8-pins.json").read_text())
    base.require(pins["commit"]==PIN and len(pins["files"])==31,"session source pin mismatch")
    for path,sha in pins["files"].items():
        p=Path(path)
        base.require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","invalid dependency path")
        data=(root/p).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                     "unpinned session dependency: "+path)
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)

def gate(raw,packed,root):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"session baseline")
    base.packer.verify(packed)
    with tempfile.TemporaryDirectory(prefix="orico-w08-abi8-") as directory:
        td=Path(directory);verified_sources(root.resolve(),td)
        shutil.copyfile(HERE/"session_probe.py",td/"session_probe.py")
        (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
        base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
        result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"session_probe.py","original.bin","candidate.bin",
                                   base.legacy.sha(packed)],td,timeout=240))
        base.require(result["chain_pairs"]==176 and result["success_pairs"]==128 and
                     result["expected_failure_pairs"]==48 and result["event_pairs"]==8 and
                     result["healthy_port_pending_pairs"]==6 and result["identical_results"] is True and
                     result["replay_verified"] is True,"session gate incomplete")
    return {"emulator_pin":PIN,"session_abi":8,**result}
