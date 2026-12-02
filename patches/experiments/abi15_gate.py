"""Separately pinned actual-image ABI15 startup regression."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import build as base
HERE=Path(__file__).resolve().parent
PIN="9a2e11989e153f89d28786cb4c50614d361ae97a"
COUNT=50
def verify_sources(root,dest):
    pins=base.legacy.strict_json(HERE/"abi15-pins.json")
    base.require(pins["commit"]==PIN and len(pins["files"])==COUNT,"ABI15 pin manifest")
    for path,sha in pins["files"].items():
        p=Path(path)
        base.require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","invalid emulator path")
        data=(root/p).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"ABI15 source mismatch: "+path)
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)
def gate(raw,packed,root):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    base.packer.verify(packed)
    with tempfile.TemporaryDirectory(prefix="orico-w08-abi15-") as directory:
        td=Path(directory);verify_sources(root.resolve(),td)
        shutil.copyfile(HERE/"abi15_probe.py",td/"abi15_probe.py")
        (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
        base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
        result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"abi15_probe.py","original.bin","candidate.bin",
                                  base.legacy.sha(packed)],td,timeout=420))
        base.require(result["sessions"]==8 and result["successful_commands"]==104 and
                     result["faulted_commands"]==8 and result["identical_results"] is True,"ABI15 gate incomplete")
    return {"emulator_pin":PIN,"session_abi":15,**result}
