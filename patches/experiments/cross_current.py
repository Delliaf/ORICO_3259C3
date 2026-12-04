"""Latest independent W2 foreground-entry replay and W1 standard-8051 gate."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import shutil
import sys
import cross_eval as cross
import cross_policy as policy
import w1_ucsim
base=cross.base
HERE=Path(__file__).resolve().parent
PIN="3f9584fa8356ab3024f0287089d49bb3c00d7a17"
COUNT=54
def verify_sources(root,dest):
    pins=base.legacy.strict_json(HERE/"abi15-240b-pins.json")
    base.require(pins["commit"]==PIN and len(pins["files"])==COUNT,"240B dependency inventory")
    for path,sha in pins["files"].items():
        p=Path(path)
        base.require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","dependency path")
        data=(root/p).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"240B dependency mismatch")
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)
def gate(raw,packed,manifest,root):
    policy.check(raw,packed,manifest)
    with tempfile.TemporaryDirectory(prefix="orico-w08-240b-") as directory:
        td=Path(directory);verify_sources(root.resolve(),td)
        for name in ("cross_views.py","cross_policy.py","foreground_probe.py"):
            shutil.copyfile(HERE/name,td/name)
        (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
        (td/"manifest.json").write_text(json.dumps(manifest))
        base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
        result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"foreground_probe.py",
                                   "original.bin","candidate.bin","manifest.json"],td,timeout=420))
        base.require(result["cases"]==24 and result["foreground_entries"]==12 and result["identical_results"] is True,"240B matrix")
        return {"emulator_pin":PIN,**result}
def evaluate(raw,deps):
    deps=deps.resolve()
    with tempfile.TemporaryDirectory(prefix="orico-w08-current-") as directory:
        td=Path(directory)
        (td/"w1").mkdir();(td/"prior").mkdir()
        edits,modules=cross.w1.prepare(raw,td/"w1")
        prior,pm=cross.mem.previous(raw,deps/"w05",td/"prior")
        packed,report,m,old,new=cross.compose(raw,prior,pm,edits)
        sim=w1_ucsim.gate(old[0][:-4],new[0][:-4])
        fg=gate(raw,packed,m,deps/"emu-240b")
        return {"schema":1,"experiment":"W08_cross_current","structural":report,"ucsim_w1":sim,
                "foreground_abi15":fg,"hardware_validated":False,"release_approved":False,"image_exported":False}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--deps",type=Path,required=True)
    a=p.parse_args(argv)
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),a.deps),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
