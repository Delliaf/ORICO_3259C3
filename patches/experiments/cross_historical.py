"""Finish the historically excluded gates on the exact W08.18 image."""
import argparse
import json
from pathlib import Path
import tempfile
import sys
import cross_eval as cross
import cross_policy as policy
import session_gate
import latest_gate
import parking
base=cross.base
def evaluate(raw,deps):
    deps=deps.resolve()
    with tempfile.TemporaryDirectory(prefix="orico-w08-cross-history-") as directory:
        td=Path(directory)
        def work(name):
            p=td/name;p.mkdir();return p
        edits,modules=cross.w1.prepare(raw,work("w1"))
        prior,pm=cross.mem.previous(raw,deps/"w05",work("prior"))
        packed,report,m,old,new=cross.compose(raw,prior,pm,edits)
        policy.check(raw,packed,m)
        source=deps/"w05/research/recovery/classic"
        core=deps/"emu-w05/emulator/core"
        cross.exp02.verify_files(source,cross.exp02.W05_FILES)
        cross.exp02.verify_files(core,cross.exp02.W05_CORE)
        park=parking.gate(raw,packed,m,source/"test_parking_native.c",core,work("parking"),cross_window=True)
        a9=session_gate.gate(raw,packed,deps/"emu-abi9",manifest=m,taskfile_source=source/"test_taskfile_abi8.c",capacity="checked",cross_window=True)
        a14=latest_gate.gate(raw,packed,deps/"emu-abi14",True,manifest=m,taskfile_source=source/"test_taskfile_abi8.c",capacity=True,cross_window=True)
        return {"schema":1,"experiment":"W08_cross_historical","structural":report,
                "parking":park,"abi9":a9,"abi14":a14,"joint_historical_gates_completed":True,
                "physical_transport_proven":False,"hardware_validated":False,"release_approved":False,"image_exported":False}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--deps",type=Path,required=True)
    a=p.parse_args(argv)
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),a.deps),sort_keys=True,indent=2))
    except (ValueError,OSError,RuntimeError,TypeError) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
