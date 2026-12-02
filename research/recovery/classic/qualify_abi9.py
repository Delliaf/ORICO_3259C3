#!/usr/bin/env python3
"""Replay W05 ABI8 regressions on pinned ABI9 and qualify W2 continuation stack.
No actual hardware or autonomous events. Temporary images only."""
import argparse
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import qualify_abi8 as prev

HERE=Path(__file__).resolve().parent
PIN="fc689dda5c1cd5aed792ffe8a16d839095659054"
CORE={"cpu.c":"8dc268fc2a5c853750e9e5de985917524183c73a",
      "cpu.h":"a0d03050ea4bd63bd9ab0afe9a46ecea8a2702ca",
      "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
EXPECTED={"stack_pairs":384,"overflow_pairs":128,"reconnect_reset_pairs":128,
          "new_operation_pairs":192,"synthetic_stale_callback_pairs":96,
          "synthetic_detach_branch_pairs":64,"initialized_detach_pairs":256,
          "instructions_both":395456}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches";core=a.emulator_root.resolve()/"emulator/core"
    prev.verify(HERE,{"qualify_abi8.py":"a23a55fd19d1d95ef3069bba9dca7060e67d05b6",
                       "test_taskfile_abi8.c":"c1f7f2e84c1ac9394ff591b20658255f2e19a564"})
    prev.verify(patches,prev.W08);prev.verify(core,CORE)
    # Reuse the exact previous qualifier/oracles with explicitly changed dependency pins.
    # No monkey-patching of test behavior, expected outcomes, or emulator semantics.
    prev.CORE=CORE;prev.CORE_PIN=PIN
    with contextlib.redirect_stdout(io.StringIO()) as capture:
        prev.main()
    previous=json.loads(capture.getvalue())
    prev.require(previous["emulator_pin"]==PIN and previous["repeat_reports_identical"],"prior replay")
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    input_sha=prev.sha(a.baseline.read_bytes())
    original=builder.load(a.baseline)
    prev.require(prev.sha(original)==prev.BASELINE,"baseline")
    m=builder.strict_json(HERE/"classic-exp02.json")
    candidate,report=builder_v2.build(original,m)
    prev.require(prev.sha(candidate)==prev.EXP02 and report["changed_bytes"]==42,"candidate")
    prev.require(report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"diff")
    prev.require(not report["release_approved"] and not report["hardware_validated"],"approval")
    _,w=builder_v2.verify(original);_,cw=builder_v2.verify(candidate)
    prev.require(w==cw,"W1 changed")
    rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-abi9-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";new=tmp/"candidate.bin";exe=tmp/"test_queue"
        old.write_bytes(original);new.write_bytes(candidate)
        subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                        str(core/"cpu.c"),str(HERE/"test_queue_abi9.c"),"-o",str(exe)],check=True)
        opts={"preexec_fn":prev.no_core} if sys.platform!="win32" else {}
        args=[str(exe),str(old),str(new)]
        first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
        prev.require(first==second and json.loads(first)==EXPECTED,"queue regression")
        for name,offset,expected,replacement in [
            ("skip-count-reset",0xd695,"e4f545","e40000"),
            ("ignore-stack-capacity",0xbe6a,"4003","8003"),
            ("skip-reconnect-reset",0xad47,"12d695","12df5d"),
            ("wrong-idle-callback",0xcbcc,"5d","5c")]:
            bad=copy.deepcopy(m);bad["id"]="negative-"+name
            bad["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":hex(offset),
                                  "expected":expected,"replacement":replacement})
            image,r=builder_v2.build(original,bad)
            prev.require(r["configuration_preserved"] and not r["release_approved"],"negative build")
            badpath=tmp/"negative.bin";badpath.write_bytes(image)
            proc=subprocess.run([str(exe),str(old),str(badpath)],capture_output=True,text=True,**opts)
            prev.require(proc.returncode!=0 and ("Assertion" in proc.stderr or "trap " in proc.stderr),
                f"negative control escaped {name}: {proc.returncode} {proc.stderr[:100]}")
            badpath.unlink();rejected.append(name)
    prev.require(input_sha==prev.sha(a.baseline.read_bytes()),"source changed")
    print(json.dumps({"emulator_pin":PIN,"baseline_sha256":prev.BASELINE,"candidate_sha256":prev.EXP02,
      "prior_regressions":previous,"queue":EXPECTED,"repeat_queue_report_identical":True,
      "queue_negative_controls_rejected":rejected,"stale_callback_reachable":None,
      "stale_callback_reachability_proven":False,"physical_park_proven":False,"hardware_validated":False,
      "release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
