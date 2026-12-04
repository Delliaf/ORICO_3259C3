#!/usr/bin/env python3
"""W1 FD marker escalation qualification; actual code, explicit scheduler fixtures."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import qualify_abi8 as prev

HERE=Path(__file__).resolve().parent
PIN="ec7a7e63477229ab1269054cfe20d07877579c3f"
CORE={"cpu.c":"644857e05b9f4de19baa30c3e4c9e7067a3e01bd",
      "cpu.h":"050c0b70ae1b070820f5f8c2cc1039dda281e6a9",
      "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
EXPECTED={"pairs":10368,"fd_failure_pairs":7808,"fd_success_pairs":256,"fd_pending_pairs":2304,
          "shared_reset_entry_pairs":7808,"local_failure_entry_pairs":7808,"instructions_both":935040}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches";core=a.emulator_root.resolve()/"emulator/core"
    prev.verify(patches,prev.W08);prev.verify(core,CORE)
    prev.verify(HERE,{"classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896",
                     "qualify_abi8.py":"a23a55fd19d1d95ef3069bba9dca7060e67d05b6"})
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    input_sha=prev.sha(a.baseline.read_bytes())
    original=builder.load(a.baseline);prev.require(prev.sha(original)==prev.BASELINE,"baseline")
    candidate,report=builder_v2.build(original,builder.strict_json(HERE/"classic-exp02.json"))
    prev.require(prev.sha(candidate)==prev.EXP02 and report["changed_bytes"]==42,"candidate")
    prev.require(report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"diff")
    prev.require(not report["release_approved"] and not report["hardware_validated"],"approval")
    _,w=builder_v2.verify(original);_,cw=builder_v2.verify(candidate)
    prev.require(w==cw,"W1 changed")
    # Negative controls alter decoded temporary test buffers, not release SPI.
    # No claim of valid CRC or bootability for these mutants.
    rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-w1-") as tmp:
        tmp=Path(tmp);old=tmp/"original-w1.bin";new=tmp/"exp02-w1.bin";exe=tmp/"test_w1"
        old.write_bytes(w[0]);new.write_bytes(cw[0])
        subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                        str(core/"cpu.c"),str(HERE/"test_w1_failure_abi10.c"),"-o",str(exe)],check=True)
        opts={"preexec_fn":prev.no_core} if sys.platform!="win32" else {}
        args=[str(exe),str(old),str(new)]
        first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
        prev.require(first==second and json.loads(first)==EXPECTED,"marker regression")
        for name,offset,expected,replacement in [
            ("failure-as-success",0xa456,"99","ab"),
            ("skip-escalation-marker",0x75d2,"a7","a6"),
            ("reverse-reset-gate",0xa9ba,"700a","600a"),
            ("reverse-local-error-gate",0x76ba,"7009","6009")]:
            data=bytearray(w[0]);expected=bytes.fromhex(expected);replacement=bytes.fromhex(replacement)
            prev.require(data[offset:offset+len(expected)]==expected,"negative expected bytes")
            data[offset:offset+len(expected)]=replacement
            badpath=tmp/"negative.bin";badpath.write_bytes(data)
            proc=subprocess.run([str(exe),str(old),str(badpath)],capture_output=True,text=True,**opts)
            prev.require(proc.returncode!=0 and ("Assertion" in proc.stderr or "trap " in proc.stderr),
                         f"negative control escaped {name}: {proc.returncode} {proc.stderr[:100]}")
            badpath.unlink();rejected.append(name)
    prev.require(input_sha==prev.sha(a.baseline.read_bytes()),"source changed")
    print(json.dumps({"emulator_pin":PIN,"baseline_sha256":prev.BASELINE,"candidate_sha256":prev.EXP02,
      "w1_fd":EXPECTED,"repeat_reports_identical":True,"decoded_negative_controls_rejected":rejected,
      "autonomous_scheduler_routing_proven":False,"physical_park_proven":False,"hardware_validated":False,
      "release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
