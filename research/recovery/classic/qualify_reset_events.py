#!/usr/bin/env python3
"""Qualify original common-reset callers and IRQ flag producers on packed EXP02."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import qualify_abi8 as prev
import qualify_abi9 as abi9

HERE=Path(__file__).resolve().parent
EXPECTED={"irq_event_pairs":16384,"retry_pairs":384,"retry_reset_pairs":112,
          "ready_pairs":2048,"ready_reset_pairs":1024,"irq_to_callback_pairs":256,
          "irq_to_reset_pairs":64,"instructions_both":2139200}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches";core=a.emulator_root.resolve()/"emulator/core"
    prev.verify(HERE,{"qualify_abi8.py":"a23a55fd19d1d95ef3069bba9dca7060e67d05b6",
                      "qualify_abi9.py":"7c9bca7b9703de56bc600f6833e7fd56eb09ddc1",
                      "classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896"})
    prev.verify(patches,prev.W08);prev.verify(core,abi9.CORE)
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
    # Raw absolute call/jump signature inventory, not complete CFG/indirect reachability.
    expected_refs={0xdb95:[0x7c5c,0x9647,0x9665],0xdba1:[0x72c8,0x9186,0xc781]}
    for base in (0x10000,0x30000):
        c=original[base:base+0xdf65]
        for target,sites in expected_refs.items():
            refs=[i for i in range(len(c)-2) if c[i] in (2,18) and c[i+1:i+3]==target.to_bytes(2,"big")]
            prev.require(refs==sites,"caller inventory")
        for start,end in ((0x43,0x46),(0x8721,0x87a4),(0x9616,0x9689),
                          (0x917e,0x91f8),(0x721d,0x72d9),(0xc76c,0xc792),
                          (0xaf33,0xaf77),(0xad44,0xad8c)):
            prev.require(original[base+start:base+end]==candidate[base+start:base+end],"protected route")
    rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-reset-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";new=tmp/"candidate.bin";exe=tmp/"test_reset"
        old.write_bytes(original);new.write_bytes(candidate)
        subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                        str(core/"cpu.c"),str(HERE/"test_reset_events_abi9.c"),"-o",str(exe)],check=True)
        opts={"preexec_fn":prev.no_core} if sys.platform!="win32" else {}
        args=[str(exe),str(old),str(new)]
        first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
        prev.require(first==second and json.loads(first)==EXPECTED,"reset regression")
        for name,offset,expected,replacement in [
            ("wrong-retry-limit",0x9641,"b40511","b40411"),
            ("reverse-irq-event",0x875e,"20e006","30e006"),
            ("reverse-vbus-gate",0x9181,"4018","5018"),
            ("reverse-held-gate",0xc76c,"20721f","30721f")]:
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
    print(json.dumps({"emulator_pin":abi9.PIN,"baseline_sha256":prev.BASELINE,"candidate_sha256":prev.EXP02,
      "reset_events":EXPECTED,"repeat_reports_identical":True,"negative_controls_rejected":rejected,
      "ordinary_ata_timeout_to_common_reset_proven":False,"physical_park_proven":False,
      "hardware_validated":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
