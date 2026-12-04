#!/usr/bin/env python3
"""Replay Classic regressions with ABI8; qualify taskfile staging/response boundaries.
No hardware operation. All images and deliberately invalid controls are temporary.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
BASELINE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
EXP02="59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47"
CORE_PIN="0411bf74863f1480d16f8d2750a469770437d119"
CORE={"cpu.c":"60830778a32bdeb7368387d92b5532641892bedd",
      "cpu.h":"82d3400772773d639bcba967683fb16eb3098139",
      "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
W08={"builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def",
     "builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
     "window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3"}
SOURCES={"test_identity_native.c":"84c7d8f080661ab445606ea0106bf8b12e12760c",
         "test_standby_native.c":"b03f168bbcf98f172804d7b2c73fa75e396a24ed",
         "test_parking_native.c":"e479ed0b7102beeead4b612c28d6e8fcb830150a",
         "test_sleep_dispatch.c":"1595eab5c4e2547a84d48a30715736224dce610f",
         "classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896"}
EXPECTED={
"identity":{"native_cases":82944,"instructions":3195136,"stock_port_oracle_mismatches":14400,
"candidate_port_oracle_mismatches":0,"alternate_mode_cases":41472,"candidate_reserved_passthrough_cases":6912},
"standby":{"timer_cases":204800,"stock_scheduled":1664,"candidate_prevented":1664,"stock_busy_deferrals":1664,
"stock_below_threshold":3072,"tail_cases":64,"route_cases":64,"instructions":1019072,"serial_stub_calls":11648},
"parking":{"debounce_pairs":16384,"loss_pairs":2048,"attach_pairs":8192,"hold_pairs":6144,
"loss_busy_or_boundary_pairs":16,"resume_pairs":4096,"absent_timer_pairs":8192,
"explicit_stop_pairs":128,"flush_then_standby_preparation_pairs":64,"instructions_both":3437248},
"taskfile":{"staging_pairs":256,"strict_entry_trap_pairs":256,"response_copy_pairs":4096,
"poll_wait_pairs":2048,"timeout_pairs":2048,"status_accepted_pairs":128,"status_error_pairs":1920,
"cleanup_pairs":512,"instructions_both":2119168}}
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def verify(root,files):
    for name,h in files.items():
        b=(root/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,f"source mismatch {name}")
def no_core():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches";core=a.emulator_root.resolve()/"emulator/core"
    verify(patches,W08);verify(core,CORE);verify(HERE,SOURCES)
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    input_sha=sha(a.baseline.read_bytes())
    original=builder.load(a.baseline)
    require(sha(original)==BASELINE,"baseline")
    m=builder.strict_json(HERE/"classic-exp02.json")
    candidate,report=builder_v2.build(original,m)
    require(sha(candidate)==EXP02 and report["changed_bytes"]==42,"candidate")
    require(report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"diff")
    require(not report["release_approved"] and not report["hardware_validated"],"approval")
    _,w=builder_v2.verify(original);_,cw=builder_v2.verify(candidate)
    require(w==cw,"W1 changed")
    result={};rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-abi8-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";new=tmp/"candidate.bin"
        old.write_bytes(original);new.write_bytes(candidate)
        opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
        for name in EXPECTED:
            src="test_taskfile_abi8.c" if name=="taskfile" else "test_"+name+"_native.c"
            exe=tmp/("test_"+name)
            subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                str(core/"cpu.c"),str(HERE/src),"-o",str(exe)],check=True)
            args=[str(exe),str(old),str(new)]
            first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
            require(first==second and json.loads(first)==EXPECTED[name],f"{name} regression")
            result[name]=json.loads(first)
        # Use actual decoded W1 on ABI8 legacy strict entry.
        exe=tmp/"test_sleep"
        subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
            str(core/"cpu.c"),str(HERE/"test_sleep_dispatch.c"),"-o",str(exe)],check=True)
        w1=tmp/"w1.bin";w1.write_bytes(w[0])
        first=subprocess.check_output([str(exe),str(w1)],text=True,**opts)
        require(first==subprocess.check_output([str(exe),str(w1)],text=True,**opts),"sleep replay")
        result["sleep"]=json.loads(first)
        require(result["sleep"]["switch_cases"]==1024 and result["sleep"]["sleep_target"]=="0x128A","sleep regression")
        # CRC-valid but locally wrong commands or completion logic must fail.
        for name,offset,expected,replacement in [
            ("wrong-flush",0xd34f,"74ea","74e7"),
            ("ignore-timeout",0xb8f7,"700d","800d"),
            ("accept-all-status",0xb8de,"54e1","7440"),
            ("wrong-error-cleanup",0xcbc4,"54df","54ff")]:
            bad=copy.deepcopy(m);bad["id"]="negative-"+name
            bad["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":hex(offset),
                                  "expected":expected,"replacement":replacement})
            image,r=builder_v2.build(original,bad)
            require(r["configuration_preserved"] and not r["release_approved"],"negative build")
            badpath=tmp/"negative.bin";badpath.write_bytes(image)
            proc=subprocess.run([str(tmp/"test_taskfile"),str(old),str(badpath)],capture_output=True,text=True,**opts)
            require(proc.returncode!=0 and ("Assertion" in proc.stderr or "unexpected trap" in proc.stderr),
                f"negative control escaped {name}: {proc.returncode} {proc.stderr[:100]}")
            badpath.unlink();rejected.append(name)
    require(input_sha==sha(a.baseline.read_bytes()),"source changed")
    print(json.dumps({"emulator_pin":CORE_PIN,"baseline_sha256":BASELINE,"candidate_sha256":EXP02,
      "regressions":result,"repeat_reports_identical":True,"negative_controls_rejected":rejected,
      "hardware_validated":False,"physical_park_proven":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
