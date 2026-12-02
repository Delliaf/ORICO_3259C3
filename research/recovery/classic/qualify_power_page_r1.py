#!/usr/bin/env python3
"""W05 EXP02-R1: packed-image current power-page correction and regressions.
Only offline evaluation; no hardware I/O or image export."""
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
R1="015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491"
PIN="03b1a03c8cc905b61f5f98893401fde013e6f033"
CORE={"cpu.c":"5e0d665b0e242270b90cc1583ea4cb7e0a36dffd","cpu.h":"7b9d6977c025e3292548c5b901a37261a5449b11",
      "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
W08={"builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def","builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
      "window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3","original-reference.json":"5a6d056b47dd1ba282445d3a9b708ce95e6db121"}
SOURCES={"classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896",
         "test_identity_native.c":"84c7d8f080661ab445606ea0106bf8b12e12760c",
         "test_standby_native.c":"b03f168bbcf98f172804d7b2c73fa75e396a24ed",
         "test_parking_native.c":"e479ed0b7102beeead4b612c28d6e8fcb830150a"}
EXPECTED={
"power":{"triples":147456,"current_pairs":24576,"current_corrected":12288,"other_modes":122880,"instructions":167362560},
"identity":{"native_cases":82944,"instructions":3195136,"stock_port_oracle_mismatches":14400,
"candidate_port_oracle_mismatches":0,"alternate_mode_cases":41472,"candidate_reserved_passthrough_cases":6912},
"standby":{"timer_cases":204800,"stock_scheduled":1664,"candidate_prevented":1664,"stock_busy_deferrals":1664,
"stock_below_threshold":3072,"tail_cases":64,"route_cases":64,"instructions":1019072,"serial_stub_calls":11648},
"parking":{"debounce_pairs":16384,"loss_pairs":2048,"attach_pairs":8192,"hold_pairs":6144,
"loss_busy_or_boundary_pairs":16,"resume_pairs":4096,"absent_timer_pairs":8192,
"explicit_stop_pairs":128,"flush_then_standby_preparation_pairs":64,"instructions_both":3437248}}
def req(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def verify(root,files):
    for name,h in files.items():
        b=(root/name).read_bytes()
        req(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,f"source mismatch {name}")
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
    source_sha=sha(a.baseline.read_bytes())
    original=builder.load(a.baseline);req(sha(original)==BASELINE,"baseline")
    ref,_=builder_v2.build(original,builder.strict_json(patches/"original-reference.json"))
    req(ref==original,"reference")
    m0=builder.strict_json(HERE/"classic-exp02.json")
    m=builder.strict_json(HERE/"classic-exp02-power-page-r1.json")
    req(m["edits"]==m0["edits"]+[{"finding":"F07","window":"W2","bank":"both","offset":"0x3E45",
      "expected":"5401","replacement":"5400"}],"unexpected manifest")
    previous,report0=builder_v2.build(original,m0)
    candidate,report=builder_v2.build(original,m)
    repeated,report2=builder_v2.build(original,m)
    req(candidate==repeated and report==report2,"nondeterministic")
    req(sha(previous)==EXP02 and sha(candidate)==R1 and len(candidate)==524288,"hash/size")
    req(report0["changed_bytes"]==42 and report["changed_bytes"]==44,"diff")
    req(report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"preservation")
    req(not report["release_approved"] and not report["hardware_validated"],"approval")
    req(len(report["crc_after"]["outer"])==10 and len(report["crc_after"]["inner"])==2,"checksums")
    _,w=builder_v2.verify(original);_,cw=builder_v2.verify(candidate);req(w==cw,"W1")
    for base in (0x10000,0x30000):
        req({i for i in range(0xfff0) if previous[base+i]!=candidate[base+i]}=={0x3e46},"unexpected new code")
    result={};rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-page-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";exp=tmp/"exp02.bin";new=tmp/"r1.bin"
        old.write_bytes(original);exp.write_bytes(previous);new.write_bytes(candidate)
        opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
        for name in EXPECTED:
            src="test_power_page_abi11.c" if name=="power" else "test_"+name+"_native.c"
            exe=tmp/("test_"+name)
            subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                str(core/"cpu.c"),str(HERE/src),"-o",str(exe)],check=True)
            args=[str(exe),str(old)]+([str(exp)] if name=="power" else [])+[str(new)]
            first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
            req(first==second and json.loads(first)==EXPECTED[name],f"{name} regression")
            result[name]=json.loads(first)
        # Three checksum-valid images with intentionally wrong semantics.
        for name,edit in [("missing-current-fix",None),
                          ("wrong-timer-pointer",("0x3E5B","7F6E","7F6F")),
                          ("alter-default-flag",("0x3E3B","7401","7400"))]:
            bad=copy.deepcopy(m0 if edit is None else m);bad["id"]="negative-"+name
            if edit:
                off,expected,replacement=edit
                bad["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":off,
                                     "expected":expected,"replacement":replacement})
            image,r=builder_v2.build(original,bad)
            req(r["configuration_preserved"] and not r["release_approved"],"negative build")
            badpath=tmp/"negative.bin";badpath.write_bytes(image)
            proc=subprocess.run([str(tmp/"test_power"),str(old),str(exp),str(badpath)],capture_output=True,text=True,**opts)
            req(proc.returncode!=0 and ("Assertion" in proc.stderr or "trap pc=" in proc.stderr),
                f"negative control escaped {name}: {proc.returncode} {proc.stderr[:100]}")
            badpath.unlink();rejected.append(name)
    req(source_sha==sha(a.baseline.read_bytes()),"input changed")
    print(json.dumps({"emulator_pin":PIN,"baseline_sha256":BASELINE,"exp02_sha256":EXP02,"candidate_sha256":R1,
       "changed_bytes":44,"code_bytes":12,"outer_crc":10,"inner_checksum":2,"results":result,
       "negative_controls_rejected":rejected,"repeat_reports_identical":True,"configuration_preserved":True,
       "hardware_validated":False,"physical_park_proven":False,"release_approved":False},sort_keys=True,indent=2))
if __name__=="__main__":main()
