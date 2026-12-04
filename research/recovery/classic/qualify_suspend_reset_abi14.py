#!/usr/bin/env python3
"""W05 targeted suspend/reset paths, no hardware or image publication."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
EMU_PIN="421105e38e4d206bfb615e1d39eadcce5cecbde0"
BUILDER_PIN="3405e260dc042aa964bd371df2e30280dba75a45"
CORE={"cpu.c":"c3dacdd0f22d0409a5d7cff911cb6175e08765da","cpu.h":"961d4c44e363ec5762e5cdcbdf2c8f6d9d720b18","w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
PACKER={"builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def","builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729","window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3"}
SOURCES={"test_reset_events_abi9.c":"da688f1fd37f753bec7e51a6da60ab08d842d3ba","classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f"}
BASELINE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
R1="015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491"
EXPECTED={
"suspend":{"detach_boundary_pairs":16,"suspend_callback_pairs":256,"shared_reset_pairs":64,
"retained_pairs":128,"deferred_reconnect_pairs":64,"finite_wait_pairs":32,"nonclearing_wait_pairs":8,
"cleanup_prefix_pairs":8,"instructions_both":263872},
"mode":{"cases":512,"s1_register_transition":72,"s3_register_transition":128,
"reset_entries":112,"nonfault_boundaries":144,"disabled_entries":256,"instructions":18312}}
def req(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def verify(root,items):
    for name,h in items.items():
        b=(root/name).read_bytes()
        req(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,name+" source mismatch")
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
    verify(patches,PACKER);verify(core,CORE);verify(HERE,SOURCES)
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    source_sha=sha(a.baseline.read_bytes());old=builder.load(a.baseline)
    req(sha(old)==BASELINE,"baseline hash")
    m=builder.strict_json(HERE/"classic-exp02-power-page-r1.json")
    r1,report=builder_v2.build(old,m)
    req(sha(r1)==R1 and report["changed_bytes"]==44 and report["configuration_preserved"]
        and report["outside_allowed_ranges_unchanged"] and not report["release_approved"],"R1 structure")
    _,w=builder_v2.verify(old);req(builder_v2.verify(r1)[1]==w,"W1 changed")
    result={};rejected=[]
    with tempfile.TemporaryDirectory(prefix="w05-suspend-reset-") as directory:
        t=Path(directory);o=t/"old.bin";r=t/"r1.bin";w0=t/"w10.bin"
        o.write_bytes(old);r.write_bytes(r1);w0.write_bytes(w[0])
        opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
        for name,src,args in [("suspend","test_suspend_reset_abi14.c",[o,r]),("mode","test_w1_mode_reset_abi14.c",[w0])]:
            exe=t/name
            subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
              str(core/"cpu.c"),str(HERE/src),"-o",str(exe)],check=True)
            command=[str(exe),*map(str,args)]
            first=subprocess.check_output(command,text=True,**opts);second=subprocess.check_output(command,text=True,**opts)
            req(first==second and json.loads(first)==EXPECTED[name],name+" summary")
            result[name]=json.loads(first)
        # Negative controls deliberately change original behavior. Never export.
        for name,offset,expected,replacement in [
            ("invert_reset_gate","0x72C2","20","30"),
            ("invert_wait_gate","0xC0DA","70","60"),
            ("invert_detach_busy","0xD53F","20","30")]:
            bad=copy.deepcopy(m);bad["id"]="negative-"+name
            bad["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":offset,
                                 "expected":expected,"replacement":replacement})
            packed,bad_report=builder_v2.build(old,bad)
            req(bad_report["configuration_preserved"] and not bad_report["release_approved"],"negative build")
            badpath=t/"negative.bin";badpath.write_bytes(packed)
            proc=subprocess.run([str(t/"suspend"),str(o),str(badpath)],capture_output=True,text=True,**opts)
            req(proc.returncode!=0 and ("Assertion" in proc.stderr or "unexpected trap" in proc.stderr),"negative escaped "+name)
            rejected.append(name);badpath.unlink()
        for name,offset,expected,replacement in [("w1_skip_shared_reset",0x7ddb,0x70,0x60),
                                                 ("w1_invert_s1_gate",0x95b7,0x70,0x60)]:
            data=bytearray(w[0]);req(data[offset]==expected,"W1 negative precondition");data[offset]=replacement
            badpath=t/"negative-w1.bin";badpath.write_bytes(data)
            proc=subprocess.run([str(t/"mode"),str(badpath)],capture_output=True,text=True,**opts)
            req(proc.returncode!=0 and ("Assertion" in proc.stderr or "trap " in proc.stderr),"negative escaped "+name)
            rejected.append(name);badpath.unlink()
    req(sha(a.baseline.read_bytes())==source_sha,"source changed")
    print(json.dumps({"emulator_pin":EMU_PIN,"builder_pin":BUILDER_PIN,"baseline_sha256":BASELINE,"r1_sha256":R1,
        "results":result,"repeat_identical":True,"negative_controls_rejected":rejected,
        "new_firmware_edits":0,"physical_park_proven":False,"hardware_validated":False,"release_approved":False},sort_keys=True,indent=2))
if __name__=="__main__":main()
