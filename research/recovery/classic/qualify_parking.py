#!/usr/bin/env python3
"""EXP02 regression: preserve explicit stop and bounded USB disconnect handling.
Run offline against the pinned W08 builder and native emulator core.
No real USB/SATA transactions, physical parking or release claim.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
EXP02 = "59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47"
W08 = {"builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def",
       "builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
       "window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3"}
CORE = {"cpu.c":"a25aa914142c4da71fb78d648089355cdfa74a55",
        "cpu.h":"87929a58e9bbd87c2827284aa2f7998097512e91",
        "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
EXPECTED = {"debounce_pairs":16384,"loss_pairs":2048,"attach_pairs":8192,"hold_pairs":6144,
    "loss_busy_or_boundary_pairs":16,"resume_pairs":4096,"absent_timer_pairs":8192,
    "explicit_stop_pairs":128,"flush_then_standby_preparation_pairs":64,"instructions_both":3437248}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def verify(root, files):
    for name,h in files.items():
        b=(root/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,f"source mismatch {name}")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches"
    core=a.emulator_root.resolve()/"emulator/core"
    verify(patches,W08);verify(core,CORE)
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    source_hash=sha(a.baseline.read_bytes())
    original=builder.load(a.baseline)
    require(sha(original)==BASELINE,"baseline mismatch")
    manifest=builder.strict_json(HERE/"classic-exp02.json")
    candidate,report=builder_v2.build(original,manifest)
    require(sha(candidate)==EXP02 and report["changed_bytes"]==42,"EXP02 mismatch")
    require(report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"diff guard")
    require(not report["release_approved"] and not report["hardware_validated"],"approval")
    _,w1=builder_v2.verify(original)
    _,new_w1=builder_v2.verify(candidate)
    require(w1==new_w1,"decoded W1 changed")
    for base in (0,0x20000):
        require(original[base+0x1000:base+0x10000]==candidate[base+0x1000:base+0x10000],"packed W1 changed")
    spans=((0x48ea,0x4a1f),(0x33d2,0x35cb),(0x6a76,0x6a99),(0x6a9c,0x6b44),
        (0xb899,0xb8d0),(0xd903,0xd930),(0xdd40,0xdd4a),(0xd735,0xd746),
        (0xd2db,0xd2f1),(0xd53f,0xd553),(0xdf21,0xdf27),(0xdc55,0xdc60),
        (0xc09b,0xc0c7),(0xd5da,0xd5ed),(0xc428,0xc452),(0x721d,0x72d9),
        (0xbb21,0xbb55),(0x917e,0x91f8),(0xcd06,0xcd24),(0xba4c,0xba82),
        (0xc329,0xc354),(0xd349,0xd3a1),(0xd883,0xd893),(0xbe41,0xbe9f))
    for base in (0x10000,0x30000):
        for start,end in spans:
            require(original[base+start:base+end]==candidate[base+start:base+end],f"protected span {start:04x}")
        require(original[base+0x48ea:base+0x48f1]==bytes.fromhex("9035dfe0125a93"),"command switch entry")
        # Inline key8 table: 0x1B reaches original 49E9, which calls 33D2.
        pos=base+0x48f1
        table={}
        for _ in range(256):
            dest=int.from_bytes(original[pos:pos+2],"big")
            if not dest:break
            key=original[pos+2]
            require(key not in table,"duplicate CDB key")
            table[key]=dest;pos+=3
        require(table.get(0x1b)==0x49e9 and original[base+0x49e9:base+0x49ec]==bytes.fromhex("1233d2"),"STOP route")
    with tempfile.TemporaryDirectory(prefix="orico-park-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";new=tmp/"candidate.bin";exe=tmp/"test_parking"
        old.write_bytes(original);new.write_bytes(candidate)
        subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                        str(core/"cpu.c"),str(HERE/"test_parking_native.c"),"-o",str(exe)],check=True)
        args=[str(exe),str(old),str(new)]
        def no_core():
            if sys.platform!="win32":
                import resource
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
        first=subprocess.check_output(args,text=True,**opts)
        second=subprocess.check_output(args,text=True,**opts)
        require(first==second and json.loads(first)==EXPECTED,"parking regression")
        # Negative controls are valid packed images but deliberately break local
        # semantics. Never export or approve them. Independent native oracles
        # must reject each, even though checksum validation succeeds.
        rejected=[]
        for name,offset,expected,replacement in [
            ("drop-debounce",0xb89f,"12d903","02b8cf"),
            ("replace-flush",0xd34f,"74ea","74e7"),
            ("replace-standby",0xd37b,"74e0","74e1")]:
            m=copy.deepcopy(manifest)
            m["id"]="negative-"+name
            m["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":hex(offset),
                               "expected":expected,"replacement":replacement})
            bad,r=builder_v2.build(original,m)
            require(not r["release_approved"] and r["configuration_preserved"],"bad control structure")
            badpath=tmp/"negative.bin";badpath.write_bytes(bad)
            result=subprocess.run([str(exe),str(old),str(badpath)],capture_output=True,text=True,**opts)
            require(result.returncode!=0 and ("Assertion" in result.stderr or "trap pc=" in result.stderr),
                    f"semantic mutant escaped {name}: {result.returncode} {result.stderr[:100]}")
            rejected.append(name)
            badpath.unlink()
    require(source_hash==sha(a.baseline.read_bytes()),"original source changed")
    print(json.dumps({"baseline_sha256":BASELINE,"candidate_sha256":EXP02,
       "protected_w2_spans":len(spans)*2,"both_w1_identical":True,"repeat_native_reports_identical":True,
       "negative_controls_rejected":rejected,"hardware_validated":False,"physical_park_proven":False,
       "release_approved":False,**EXPECTED},sort_keys=True,indent=2))
if __name__=="__main__":
    main()
