#!/usr/bin/env python3
"""Qualify exact standalone No Auto Standby via original W2 foreground prefix.

Only isolated, owner-authorized offline fixtures. No production device, flash
operation, private image publication, or release approval. The callback
trampolines and timer state are synthetic, NOT autonomous admission.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
CANDIDATE = "03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
ROOT_PINS = {
    "patches/builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def",
    "patches/builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
    "patches/window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3",
    "emulator/core/cpu.c":"a25aa914142c4da71fb78d648089355cdfa74a55",
    "emulator/core/cpu.h":"87929a58e9bbd87c2827284aa2f7998097512e91",
    "classic/no-auto-standby.json":"386350aab17bc977dacf5e2abd23368581cda1ca",
}
TEST_SOURCE_BLOB = "7b7c1616fc6f402cca23194181e1b852b878cc81"

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def git_blob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path,
                        help="Private pinned CLASSIC lab source root with original ZIP")
    parser.add_argument("--cc", default="gcc")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    for name,pin in ROOT_PINS.items():
        assert git_blob((root/name).read_bytes()) == pin, ("source changed", name)
    test_src = Path(__file__).with_name("test_standalone_foreground_native.c")
    test_data = test_src.read_bytes()
    assert git_blob(test_data) == TEST_SOURCE_BLOB, "foreground test source changed"
    zip_path = root/"binaries_only.zip"
    archive_digest = sha(zip_path.read_bytes())
    assert archive_digest == "81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
    with zipfile.ZipFile(zip_path) as z:
        assert z.testzip() is None
        members = [z.read(i) for i in z.infolist() if not i.is_dir()]
        copies = [b for b in members if len(b) == 524288]
        heads = [b for b in members if len(b) == 512]
        assert len(copies)==2 and len(heads)==1
        assert copies[0]==copies[1] and sha(copies[0])==BASELINE
        assert heads[0]==copies[0][:512]
    sys.path.insert(0,str(root/"patches"))
    import builder
    import builder_v2
    original = builder.load(zip_path)
    assert sha(original)==BASELINE
    candidate,report = builder_v2.build(
        original,builder.strict_json(root/"classic/no-auto-standby.json"))
    assert sha(candidate)==CANDIDATE
    assert report["changed_bytes"]==38
    assert report["configuration_preserved"]
    assert report["outside_allowed_ranges_unchanged"]
    assert not report["release_approved"] and not report["hardware_validated"]
    with tempfile.TemporaryDirectory(prefix="fg-native-",dir=root) as tmp:
        tmp=Path(tmp)
        stock_path=tmp/"original.bin"
        candidate_path=tmp/"candidate.bin"
        stock_path.write_bytes(original)
        candidate_path.write_bytes(candidate)
        executable=tmp/"native"
        compiler=subprocess.run(
            [args.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic",
             "-I",str(root/"emulator/core"),
             str(root/"emulator/core/cpu.c"),str(test_src),"-o",str(executable)],
            text=True,capture_output=True)
        if compiler.returncode:
            raise RuntimeError("native compiler rejected: "+compiler.stderr[:2000])
        def no_core():
            if sys.platform != "win32":
                import resource
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
        summaries=[]
        for _ in range(2):
            result=subprocess.run(
                [str(executable),str(stock_path),str(candidate_path)],
                text=True,capture_output=True,**opts)
            if result.returncode:
                raise RuntimeError(
                    "foreground differential failed: "+result.stderr[:1600])
            summaries.append(json.loads(result.stdout))
        assert summaries[0] == summaries[1]
        negative=subprocess.run(
            [str(executable),str(stock_path),str(stock_path)],
            text=True,capture_output=True,**opts)
        assert negative.returncode!=0, "missing idle-bypass must be rejected"
    assert sha(zip_path.read_bytes())==archive_digest, "original ZIP modified"
    return {
        "original_sha256":BASELINE,"candidate_sha256":CANDIDATE,
        "archive_sha256":archive_digest,"repeated":2,
        "native_result":summaries[0],
        "negative_stock_as_candidate_rejected":True,
        "physical_hardware_test":False,"autonomous_foreground_admission_proven":False,
        "release_approved":False,
    }

if __name__=="__main__":
    print(json.dumps(main(),indent=2,sort_keys=True))
