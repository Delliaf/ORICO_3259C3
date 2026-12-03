#!/usr/bin/env python3
"""Exact standalone original/candidate W2 reconnect and timer-prefix comparison.

Offline owner-private source + original ZIP. The selected exact original W2
reconnect mode uses synthetic peripheral observations; this is neither natural
USB reconnect nor physical standby proof. No modified image output/export.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import sys
import zipfile

BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP_HASH = "81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
CANDIDATE = "03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
ROOT_PINS = {
    "patches/builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def",
    "patches/builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
    "patches/window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3",
    "classic/no-auto-standby.json":"386350aab17bc977dacf5e2abd23368581cda1ca",
}
EMU_PINS = {
    "emulator/runner.py":"4a8f2666ea3fe2ae0ceab286883eccb4d9344171",
    "emulator/memory/spi.py":"44d42f5355da1ef1f110e42a7f0b9c036d0921f7",
    "emulator/memory/codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3",
    "emulator/memory/code_map.py":"b4d1d494b25b0c4c73d7a9b59307ed1942b29779",
    "emulator/hardware/bus.py":"e1e9f93932b5af30e65e65329d8999accd6a0be9",
    "emulator/tools/w2_bab8.py":"dac2302a6f09260131aed0473e2ac109de95b21a",
    "emulator/tools/build.py":"f78025bf74fb290bd60e57eafdd868ac82ea5ffb",
    "emulator/tools/w2_reconnect_native.py":"7a6336d44b5a77b36f58b592da9163e314f26fea",
    "emulator/core/cpu.c":"8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596",
    "emulator/core/cpu.h":"b6ef4ddde296a36a0ecaf445ec343754b61c198b",
    "emulator/core/w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8",
    "emulator/core/session.c":"4be9c7b73cea224716c2e39fcc8bd32361457948",
}

def git_blob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def validate_pins(root,pins):
    for path,sha in pins.items():
        data=(root/path).read_bytes()
        if git_blob(data)!=sha:
            raise ValueError("pinned source mismatch: "+path)

def input_pair(private_root):
    validate_pins(private_root,ROOT_PINS)
    backup=private_root/"binaries_only.zip"
    before=hashlib.sha256(backup.read_bytes()).hexdigest()
    if before!=ZIP_HASH: raise ValueError("unexpected owner ZIP")
    with zipfile.ZipFile(backup) as z:
        if z.testzip() is not None: raise ValueError("ZIP CRC mismatch")
        copies=[z.read(m) for m in z.infolist() if m.file_size==524288]
        headers=[z.read(m) for m in z.infolist() if m.file_size==512]
        if len(copies)!=2 or len(headers)!=1 or copies[0]!=copies[1] or headers[0]!=copies[0][:512]:
            raise ValueError("original dual backup or header mismatch")
    sys.path.insert(0,str(private_root/"patches"))
    import builder,builder_v2
    original=builder.load(backup)
    if hashlib.sha256(original).hexdigest()!=BASELINE:raise ValueError("original baseline mismatch")
    candidate,report=builder_v2.build(original,builder.strict_json(private_root/"classic/no-auto-standby.json"))
    if hashlib.sha256(candidate).hexdigest()!=CANDIDATE:raise ValueError("standalone identity mismatch")
    if report["changed_bytes"]!=38 or not report["configuration_preserved"] or not report["outside_allowed_ranges_unchanged"]:
        raise ValueError("out-of-scope change")
    if report["hardware_validated"] or report["release_approved"]:
        raise ValueError("unapproved candidate result")
    if hashlib.sha256(backup.read_bytes()).hexdigest()!=before: raise ValueError("source ZIP changed")
    return original,candidate

def compare(original,candidate):
    # All actual CPU execution comes from exact pinned EMU ABI15 C engine.
    from emulator.memory.spi import parse
    from emulator.tools.w2_reconnect_native import run_case
    from emulator.tools.w2_bab8 import digest
    images=(parse(original,BASELINE),parse(candidate,CANDIDATE))
    counts={"cases":0,"alternate_equal":0,"reconnect_body_equal":0,
            "reconnect_timer_early_bypass":0,"reconnect_delta_1":0,
            "reconnect_delta_8":0,"unexpected_delta":0,
            "reconnect_reported_disabled_rearmed":0}
    trace=[]
    for args in itertools.product(range(2),range(4),*(range(2) for _ in range(7))):
        stock=run_case(images[0],*args)
        edited=run_case(images[1],*args)
        a,b=dict(stock),dict(edited)
        steps_a=a.pop("steps");steps_b=b.pop("steps")
        if a!=b: raise AssertionError(("non-timer result mismatch",args,a,b))
        if stock["route"]=="alternate":
            if steps_a!=steps_b: raise AssertionError(("alternate changed",args))
            counts["alternate_equal"]+=1
        else:
            expected_delta=8 if bool(stock["runtime"]) else 1
            if steps_b!=steps_a-expected_delta:
                raise AssertionError(("early timer delta",args,steps_a,steps_b,expected_delta))
            if stock["timer"]!=1: raise AssertionError(("timer missing",args))
            if expected_delta==8:counts["reconnect_delta_8"]+=1
            else:counts["reconnect_delta_1"]+=1
            counts["reconnect_body_equal"]+=1
            counts["reconnect_timer_early_bypass"]+=1
            counts["reconnect_reported_disabled_rearmed"]+=int(bool(stock["runtime"]) and not bool(stock["reported"]))
        counts["cases"]+=1
        trace.append((args,stock,edited))
    if counts!={"cases":1024,"alternate_equal":512,"reconnect_body_equal":512,
                "reconnect_timer_early_bypass":512,"reconnect_delta_1":256,
                "reconnect_delta_8":256,"unexpected_delta":0,
                "reconnect_reported_disabled_rearmed":128}:
        raise AssertionError(("counts changed",counts))
    # A missing F07 modification cannot satisfy the candidate-only early bypass.
    def bypass_required(a,b,expected_delta):
        if b["steps"]!=a["steps"]-expected_delta:
            raise AssertionError("incorrect candidate timer bypass")
    negative_rejected=0
    for probe,expected_delta in (
        ((0,0,0,0,0,0,0,0,0),1),
        ((0,0,0,1,0,0,0,0,0),8),
    ):
        fake=run_case(images[0],*probe)
        actual=run_case(images[1],*probe)
        bypass_required(fake,actual,expected_delta)
        # A stock image incorrectly supplied as candidate has no shortcut.
        try:
            bypass_required(fake,fake,expected_delta)
        except AssertionError:
            negative_rejected+=1
        else:
            raise AssertionError("unmodified candidate accepted")
    # Using the reported (mode-page) bit instead of actual internal runtime
    # state is a known wrong oracle after reload. Reject both directions.
    for probe,wrong_delta in (
        ((0,0,1,0,0,0,0,0,0),8),
        ((0,0,0,1,0,0,0,0,0),1),
    ):
        old=run_case(images[0],*probe);new=run_case(images[1],*probe)
        try:
            bypass_required(old,new,wrong_delta)
        except AssertionError:
            negative_rejected+=1
        else:
            raise AssertionError("reported-state oracle accepted")
    return {"counts":counts,"matrix_sha256":digest(trace),
            "negative_controls_rejected":negative_rejected}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-root",required=True,type=Path)
    parser.add_argument("--emu-root",required=True,type=Path)
    a=parser.parse_args()
    validate_pins(a.emu_root,EMU_PINS)
    original,candidate=input_pair(a.private_root)
    first=compare(original,candidate)
    second=compare(original,candidate)
    if first!=second:raise AssertionError("repeated original/candidate native results differ")
    return {"source":"exact standalone F07 only","baseline_sha256":BASELINE,
            "candidate_sha256":CANDIDATE,"owner_zip_sha256":ZIP_HASH,
            "native_abi":15,"engine":"exact pinned EMU w2-reconnect native, site-limited SFR",
            "repeats":2,**first,
            "firmware_image_exported":False,"hardware_validated":False,
            "autonomous_reset_to_reconnect_proven":False,"release_approved":False}

if __name__=="__main__":
    print(json.dumps(main(),indent=2,sort_keys=True))
