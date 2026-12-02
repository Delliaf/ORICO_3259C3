#!/usr/bin/env python3
"""W08.6: compose the pinned W05 EXP02 research profile and optional Native modules.

Only local temporary test inputs; no exported SPI image, no hardware I/O.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"native"))
import build as base
import multi
import event_scan
import durability
import trim_guard
import identity
import parking
import session_gate
import f03
import f03_end
import f03_capacity
import capacity_guard
require=base.require

W05_PIN="9be059bc7a63b98e575fbf14ecf0cbe4a57ebc10"
W05_EMU_PIN="917e974a935a9f75fccd585964f6d9bc52c4983c"
W05_FILES={"test_taskfile_abi8.c":"c1f7f2e84c1ac9394ff591b20658255f2e19a564",
           "test_parking_native.c":"e479ed0b7102beeead4b612c28d6e8fcb830150a",
           "classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896",
           "test_identity_native.c":"84c7d8f080661ab445606ea0106bf8b12e12760c",
           "test_standby_native.c":"b03f168bbcf98f172804d7b2c73fa75e396a24ed"}
W05_CORE={"cpu.c":"a25aa914142c4da71fb78d648089355cdfa74a55",
          "cpu.h":"87929a58e9bbd87c2827284aa2f7998097512e91",
          "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
EXPECTED_TIMER={"timer_cases":204800,"stock_scheduled":1664,"candidate_prevented":1664,
                "stock_busy_deferrals":1664,"stock_below_threshold":3072,"tail_cases":64,
                "route_cases":64,"instructions":1019072,"serial_stub_calls":11648}
EXPECTED_IDENTITY={"native_cases":82944,"instructions":3195136,"stock_port_oracle_mismatches":14400,
                   "candidate_port_oracle_mismatches":0,"alternate_mode_cases":41472,
                   "candidate_reserved_passthrough_cases":6912}
CLASSIC_SHA="59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47"
# All tested W05 contexts are reserved as ranges, not just the edited bytes.
PROTECTED=((0x2096,0x20fa),(0x55d1,0x55e4),(0x6a76,0x6b44),
           (0x3dca,0x3f1b),(0xd375,0xd3a1),(0xd0a7,0xd0c0),
           (0xb82a,0xb899),(0xbf2c,0xbf54),(0xd349,0xd375),
           (0xd38b,0xd3a1))
PATCHES=((0x20ad,b"\x60\x08",b"\x80\x08","F01"),
         (0x20b7,b"\xe5\x40",b"\xe5\x43","F02"),
         (0x6a99,b"\x20\x1a\x03",b"\x02\x6b\x37","F07"))

def verify_files(root,files):
    for name,expected in files.items():
        data=(root/name).read_bytes()
        blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
        require(blob==expected,"unpinned W05 dependency: "+name)

def check_layout(modules):
    for m in modules:
        require(not any(multi.overlaps((m.start,m.end),p) for p in (*PROTECTED,*parking.SPANS)),
                "native code intersects EXP02 context")
        require(not any(multi.overlaps((o,o+len(old)),p) for o,old,_,_ in PATCHES for p in m.protected),
                "EXP02 edit intersects protected native dependency")

def construct(raw,native_image,modules,manifest,extra=None,end_extra=None,capacity=False):
    check_layout(modules)
    windows=base.verify_original(raw)
    expected_edits=[identity.manifest_edit(o,old,new,f) for o,old,new,f in PATCHES]
    def normalized(e):
        return {**e,"expected":e["expected"].lower(),"replacement":e["replacement"].lower()}
    require([normalized(e) for e in manifest["edits"]]==expected_edits,"W05 manifest differs from exact profile")
    codes={}
    edits=list(manifest["edits"])
    if extra is not None:
        f03.check_layout(modules)
        f03.validate_edit(extra)
        edits.append(extra)
    if end_extra is not None:
        require(extra is not None,"F03 end requires prefix")
        f03_end.check_layout(modules)
        capacity_guard.check_layout(modules)
        (f03_capacity if capacity else f03_end).validate_edit(end_extra)
        edits.append(end_extra)
    require(not capacity or end_extra is not None,"capacity requires exact end edit")
    for m in modules:
        start=base.packer.W2[0]+m.start
        code=native_image[start:start+m.end-m.start]
        codes[m.name]=code
        edits.append(identity.manifest_edit(m.start,windows[0][m.start:m.end],code,m.finding))
    if modules:
        multi.verify_packed(raw,native_image,modules,codes)
    else:
        require(raw==native_image,"unexpected native image")
    image,report=base.packer.build(raw,{**manifest,"edits":edits})
    for p,w in zip(base.packer.W2,windows):
        expected=bytearray(w)
        for o,old,new,_ in PATCHES:
            require(expected[o:o+len(old)]==old,"EXP02 expected bytes")
            expected[o:o+len(old)]=new
        if extra is not None:
            require(expected[f03.START:f03.END]==bytes.fromhex(extra["expected"]),"F03 original mismatch")
            expected[f03.START:f03.END]=bytes.fromhex(extra["replacement"])
        if end_extra is not None:
            require(expected[f03_end.START:f03_end.END]==bytes.fromhex(end_extra["expected"]),"F03 end original mismatch")
            expected[f03_end.START:f03_end.END]=bytes.fromhex(end_extra["replacement"])
        for m in modules:
            expected[m.start:m.end]=codes[m.name]
            for a,b in m.protected:
                require(raw[p+a:p+b]==image[p+a:p+b],"protected native dependency changed")
        require(image[p:p+base.LIMIT]==expected,"unexpected W2 changes")
    for start,length in base.packer.W1:
        require(raw[start:start+length]==image[start:start+length],"unexpected W1 change")
    require(raw[0x40000:]==image[0x40000:],"unexpected suffix change")
    if not modules and extra is None:
        require(report["output_sha256"]==CLASSIC_SHA and report["changed_bytes"]==42,
                "EXP02 classic result mismatch")
    return image,report,{**manifest,"edits":edits}

def w05_test(raw,image,recovery_root,recovery_emulator_root,td):
    src=recovery_root.resolve()/"research/recovery/classic"
    core=recovery_emulator_root.resolve()/"emulator/core"
    verify_files(src,W05_FILES);verify_files(core,W05_CORE)
    (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(image)
    results={}
    for name,expected in (("standby",EXPECTED_TIMER),("identity",EXPECTED_IDENTITY)):
        exe=td/("test_"+name)
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic",
                  "-I",core,core/"cpu.c",src/f"test_{name}_native.c","-o",exe],td)
        result=json.loads(base.run([exe,"original.bin","candidate.bin"],td))
        require(result==expected,"W05 matrix mismatch: "+name)
        results[name]=result
    return results

def evaluate(raw,emulator_root,recovery_root,recovery_emulator_root,names=(),session_emulator_root=None,experimental_f03=False,experimental_f03_end=False,experimental_f03_capacity=False,*,return_artifacts=False):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline hash")
    require(not (experimental_f03_end and experimental_f03_capacity),"choose EXP04 or EXP05")
    if experimental_f03_capacity:
        require(session_emulator_root is not None and session_gate.select_abi(session_emulator_root.resolve())==9,"EXP05 requires pinned ABI9 session root")
    src=recovery_root.resolve()/"research/recovery/classic"
    verify_files(src,W05_FILES)
    verify_files(recovery_emulator_root.resolve()/"emulator/core",W05_CORE)
    manifest=base.legacy.strict_json(src/"classic-exp02.json")
    modules=multi.select(names) if names else []
    check_layout(modules)
    native_image,native_report=multi.build(raw,emulator_root,names) if modules else (raw,None)
    require(not (experimental_f03_end or experimental_f03_capacity) or experimental_f03,"F03 end requires prefix")
    extra,compiler=f03.prepare(raw,modules) if experimental_f03 else (None,None)
    end_extra,end_compiler=f03_capacity.prepare(raw,modules) if experimental_f03_capacity else f03_end.prepare(raw,modules) if experimental_f03_end else (None,None)
    packed,report,packed_manifest=construct(raw,native_image,modules,manifest,extra,end_extra,experimental_f03_capacity)
    with tempfile.TemporaryDirectory(prefix="orico-w08-exp02-") as directory:
        td=Path(directory)
        w05=w05_test(raw,packed,recovery_root,recovery_emulator_root,td)
        matrix=identity.differential(raw,packed,emulator_root,td)
        park=parking.gate(raw,packed,packed_manifest,src/"test_parking_native.c",
                          recovery_emulator_root.resolve()/"emulator/core",td)
        composition=None
        if modules:
            comp=td/"combined";comp.mkdir()
            composition=event_scan.packed_diff([raw[p:p+base.LIMIT] for p in base.packer.W2],
                    [packed[p:p+base.LIMIT] for p in base.packer.W2],emulator_root,comp)
        carry_regression=multi.final_carry(raw,packed,modules,emulator_root,td)
    result={"experiment":"W08_EXP05_F03_capacity_table" if experimental_f03_capacity else "W08_EXP04_F03_start_end_lba" if experimental_f03_end else "W08_EXP03_F03_high_start_lba" if experimental_f03 else "W05_EXP02_identity_no_auto_standby","status":"hypothesis-not-approved",
            "source_pin":W05_PIN,"w05_emulator_pin":W05_EMU_PIN,
            "selected_native_modules":[m.name for m in modules],
            "baseline_sha256":base.legacy.SHA,"in_memory_image_sha256":report["output_sha256"],
            "changed_bytes":report["changed_bytes"],"configuration_preserved":report["configuration_preserved"],
            "outer_crc_count":len(report["crc_after"]["outer"]),"inner_checksum_count":len(report["crc_after"]["inner"]),
            "image_exported":False,"hardware_validated":False,"release_approved":False,
            "w05":w05,"parking_regression":park,"w08_identity":matrix,
            "session_regression":session_gate.gate(raw,packed,session_emulator_root,manifest=packed_manifest,taskfile_source=src/"test_taskfile_abi8.c",capacity="checked" if experimental_f03_capacity else experimental_f03_end) if session_emulator_root is not None else None,"native_qualification":native_report,
            "final_packed_native_regression":composition,"final_packed_carry_regression":carry_regression,
            "w04_regression":durability.gate(raw,packed,emulator_root),
            "w03_regression":f03_capacity.gate(raw,packed,packed_manifest,emulator_root,end_compiler,compiler) if experimental_f03_capacity else f03_end.gate(raw,packed,packed_manifest,emulator_root,end_compiler,compiler) if experimental_f03_end else f03.gate(raw,packed,packed_manifest,emulator_root,compiler) if experimental_f03 else trim_guard.gate(raw,packed,emulator_root),
            "limitations":["automatic timer only; no physical rail control or USB-loss/recovery fix",
                           "reported timer mode page may still claim enabled",
                           "no proof of all interior entries or physical IRQ timing",
                           "RPM provenance and physical mapping remain unresolved",
                           ("F03 synthetic table check only; actual physical mapping, table freshness, stack headroom, host completion and autonomous stale-state reachability unproven; F02 remains" if experimental_f03_capacity else "F03 local start/end width only; capacity, host completion and autonomous stale-state reachability unproven; F02 remains" if experimental_f03_end else "F03 local high-start rejection only; capacity, end LBA and host completion unproven; F02 remains" if experimental_f03 else "F03 truncation and F02 capability index preserved, not repaired"),
                           "no hardware or deployment approval"]}
    return (packed,report,packed_manifest,result) if return_artifacts else result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--recovery-root",type=Path,required=True)
    p.add_argument("--recovery-emulator-root",type=Path,required=True)
    p.add_argument("--session-emulator-root",type=Path,help="optional pinned ABI8/9 checkout for virtual media, ISR and recovery regression")
    p.add_argument("--experimental-f03",action="store_true")
    p.add_argument("--experimental-f03-end",action="store_true")
    p.add_argument("--experimental-f03-capacity",action="store_true")
    p.add_argument("--module",action="append",choices=sorted(multi.REGISTRY))
    a=p.parse_args()
    try:
        report=evaluate(base.legacy.load(a.baseline),a.emulator_root,a.recovery_root,
                        a.recovery_emulator_root,a.module or (),a.session_emulator_root,a.experimental_f03 or a.experimental_f03_end or a.experimental_f03_capacity,a.experimental_f03_end,a.experimental_f03_capacity)
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
