"""W05 parking-preservation regression on the final packed EXP02 image.

Exact source pin, no real SATA/USB, no claim of physical head parking.
"""
import json
from pathlib import Path
import subprocess
import sys
import build as base

SPANS=((0x48ea,0x4a1f),(0x33d2,0x35cb),(0x6a76,0x6a99),(0x6a9c,0x6b44),
       (0xb899,0xb8d0),(0xd903,0xd930),(0xdd40,0xdd4a),(0xd735,0xd746),
       (0xd2db,0xd2f1),(0xd53f,0xd553),(0xdf21,0xdf27),(0xdc55,0xdc60),
       (0xc09b,0xc0c7),(0xd5da,0xd5ed),(0xc428,0xc452),(0x721d,0x72d9),
       (0xbb21,0xbb55),(0x917e,0x91f8),(0xcd06,0xcd24),(0xba4c,0xba82),
       (0xc329,0xc354),(0xd349,0xd3a1),(0xd883,0xd893),(0xbe41,0xbe9f))
EXPECTED={"debounce_pairs":16384,"loss_pairs":2048,"attach_pairs":8192,"hold_pairs":6144,
          "loss_busy_or_boundary_pairs":16,"resume_pairs":4096,"absent_timer_pairs":8192,
          "explicit_stop_pairs":128,"flush_then_standby_preparation_pairs":64,"instructions_both":3437248}
MUTATIONS=(("drop-debounce",0xb89f,"12d903","02b8cf"),
           ("replace-flush",0xd34f,"74ea","74e7"),
           ("replace-standby",0xd37b,"74e0","74e1"))

def protect(raw,image,*,w1_reference=None):
    base.require(len(raw)==len(image),"parking image size")
    for p in base.packer.W2:
        for a,b in SPANS:
            base.require(raw[p+a:p+b]==image[p+a:p+b],"parking dependency modified: %04X"%a)
        base.require(raw[p+0x48ea:p+0x48f1]==bytes.fromhex("9035dfe0125a93"),"STOP switch entry")
        table={};pos=p+0x48f1
        for _ in range(256):
            dest=int.from_bytes(raw[pos:pos+2],"big")
            if not dest:break
            key=raw[pos+2];base.require(key not in table,"duplicate CDB key")
            table[key]=dest;pos+=3
        base.require(table.get(0x1b)==0x49e9 and raw[p+0x49e9:p+0x49ec]==bytes.fromhex("1233d2"),"STOP route")
    reference=raw if w1_reference is None else w1_reference
    for p in base.legacy.BANKS:
        base.require(reference[p+0x1000:p+0x10000]==image[p+0x1000:p+0x10000],"parking W1 packed change")

def no_core():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

def execute(exe,old,new,td):
    return subprocess.run([str(x) for x in (exe,old,new)],cwd=td,capture_output=True,text=True,
                          timeout=120,**({"preexec_fn":no_core} if sys.platform!="win32" else {}))

def checked_result(p):
    base.require(p.returncode==0,"parking native gate failed")
    result=json.loads(p.stdout)
    base.require(result==EXPECTED and all(type(v) is int for v in result.values()),"parking summary mismatch")
    return result

def gate(raw,image,manifest,source,core,td,*,cross_window=False):
    # Caller verifies exact source/core blobs before passing them.
    reference=None
    if cross_window:
        import cross_policy
        reference=cross_policy.check(raw,image,manifest)
    protect(raw,image,w1_reference=reference)
    old=td/"parking-original.bin";new=td/"parking-candidate.bin";exe=td/"test-parking"
    old.write_bytes(raw);new.write_bytes(image)
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic",
              "-I",core,core/"cpu.c",source,"-o",exe],td)
    result=checked_result(execute(exe,old,new,td))
    base.require(checked_result(execute(exe,old,new,td))==result,"nonreproducible parking")
    rejected=[]
    for name,offset,expected,replacement in MUTATIONS:
        # Keep the actual final profile (including optional Native edits).
        m={**manifest,"id":"negative-"+name,"edits":[*manifest["edits"],
           {"finding":"F07","window":"W2","bank":"both","offset":hex(offset),
            "expected":expected,"replacement":replacement}]}
        bad,report=base.packer.build(raw,m)
        base.require(report["configuration_preserved"] and not report["release_approved"],"negative structure")
        badpath=td/"parking-negative.bin";badpath.write_bytes(bad)
        p=execute(exe,old,badpath,td)
        base.require(p.returncode!=0 and ("Assertion" in p.stderr or "trap pc=" in p.stderr),
                     "parking oracle missed mutation: "+name)
        badpath.unlink();rejected.append(name)
    return {**result,"pairs":28816,"protected_w2_spans":48,"both_w1_identical":not cross_window,"registered_w1_exception":cross_window,
            "negative_controls_rejected":rejected,"repeat_native_reports_identical":True,
            "physical_park_proven":False,"detach_completion_proven":False,
            "hardware_validated":False,"release_approved":False}
