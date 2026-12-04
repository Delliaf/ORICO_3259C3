#!/usr/bin/env python3
"""W08.4: evaluate the W02 F01 hypothesis on packed images, report only.

Not a release feature. No full SPI image is ever written or returned by CLI.
No owner-local input or output belongs in Git.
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
import multi
import build as base
import event_scan as scan
import durability
import trim_guard

require=base.require
PIN="f96adee94ecadf98b7c0583657082099d9b72eba"
EDITS=((0x20ad,b"\x60",b"\x80"),(0x20b8,b"\x40",b"\x43"))
CONTEXT=(0x20a1,0x20fa)

def check_layout(modules):
    for m in modules:
        require(not multi.overlaps((m.start,m.end),CONTEXT),"native module intersects F01 context")
        require(not any(multi.overlaps(CONTEXT,p) for p in m.protected),"F01 intersects native dependency")

def manifest_edit(offset,old,new,finding):
    return {"finding":finding,"window":"W2","bank":"both","offset":f"0x{offset:04X}",
            "expected":old.hex(),"replacement":new.hex()}

def construct(raw, native_image, modules):
    windows=base.verify_original(raw)
    check_layout(modules)
    edits=[manifest_edit(o,a,b,"F01") for o,a,b in EDITS]
    # Treat a native result as a source of already qualified module bytes only,
    # never as a new packing baseline. Repack once from the verified original.
    codes={}
    for m in modules:
        code=native_image[base.packer.W2[0]+m.start:base.packer.W2[0]+m.end]
        require(len(code)==m.end-m.start,"native module size")
        codes[m.name]=code
        edits.append(manifest_edit(m.start,windows[0][m.start:m.end],code,m.finding))
    if modules:
        multi.verify_packed(raw,native_image,modules,codes)
    else:
        require(raw==native_image,"unexpected native image")
    m={"schema":2,"id":"EXP-20261202-w08-f01-evaluation","baseline_sha256":base.legacy.SHA,
       "mode":"nas-classic","status":"experimental-not-approved","edits":edits}
    packed,report=base.packer.build(raw,m)
    for p,w in zip(base.packer.W2,windows):
        expected=bytearray(w)
        for o,a,b in EDITS:
            require(expected[o:o+len(a)]==a,"F01 expected bytes")
            expected[o:o+len(b)]=b
        for mod in modules:
            expected[mod.start:mod.end]=codes[mod.name]
            for a,b in mod.protected:
                require(raw[p+a:p+b]==packed[p+a:p+b],"native protected dependency changed")
        require(packed[p:p+base.LIMIT]==expected,"unexpected W2 changes")
        require(packed[p+0x20d2:p+0x20fa]==raw[p+0x20d2:p+0x20fa],"alternate mode changed")
    for start,length in base.packer.W1:
        require(packed[start:start+length]==raw[start:start+length],"unexpected W1 changes")
    require(packed[0x40000:]==raw[0x40000:],"unexpected device config changes")
    return packed,report

def differential(raw,packed,emulator_root,td):
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in base.CORE.items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                "unpinned emulator core: "+name)
    for bank,p in enumerate(base.packer.W2):
        (td/f"original{bank}.bin").write_bytes(raw[p:p+base.LIMIT])
        (td/f"candidate{bank}.bin").write_bytes(packed[p:p+base.LIMIT])
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
              HERE/"f01_matrix.c",core/"cpu.c","-o","f01-diff"],td)
    result=json.loads(base.run([td/"f01-diff","original0.bin","original1.bin",
                                "candidate0.bin","candidate1.bin"],td))
    require(result["cases"]==49152 and result["alternate_mode_cases"]==256 and
            result["w02_exact_subset"]==[144,96,0] and result["oracle_mismatches"]==[11264,7168,0] and
            result["stock_nonzero_prefill_paths"]==4096,"F01 oracle results changed")
    return {"emulator_pin":base.EMU_PIN,"variant_order":["stock","branch_only","branch_plus_index"],**result}

def evaluate(raw,emulator_root,names=()):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline hash")
    modules=multi.select(names) if names else []
    check_layout(modules)
    native_image,native_report=multi.build(raw,emulator_root,names) if modules else (raw,None)
    packed,report=construct(raw,native_image,modules)
    w04=durability.gate(raw,packed,emulator_root)
    w03=trim_guard.gate(raw,packed,emulator_root)
    with tempfile.TemporaryDirectory(prefix="orico-w08-f01-") as directory:
        td=Path(directory)
        matrix=differential(raw,packed,emulator_root,td)
        combined=None
        if modules:
            comp=td/"combined";comp.mkdir()
            # Exercise the actual final W2s. Includes original or new scan and
            # original or new status according to the selected module subset.
            combined=scan.packed_diff([raw[p:p+base.LIMIT] for p in base.packer.W2],
                    [packed[p:p+base.LIMIT] for p in base.packer.W2],emulator_root,comp)
        carry_regression=multi.final_carry(raw,packed,modules,emulator_root,td)
    return {"experiment":"F01_W02_branch_plus_index","status":"hypothesis-not-approved",
            "source_pin":PIN,"selected_native_modules":[m.name for m in modules],
            "baseline_sha256":base.legacy.SHA,"in_memory_image_sha256":report["output_sha256"],
            "image_written":False,"hardware_validated":False,"release_approved":False,
            "configuration_preserved":report["configuration_preserved"],
            "changed_bytes":report["changed_bytes"],"outer_crc_count":len(report["crc_after"]["outer"]),
            "inner_checksum_count":len(report["crc_after"]["inner"]),"matrix":matrix,
            "native_qualification":native_report,"final_packed_native_regression":combined,"final_packed_carry_regression":carry_regression,
            "w04_regression":w04,"w03_regression":w03,
            "limitations":["only logical LUN/port indices 0 and 1; input RPM table injected",
                           "not proof of ATA IDENTIFY word 217 provenance or physical port mapping",
                           "no changes to B0/B2/UNMAP capability consumers",
                           "nonzero response prefill is a synthetic negative fixture, not evidence of stock stale data in real host response",
                           "no host USB response, timing/IRQ, full boot, or hardware tests",
                           "no Always On or other NAS functional fix; candidate cannot be exported by this command"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--module",action="append",choices=sorted(multi.REGISTRY))
    a=p.parse_args()
    try:
        report=evaluate(base.legacy.load(a.baseline),a.emulator_root,a.module or ())
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
