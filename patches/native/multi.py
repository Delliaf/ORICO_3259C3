#!/usr/bin/env python3
"""W08.3: registered, independently qualified native modules, offline only."""
import argparse
from functools import partial
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import build as base
import event_scan as scan
import durability
import trim_guard
import carry_zero as carry

require=base.require

@dataclass(frozen=True)
class Module:
    name:str
    start:int
    end:int
    original_sha:str
    finding:str
    protected:tuple
    compile:object

REGISTRY={
    "status_dispatch":Module("status_dispatch",base.START,base.JOIN,base.ORIGINAL,
                             "F05",((base.JOIN,base.RET+1),(0xccac,0xccca)),base.compile_status),
    "event_scan":Module("event_scan",scan.START,scan.END,scan.ORIGINAL,
                         "F08",(),scan.compile_scan),
    "carry_zero_ca3c":Module("carry_zero_ca3c",0xca3c,0xca5e,carry.ORIGINAL,
                            "F08",((0x4329,0x432e),(0x433f,0x4344),(0x4356,0x435b),(0x436f,0x4374)),
                            partial(carry.compile_carry,start=0xca3c)),
    "carry_zero_caa2":Module("carry_zero_caa2",0xcaa2,0xcac4,carry.ORIGINAL,
                            "F08",((0xae7e,0xae83),),partial(carry.compile_carry,start=0xcaa2)),
}
DEFAULT=("status_dispatch",)
# Functional NAS changes are deliberately absent from the registry.
BLOCKED=("always_on","drive_identity","trim_unmap","write_cache","flush_fua",
         "queue_manager","port_recovery","reset_diagnostics")


def overlaps(a,b):
    return a[0]<b[1] and b[0]<a[1]


def validate_layout(modules):
    require(bool(modules),"empty native module selection")
    require(len({m.name for m in modules})==len(modules),"duplicate module")
    for m in modules:
        require(type(m.start) is int and type(m.end) is int and 0<=m.start<m.end<=base.LIMIT,
                "module outside bounded W2")
        require(all(0<=a<b<=base.LIMIT for a,b in m.protected),"invalid protected range")
    for i,m in enumerate(modules):
        span=(m.start,m.end)
        for j,n in enumerate(modules):
            if i!=j:
                require(not overlaps(span,(n.start,n.end)),"module code overlap")
            require(not any(overlaps(span,p) for p in n.protected),"module overlaps protected dependency")
    return sorted(modules,key=lambda m:m.start)


def select(names):
    require(type(names) in (tuple,list) and all(type(n) is str and n in REGISTRY for n in names),
            "unknown/unqualified native module")
    # Validate the entire static registry as well: even an unselected module
    # owns its original interval and protected dependencies.
    validate_layout(list(REGISTRY.values()))
    return validate_layout([REGISTRY[n] for n in names])


def verify_packed(raw,image,modules,codes):
    # Independent byte comparison of code and protected ranges in both banks.
    for p in base.packer.W2:
        expected=bytearray(raw[p:p+base.LIMIT])
        for m in modules:
            expected[m.start:m.end]=codes[m.name]
            for a,b in m.protected:
                require(raw[p+a:p+b]==image[p+a:p+b],"protected dependency changed")
        require(image[p:p+base.LIMIT]==expected,"unexpected W2 modification")
    for start,length in base.packer.W1:
        require(raw[start:start+length]==image[start:start+length],"unexpected W1 change")
    require(raw[0x40000:]==image[0x40000:],"unexpected device configuration change")
    base.packer.verify(image)


def build(raw,emulator_root,names=DEFAULT):
    modules=select(names)
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline hash")
    windows=base.verify_original(raw)
    for m in modules:
        require(all(base.legacy.sha(w[m.start:m.end])==m.original_sha for w in windows),
                "original module hash mismatch")
    with tempfile.TemporaryDirectory(prefix="orico-w08-multi-") as directory:
        td=Path(directory);codes={};results={};edits=[]
        for m in modules:
            md=td/m.name;md.mkdir()
            first=md/"first";first.mkdir();second=md/"second";second.mkdir()
            code,compiler=m.compile(first)
            require(m.compile(second)==(code,compiler),"non-reproducible module "+m.name)
            require(len(code)==m.end-m.start,"module size mismatch")
            codes[m.name]=code
            result={"window":"W2","start":f"0x{m.start:04X}","end_exclusive":f"0x{m.end:04X}",
                    "compiler":compiler,"reproducible":True,
                    "changed_code_bytes_per_bank":sum(a!=b for a,b in zip(windows[0][m.start:m.end],code))}
            if m.name=="status_dispatch":
                result["native_differential"]=base.emu_diff(windows,code,emulator_root,md)
                sim=md/"ucsim";sim.mkdir()
                result["ucsim"]=base.ucsim_diff(windows[0],code,sim)
            elif m.name=="event_scan":
                sim=md/"ucsim";sim.mkdir()
                result["ucsim"]=scan.ucsim_diff(windows[0],code,sim)
            elif m.name.startswith("carry_zero_"):
                sim=md/"ucsim";sim.mkdir()
                result["ucsim"]=carry.ucsim_diff(windows[0][m.start:m.end],code,sim)
            else:
                raise ValueError("module lacks qualification")
            results[m.name]=result
            edits.append({"finding":m.finding,"window":"W2","bank":"both","offset":f"0x{m.start:04X}",
                          "expected":windows[0][m.start:m.end].hex(),"replacement":code.hex()})
        manifest={"schema":2,"id":"EXP-20261202-w08-multi-native",
                  "baseline_sha256":base.legacy.SHA,"mode":"nas-classic",
                  "status":"experimental-not-approved","edits":edits}
        image,packed=base.packer.build(raw,manifest)
        verify_packed(raw,image,modules,codes)
        w04=durability.gate(raw,image,emulator_root)
        w03=trim_guard.gate(raw,image,emulator_root)
        # Recheck packed images, not merely individual object files. A scan-selected
        # build includes actual status code (original or replacement) in this test.
        composition=None
        if "event_scan" in codes:
            comp=td/"packed-check";comp.mkdir()
            modified=[image[p:p+base.LIMIT] for p in base.packer.W2]
            composition=scan.packed_diff(windows,modified,emulator_root,comp)
        carry_regression=final_carry(raw,image,modules,emulator_root,td)
        return image,{"mode":"nas-hybrid-experimental","standalone_native":False,"status":"experimental-not-approved",
                      "hardware_validated":False,"release_approved":False,
                      "selected_modules":[m.name for m in modules],"modules":results,
                      "blocked_functional_modules":list(BLOCKED),
                      "baseline_sha256":base.legacy.SHA,"output_sha256":packed["output_sha256"],
                      "size":len(image),"changed_bytes":packed["changed_bytes"],
                      "configuration_preserved":packed["configuration_preserved"],
                      "outer_crc_count":len(packed["crc_after"]["outer"]),
                      "inner_checksum_count":len(packed["crc_after"]["inner"]),
                      "packed_composition":composition,"packed_carry_regression":carry_regression,"w04_regression":w04,"w03_regression":w03,
                      "limits":["no proof of all interior entries or physical IRQ timing",
                                "logical scan DPTR increment assumes experimental selected-DPTR semantics",
                                "no physical MMIO or durability proof",
                                "no functional bug fix, release or device rollback approval"]}


def final_carry(raw,image,modules,emulator_root,td):
    if not any(m.name.startswith("carry_zero_") for m in modules):
        return None
    work=td/"packed-carry";work.mkdir()
    return carry.packed_diff(base.verify_original(raw),
               [image[p:p+base.LIMIT] for p in base.packer.W2],emulator_root,work)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--module",action="append",choices=sorted(REGISTRY),help="repeat to select independent modules")
    p.add_argument("--experimental-output-dir",type=Path)
    a=p.parse_args()
    try:
        if a.experimental_output_dir is not None:
            dest=a.experimental_output_dir.resolve()
            require(not dest.is_relative_to(base.HERE.parent.parent),"output must be outside source tree")
            require(not dest.exists(),"output directory already exists")
        image,report=build(base.legacy.load(a.baseline),a.emulator_root,a.module or DEFAULT)
        if a.experimental_output_dir is not None:
            dest.mkdir(mode=0o700,exist_ok=False)
            path=dest/"EXPERIMENTAL_NOT_APPROVED.bin"
            with path.open("xb") as f:f.write(image)
            require(base.legacy.sha(path.read_bytes())==report["output_sha256"],"output readback")
            with (dest/"report.json").open("x",encoding="utf-8") as f:
                json.dump(report,f,indent=2,sort_keys=True)
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0

if __name__=="__main__":
    sys.exit(main())
