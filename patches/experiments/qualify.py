#!/usr/bin/env python3
"""Explicit offline profiles and two generations of packed-image qualification.

Never infers physical safety. Native is blocked until independent firmware exists.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os
import shutil
import platform
import zipfile
import restore_env
import exp02
import latest_gate
import abi15_gate
import placement_gate

base=exp02.base
HERE=Path(__file__).resolve().parent
MODES=("original-reference","nas-classic","nas-hybrid","nas-native","all")
MODULES=("status_dispatch","event_scan","carry_zero_ca3c","carry_zero_caa2")
PROFILES=("exp02","exp03","exp04","exp05")
BLOCKERS=(
 {"id":"F02","owner":"W02/W03/W01","state":"open","detail":"physical LUN/context/port mapping and capability provenance"},
 {"id":"F03-capacity","owner":"W01/W03","state":"open","detail":"physical table freshness, topology and logical-sector units"},
 {"id":"F03-irq","owner":"W01/Ghidra","state":"open","detail":"interior entry, one extra stack byte, descriptor/table stability across IRQ"},
 {"id":"F03-completion","owner":"W03/W05/emulator","state":"open","detail":"host sense, real callback ownership; 64 injected stale flag paths unresolved"},
 {"id":"F04-F06","owner":"W04","state":"open","detail":"physical write durability, cache/FUA/FLUSH completion"},
 {"id":"F07-F08","owner":"W05","state":"open","detail":"detach-to-park, safe selective recovery, A6/96 semantics"},
 {"id":"code-data","owner":"W01/Ghidra/W08","state":"open","detail":"generic CODE reads/copies may observe modified executable bytes; actual caller reachability unproven"},
 {"id":"native","owner":"W01/W08","state":"open","detail":"complete target W1/W2 code, ROM and memory/IRQ/stack map"},
 {"id":"hardware","owner":"W06","state":"blocked","detail":"G0 physical confirmation, G3-G6 and owner approval"}
)
def require(ok,message):base.require(ok,message)

def gate_status(original,structural,qualification,latest):
    return {
      "G0":{"state":"partial","offline_input_verified":True,"physical_backup_confirmed":False},
      "G1":{"state":"pass-offline","crc":len(structural["crc_after"]["outer"]),
            "inner":len(structural["crc_after"]["inner"]),"config_preserved":structural["configuration_preserved"]},
      "G2":{"state":"partial","historical_suite_completed":qualification is not None,
            "current_emulator_completed":latest is not None,
            "full_hardware_model":False,"original_reference":original},
      "G3":{"state":"not-run","reason":"physical restore"},
      "G4":{"state":"not-run","reason":"hardware"},
      "G5":{"state":"not-run","reason":"soak"},
      "G6":{"state":"blocked","reason":"independent review, compatibility and approval"}
    }

def code_data_risk(raw,packed):
    # This is an address exposure count, not a proof of runtime data reads.
    require(len(raw)==len(packed)==0x80000,"code-data image length")
    counts=[sum(a!=b for a,b in zip(raw[p:p+base.LIMIT],packed[p:p+base.LIMIT]))
            for p in base.packer.W2]
    return {"changed_w2_code_addresses_by_bank":counts,"changed_w2_code_addresses_total":sum(counts),
            "generic_read_entry":"0x59F7","code_copy_entry":"0xAB1C",
            "potential_alias":any(counts),"actual_reachability_proven":False,
            "full_code_data_equivalence_proven":False,
            "experiment":"patches/experiments/memory_eval.py"}

def build_one(raw,mode,profile,roots,modules):
    require(mode in MODES[:-1],"unknown mode")
    require(mode!="nas-native","standalone Native blocked")
    if mode=="original-reference":
        manifest=base.legacy.strict_json(HERE.parent/"original-reference.json")
        packed,structural=base.packer.build(raw,manifest)
        require(packed==raw and structural["changed_bytes"]==0,"reference not byte-identical")
        qual=None;latest=None;startup=None;placement=None
    else:
        require(profile in PROFILES,"unknown profile")
        require(bool(modules)==(mode=="nas-hybrid"),"invalid module selection")
        packed,structural,manifest,qual=exp02.evaluate(raw,roots["w08"],roots["w05"],roots["w05core"],
                 modules,roots["abi9"],profile!="exp02",profile=="exp04",profile=="exp05",return_artifacts=True)
        latest=latest_gate.gate(raw,packed,roots["latest"],any(n.startswith("carry_zero_") for n in modules),
             manifest=manifest,taskfile_source=roots["w05"]/"research/recovery/classic/test_taskfile_abi8.c",
             capacity=(profile=="exp05") if profile in ("exp04","exp05") else None)
        startup=abi15_gate.gate(raw,packed,roots["abi15"])
        placement=placement_gate.gate(raw,packed,roots["abi15"],roots["ghidra"],profile=="exp05")
    # Independent repacking check. It includes every actual edit, not a reconstruction of report counts.
    again,second=base.packer.build(raw,manifest)
    require(again==packed and second==structural,"packed image/report not reproducible")
    require(base.legacy.sha(packed)==structural["output_sha256"],"packed digest mismatch")
    result={"schema":1,"mode":mode,"profile":"reference" if mode=="original-reference" else profile,
            "standalone_native":False,"research_only":True,"release_approved":False,"hardware_validated":False,
            "structural":structural,"qualification":qual,"historical_abi14":latest,"current_emulator":startup,
            "placement_regression":placement,"code_data_risk":code_data_risk(raw,packed),
            "module_map": [{"name":m.name,"window":"W2","banks":[0,1],"start":hex(m.start),
                             "end_exclusive":hex(m.end),"protected":[[hex(a),hex(b)] for a,b in m.protected],
                             "placement":"original allocated extent","rom_dependency":"none in local linked body",
                             "irq_proven":False}
                            for m in (exp02.multi.select(modules) if modules else [])],
            "reproducible_repack":True,"full_suite_repeat":False,
            "test_intent":{"identity_and_timer":"intended-change" if qual else "not-run",
                "unmap":"intended-change" if qual and profile!="exp02" else "preservation" if qual else "not-run",
                "parking_flush_fua_cache_queue":"preservation" if qual else "not-run",
                "compiled_modules":"preservation" if modules else "not-run",
                "current_emulator":"preservation" if latest else "not-run"},
            "memory_map":{"W1":"original preserved; independent target linking not qualified",
                          "W2":"fixed original extents, both banks; no free-space inference",
                          "global_stack_and_irq":"unproven",
                          "individual_config":"preserved"},
            "gates":gate_status(mode=="original-reference",structural,qual,startup),
            "blockers":list(BLOCKERS),
            "rollback":{"sha256":base.legacy.SHA,"file_level_only":True,"physical_restore_proven":False}}
    return packed,manifest,result

def write_outputs(dest,artifacts,summary):
    # All requested qualification must succeed before writing a user-visible output.
    dest=dest.resolve()
    require(not dest.is_relative_to(HERE.parent.parent),"output must be outside source tree")
    require(dest.parent.is_dir() and not dest.exists(),"output must be a new directory in an existing parent")
    # Exclusive directory allocation prevents overwrite; on exception remove only our directory.
    dest.mkdir(mode=0o700,exist_ok=False)
    try:
        for mode,(image,manifest,report) in artifacts.items():
            sub=dest/mode;sub.mkdir(mode=0o700)
            path=sub/"EXPERIMENTAL_NOT_APPROVED.bin"
            with path.open("xb") as f:f.write(image)
            path.chmod(0o600)
            require(path.read_bytes()==image,"output readback")
            for name,obj in (("manifest.json",manifest),("report.json",report)):
                p=sub/name
                with p.open("x",encoding="utf-8") as f:json.dump(obj,f,sort_keys=True,indent=2);f.write("\n")
                p.chmod(0o600)
        with (dest/"summary.json").open("x",encoding="utf-8") as f:json.dump(summary,f,sort_keys=True,indent=2);f.write("\n")
        (dest/"summary.json").chmod(0o600)
    except BaseException:
        shutil.rmtree(dest)
        raise

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=MODES);p.add_argument("baseline",type=Path)
    p.add_argument("--profile",choices=PROFILES,default="exp02")
    for option in ("w08","w05","w05core","abi9","latest","abi15","ghidra"):
        p.add_argument("--"+option+"-root",type=Path)
    p.add_argument("--environment-root",type=Path,help="root restored by restore_env.py; replaces seven roots")
    p.add_argument("--module",action="append",choices=MODULES)
    p.add_argument("--local-output-dir",type=Path)
    a=p.parse_args(argv)
    if a.mode=="nas-native":p.error("standalone Native blocked; no output")
    if a.mode in ("original-reference","nas-classic") and a.module:p.error("modules require Hybrid")
    if a.mode=="original-reference" and a.profile!="exp02":p.error("reference has no experimental profile")
    roots={n:getattr(a,n+"_root") for n in ("w08","w05","w05core","abi9","latest","abi15","ghidra")}
    if a.environment_root:
        if a.mode=="original-reference" or any(v is not None for v in roots.values()):
            p.error("environment root is for Classic/Hybrid/all instead of individual roots")
        env=a.environment_root.resolve()
        try:
            record=json.loads((env/"environment.json").read_text())
            require(record["lock_sha256"]==restore_env.sha(restore_env.LOCK.read_bytes(),"sha256"),"environment lock mismatch")
            require(record["verified_sources"]==142 and record["verified_packages"]==3,"environment incomplete")
            toolchain=env/"toolchain/root/usr"
            require((toolchain/"bin/sdcc").is_file() and (toolchain/"bin/ucsim_51").is_file(),"toolchain missing")
        except (OSError,ValueError,TypeError,KeyError) as e:
            p.error(str(e))
        roots=dict(zip(("w08","w05","w05core","abi9","latest","abi15","ghidra"),
                   (env/"deps"/n for n in ("emu-w08","w05","emu-w05","emu-abi9","emu-abi14","emu-abi15","ghidra-w08"))))
        os.environ["PATH"]=str(toolchain/"bin")+os.pathsep+os.environ.get("PATH","")
        os.environ["SDCC_HOME"]=str(toolchain)
    if a.mode!="original-reference" and any(v is None for v in roots.values()):p.error("all seven pinned dependency roots required")
    if a.mode=="original-reference" and any(v is not None for v in roots.values()):p.error("reference does not use external dependencies")
    if a.local_output_dir:
        dest=a.local_output_dir.resolve()
        if dest.exists() or dest.is_relative_to(HERE.parent.parent) or not dest.parent.is_dir():p.error("invalid local output directory")
    try:
        is_zip=zipfile.is_zipfile(a.baseline)
        raw=base.legacy.load(a.baseline)
        modes=MODES[:3] if a.mode=="all" else (a.mode,)
        results={}
        for mode in modes:
            names=tuple(a.module or MODULES) if mode=="nas-hybrid" else ()
            results[mode]=build_one(raw,mode,a.profile,roots,names)
            results[mode][2]["gates"]["G0"]["input_format"]="zip" if is_zip else "raw"
            results[mode][2]["gates"]["G0"]["two_dump_and_header_match"]=is_zip
            results[mode][2]["local_output_requested"]=bool(a.local_output_dir)
        summary={"schema":1,"profiles":{k:r[2] for k,r in results.items()},
                 "native":{"state":"blocked","standalone_native":False,"output_created":False},
                 "release_approved":False,"hardware_validated":False,
                 "host_python":platform.python_version(),"host_gcc":subprocess.run(["gcc","--version"],check=True,capture_output=True,text=True,timeout=15).stdout.splitlines()[0] if a.mode!="original-reference" else None}
        if a.local_output_dir:write_outputs(a.local_output_dir,results,summary)
        print(json.dumps(summary,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
