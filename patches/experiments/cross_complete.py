"""One-command report-only full seven-module cross-window qualification.

Each independently pinned stage reconstructs the same fixed image. No external
image output, no ordinary-profile promotion, no hardware or deployment action.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import cross_eval as initial
import cross_historical as historical
import cross_current as current
import cross_policy as policy
import restore_env as restore
base=initial.base
def environment(root):
    root=root.resolve()
    record=base.legacy.strict_json(root/"environment.json")
    base.require(record["lock_sha256"]==restore.sha(restore.LOCK.read_bytes(),"sha256") and
                 record["verified_sources"]==len(restore.validate_lock(base.legacy.strict_json(restore.LOCK))["sources"]) and
                 record["verified_packages"]==3,"restored environment lock mismatch")
    toolchain=root/"toolchain/root/usr"
    base.require((toolchain/"bin/sdcc").is_file() and (toolchain/"bin/ucsim_51").is_file(),"missing restored toolchain")
    os.environ["PATH"]=str(toolchain/"bin")+os.pathsep+os.environ.get("PATH","")
    os.environ["SDCC_HOME"]=str(toolchain)
    return root/"deps"
def summarize(a,b,c):
    reports={"cross_window":a,"historical":b,"current":c}
    for r in reports.values():
        s=r["structural"]
        base.require(s["output_sha256"]==policy.JOINT and s["configuration_preserved"] is True and
                     len(s["crc_after"]["outer"])==10 and len(s["crc_after"]["inner"])==2 and
                     r["hardware_validated"] is False and r["release_approved"] is False and
                     r["image_exported"] is False,"stage identity/gates")
    base.require(a["startup_abi15"]["identical_results"] is True and a["c09b_abi15"]["identical_results"] is True and
                 b["joint_historical_gates_completed"] is True and b["abi9"]["identical_results"] is True and
                 b["abi14"]["identical_results"] is True and b["parking"]["registered_w1_exception"] is True and
                 c["foreground_abi15"]["identical_results"] is True and c["ucsim_w1"]["candidate_cases"]==768,
                 "missing stage evidence")
    return {"schema":1,"experiment":"W08_cross_complete","image_sha256":policy.JOINT,
            "stages":reports,"historical_gates_completed":True,
            "gates":{"G0":"partial","G1":"pass-offline","G2":"partial","G3":"not-run","G4":"not-run","G5":"not-run","G6":"blocked"},
            "blockers":["physical table units/freshness/port ownership","64 injected stale callback cases",
                        "global stack/IRQ and CODE-as-data reachability","actual USB/ATA handover and error completion",
                        "physical recovery and durability","standalone Native and hardware approval"],
            "hardware_validated":False,"release_approved":False,"image_exported":False}
def evaluate(raw,deps):
    deps=deps.resolve()
    roots={k:deps/v for k,v in (("abi15","emu-abi15"),("c09b","emu-c09b"),("w08","emu-w08"),
             ("w05","w05"),("w05core","emu-w05"),("ghidra","ghidra-w08"))}
    caller=roots["ghidra"]/"tools/ghidra-jms56x/native_w1_startup_replay.c"
    return summarize(initial.evaluate(raw,roots,caller),historical.evaluate(raw,deps),current.evaluate(raw,deps))
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path)
    p.add_argument("--environment-root",type=Path,required=True);a=p.parse_args(argv)
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),environment(a.environment_root)),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
