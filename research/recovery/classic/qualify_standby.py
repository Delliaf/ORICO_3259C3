#!/usr/bin/env python3
"""Offline standalone and composed No Auto Standby qualification."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from qualify_identity import BASELINE, EXPECTED, HERE, W07, W08, require, sha, verify_sources

STANDBY = "03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
COMBINED = "59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47"
EXPECTED_TIMER = {"timer_cases":204800,"stock_scheduled":1664,"candidate_prevented":1664,
                  "stock_busy_deferrals":1664,"stock_below_threshold":3072,"tail_cases":64,
                  "route_cases":64,"instructions":1019072,"serial_stub_calls":11648}
EXPECTED_IDENTITY = {"native_cases":82944,"instructions":3195136,"stock_port_oracle_mismatches":14400,
                     "candidate_port_oracle_mismatches":0,"alternate_mode_cases":41472,
                     "candidate_reserved_passthrough_cases":6912}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a = p.parse_args()
    patches = a.builder_root.resolve()/"patches"
    core = a.emulator_root.resolve()/"emulator/core"
    verify_sources(patches,W08);verify_sources(core,W07)
    sys.path.insert(0,str(patches))
    import builder
    import builder_v2
    input_hash=sha(a.baseline.read_bytes())
    original=builder.load(a.baseline)
    require(sha(original)==BASELINE,"baseline")
    ref,_=builder_v2.build(original,builder.strict_json(patches/"original-reference.json"))
    require(ref==original,"reference")
    idm=builder.strict_json(HERE/"identity.json")
    sm=builder.strict_json(HERE/"no-auto-standby.json")
    cm=builder.strict_json(HERE/"classic-exp02.json")
    require(cm["edits"]==idm["edits"]+sm["edits"],"composition does not match modules")
    reports={}
    images={}
    for name,m,expected,count,offsets in [
        ("identity",idm,EXPECTED,36,{0x20ad,0x20b8}),
        ("standby",sm,STANDBY,38,{0x6a99,0x6a9a,0x6a9b}),
        ("combined",cm,COMBINED,42,{0x20ad,0x20b8,0x6a99,0x6a9a,0x6a9b})]:
        img,r=builder_v2.build(original,m)
        again,r2=builder_v2.build(original,m)
        require(img==again and r==r2,"repeat build")
        require(sha(img)==expected and len(img)==524288,"output hash")
        require(r["changed_bytes"]==count and r["configuration_preserved"] and r["outside_allowed_ranges_unchanged"],"diff")
        require(not r["hardware_validated"] and not r["release_approved"],"approval")
        require(len(r["crc_after"]["outer"])==10 and len(r["crc_after"]["inner"])==2,"checksums")
        diff={i for base in (0x10000,0x30000) for i in range(base,base+0xfff0) if img[i]!=original[i]}
        require(diff=={base+x for base in (0x10000,0x30000) for x in offsets},"code diff")
        for base in (0x10000,0x30000):
            for start,end in ((0x6a76,0x6a99),(0x6a9c,0x6b44),(0xd375,0xd3a1),(0xd0a7,0xd0c0),(0x3dca,0x3f1b)):
                require(img[base+start:base+end]==original[base+start:base+end],"protected path changed")
        reports[name]={"sha256":expected,"changed_bytes":count,"code_bytes":len(diff),"outer_crc":10,"inner_checksum":2}
        images[name]=img
    _,decoded=builder_v2.verify(original)
    mutations=[]
    m=copy.deepcopy(cm);m["edits"][-1]["expected"]="000000";mutations.append(m)
    m=copy.deepcopy(cm);m["edits"].append(sm["edits"][0]);mutations.append(m)
    m=copy.deepcopy(cm);m["edits"][-1]["bank"]=1;mutations.append(m)
    m=copy.deepcopy(cm);m["status"]="approved";mutations.append(m)
    for m in mutations:
        try:builder_v2.validate_manifest(m,decoded,original)
        except ValueError:continue
        raise AssertionError("invalid manifest accepted")
    with tempfile.TemporaryDirectory(prefix="orico-w05-standby-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";old.write_bytes(original)
        exes={}
        for name in ("identity","standby"):
            exe=tmp/("test_"+name);exes[name]=exe
            subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                str(core/"cpu.c"),str(HERE/("test_"+name+"_native.c")),"-o",str(exe)],check=True)
        for name in ("standby","combined"):
            new=tmp/(name+".bin");new.write_bytes(images[name])
            result=json.loads(subprocess.check_output([str(exes["standby"]),str(old),str(new)],text=True))
            require(result==EXPECTED_TIMER,"standby matrix")
            reports[name]["native_standby"]=result
            if name=="combined":
                result=json.loads(subprocess.check_output([str(exes["identity"]),str(old),str(new)],text=True))
                require(result==EXPECTED_IDENTITY,"identity composition")
                reports[name]["native_identity"]=result
    require(sha(a.baseline.read_bytes())==input_hash,"source changed")
    print(json.dumps({"baseline_sha256":BASELINE,"profiles":reports,"negative_manifest_cases":len(mutations),
        "repeat_builds_identical":True,"reference_identical":True,"source_unchanged":True,
        "hardware_validated":False,"release_approved":False},sort_keys=True,indent=2))
if __name__=="__main__":
    main()
