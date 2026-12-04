#!/usr/bin/env python3
"""Classic structural build with mandatory bounded W03/W04 regression, offline only."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import build as base
import durability
import trim_guard

def build(raw,manifest,emulator_root):
    base.require(type(manifest) is dict and manifest.get("mode")=="nas-classic","classic manifest required")
    image,report=base.packer.build(raw,manifest)
    return image,{**report,"w04_regression":durability.gate(raw,image,emulator_root),
                  "w03_regression":trim_guard.gate(raw,image,emulator_root)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("manifest",type=Path)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--experimental-output-dir",type=Path)
    a=p.parse_args()
    try:
        if a.experimental_output_dir is not None:
            dest=a.experimental_output_dir.resolve()
            base.require(not dest.is_relative_to(base.HERE.parent.parent),"output must be outside source tree")
            base.require(not dest.exists(),"output directory already exists")
        image,report=build(base.legacy.load(a.baseline),base.legacy.strict_json(a.manifest),a.emulator_root)
        if a.experimental_output_dir is not None:
            dest.mkdir(mode=0o700,exist_ok=False)
            path=dest/"EXPERIMENTAL_NOT_APPROVED.bin"
            with path.open("xb") as f:f.write(image)
            base.require(base.legacy.sha(path.read_bytes())==report["output_sha256"],"output readback")
            with (dest/"report.json").open("x",encoding="utf-8") as f:
                json.dump(report,f,indent=2,sort_keys=True)
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
