#!/usr/bin/env python3
"""Unified research-only ORICO builder. No hardware commands."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import builder
import qualification_guard as guard

# Preserve the legacy CLI while exposing owner-local packing and CI-safe stages.
REGISTERED=("profiles","doctor","check-input","pack","verify-image","qualify-registered","verify-environment","verify-historical-sources","selftest")

def main():
    if len(sys.argv)>1:
        command=sys.argv[1]
        if command == "verify-source-build":
            return subprocess.run([sys.executable,"-B",str(HERE/"source_artifacts.py"),*sys.argv[2:]]).returncode
        if command == "probe-native-link":
            return subprocess.run([sys.executable,"-B",str(HERE/"native_inputs.py"),
                                   "--probe-link",*sys.argv[2:]]).returncode
        if command == "inspect-native-inputs":
            return subprocess.run([sys.executable,"-B",str(HERE/"native_inputs.py"),*sys.argv[2:]]).returncode
        if command == "compile-native-inputs":
            return subprocess.run([sys.executable,"-B",str(HERE/"native/w01_object_build.py"),*sys.argv[2:]]).returncode
        if command == "build-source":
            return subprocess.run([sys.executable,"-B",str(HERE/"source_pipeline.py"),*sys.argv[2:]]).returncode
        if command in ("prepare-manifests","batch-preflight"):
            return subprocess.run([sys.executable,"-B",str(HERE/"batch_inputs.py"),*sys.argv[1:]]).returncode
        if command in ("pack-all","verify-batch","inspect-batch"):
            return subprocess.run([sys.executable,"-B",str(HERE/"batch_build.py"),*sys.argv[1:]]).returncode
        if command in REGISTERED:
            return subprocess.run([sys.executable,"-B",str(HERE/"registered_build.py"),*sys.argv[1:]]).returncode
        if command=="compile-modules":
            return subprocess.run([sys.executable,"-I","-B",str(HERE/"native/ci_compile.py"),*sys.argv[2:]]).returncode
        if command=="cache-transport":
            return subprocess.run([sys.executable,"-B",str(HERE/"cache_transport.py"),*sys.argv[2:]]).returncode
        if command=="prepare-cache":
            return subprocess.run([sys.executable,"-B",str(HERE/"prepare_cache.py"),*sys.argv[2:]]).returncode
        if command=="restore-environment":
            return subprocess.run([sys.executable,"-B",str(HERE/"experiments/restore_env.py"),*sys.argv[2:]]).returncode
    p=argparse.ArgumentParser(description=__doc__,epilog="Registered commands: build-source, verify-source-build, compile-native-inputs, inspect-native-inputs, probe-native-link, profiles, doctor, check-input, pack, pack-all, verify-batch, inspect-batch, prepare-manifests, batch-preflight, verify-image, qualify-registered, compile-modules, prepare-cache, cache-transport, restore-environment, verify-environment, verify-historical-sources, selftest. Run COMMAND --help for details.")
    p.add_argument("mode",choices=("original-reference","nas-classic","nas-hybrid","nas-native","evaluate-f01","evaluate-exp02"))
    p.add_argument("baseline",type=Path)
    p.add_argument("--manifest",type=Path)
    p.add_argument("--emulator-root",type=Path)
    p.add_argument("--session-emulator-root",type=Path)
    p.add_argument("--recovery-root",type=Path)
    p.add_argument("--recovery-emulator-root",type=Path)
    p.add_argument("--experimental-f03",action="store_true")
    p.add_argument("--experimental-f03-end",action="store_true")
    p.add_argument("--experimental-f03-capacity",action="store_true")
    p.add_argument("--module",action="append",help="repeat to select registered Native modules")
    p.add_argument("--experimental-output-dir",type=Path)
    a=p.parse_args()
    try: guard.owner_local()
    except ValueError as exc: p.error(str(exc))
    if a.experimental_output_dir is not None:
        try: guard.require_export(a.mode)
        except ValueError as exc: p.error(str(exc))
    args=[sys.executable]
    if (a.experimental_f03 or a.experimental_f03_end or a.experimental_f03_capacity) and a.mode!="evaluate-exp02":
        p.error("--experimental-f03 is report-only in evaluate-exp02")
    if a.mode!="evaluate-exp02" and (a.recovery_root or a.recovery_emulator_root or a.session_emulator_root):
        p.error("recovery roots are for evaluate-exp02 only")
    if a.mode=="evaluate-exp02":
        if a.experimental_f03_capacity and (a.experimental_f03_end or not a.session_emulator_root):
            p.error("EXP05 requires session root and excludes EXP04")
        if a.manifest or a.experimental_output_dir or not (a.emulator_root and a.recovery_root and a.recovery_emulator_root):
            p.error("evaluate-exp02 is report-only; all three dependency roots required")
        args += [str(HERE/"experiments/exp02.py"),str(a.baseline),"--emulator-root",str(a.emulator_root),"--recovery-root",str(a.recovery_root),"--recovery-emulator-root",str(a.recovery_emulator_root)]
        if a.experimental_f03:
            args += ["--experimental-f03"]
        if a.experimental_f03_end:
            args += ["--experimental-f03-end"]
        if a.experimental_f03_capacity:
            args += ["--experimental-f03-capacity"]
        if a.session_emulator_root:
            args += ["--session-emulator-root",str(a.session_emulator_root)]
        for name in a.module or []:
            args += ["--module",name]
    elif a.mode=="evaluate-f01":
        if a.manifest or a.experimental_output_dir or not a.emulator_root:
            p.error("evaluate-f01 is report-only; --emulator-root required")
        args += [str(HERE/"experiments/identity.py"),str(a.baseline),"--emulator-root",str(a.emulator_root)]
        for name in a.module or []:
            args += ["--module",name]
    elif a.mode=="nas-native":
        p.error("standalone Native is blocked; use nas-hybrid for original code plus C/ASM modules")
    elif a.mode=="nas-hybrid":
        if a.manifest or not a.emulator_root:
            p.error("hybrid accepts only registered modules; --emulator-root required")
        args += [str(HERE/"native/multi.py"),str(a.baseline),"--emulator-root",str(a.emulator_root)]
        for name in a.module or []:
            args += ["--module",name]
    else:
        if a.module or (a.emulator_root and a.mode!="nas-classic"):
            p.error("--module is for hybrid/evaluate-f01; --emulator-root also accepts classic")
        manifest=a.manifest or HERE/"original-reference.json"
        if a.mode=="nas-classic" and not a.manifest:
            p.error("classic requires explicit --manifest")
        try:
            if builder.strict_json(manifest).get("mode")!=a.mode:
                p.error("manifest mode mismatch")
        except (OSError,ValueError,TypeError,AttributeError) as e:
            p.error(str(e))
        if a.emulator_root:
            args += [str(HERE/"native/checked_classic.py"),str(a.baseline),str(manifest),"--emulator-root",str(a.emulator_root)]
        else:
            args += [str(HERE/"builder_v2.py"),str(a.baseline),str(manifest)]
    if a.experimental_output_dir is not None:
        dest=a.experimental_output_dir.resolve()
        if dest.is_relative_to(HERE.parent) or dest.exists():
            p.error("output must be a new directory outside the source tree")
        args += ["--experimental-output-dir",str(dest)]
    return subprocess.run(args).returncode

if __name__=="__main__":
    sys.exit(main())
