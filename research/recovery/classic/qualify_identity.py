#!/usr/bin/env python3
"""Qualify EXP01 from verified original and pinned W08/W07 code; offline only."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
EXPECTED = "e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9"
W08 = {
    "builder.py": "59f5ece201417b64e4ed181304eb1e9fff249def",
    "builder_v2.py": "abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
    "window1_codec.py": "b5acec43035105cb99af4f02c80df14c85ee09f3",
    "original-reference.json": "5a6d056b47dd1ba282445d3a9b708ce95e6db121",
}
W07 = {
    "cpu.c": "a25aa914142c4da71fb78d648089355cdfa74a55",
    "cpu.h": "87929a58e9bbd87c2827284aa2f7998097512e91",
    "w1_cpu.h": "6531553378c6b952ba20e4a86b016140fcd49eb8",
}
HERE = Path(__file__).resolve().parent

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def verify_sources(root, files):
    for name, digest in files.items():
        data = (root / name).read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(blob == digest, f"source mismatch: {name}")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path)
    p.add_argument("--builder-root", type=Path, required=True, help="Pinned W08 checkout root")
    p.add_argument("--emulator-root", type=Path, required=True, help="Pinned W07 checkout root")
    p.add_argument("--cc", default="gcc")
    args = p.parse_args()
    patches = args.builder_root.resolve() / "patches"
    core = args.emulator_root.resolve() / "emulator/core"
    verify_sources(patches, W08)
    verify_sources(core, W07)
    sys.path.insert(0, str(patches))
    import builder
    import builder_v2
    source_hash = sha(args.baseline.read_bytes())
    original = builder.load(args.baseline)
    require(sha(original) == BASELINE, "wrong original")
    manifest = builder.strict_json(HERE / "identity.json")
    data, report = builder_v2.build(original, manifest)
    again, second = builder_v2.build(original, manifest)
    require(data == again and report == second, "nondeterministic build")
    ref, _ = builder_v2.build(original, builder.strict_json(patches / "original-reference.json"))
    require(ref == original, "reference mismatch")
    require(sha(data) == EXPECTED and len(data) == 524288, "unexpected output")
    require(report["changed_bytes"] == 36 and report["configuration_preserved"], "unexpected diff")
    require(report["outside_allowed_ranges_unchanged"] and not report["release_approved"], "unsafe report")
    require(len(report["crc_after"]["outer"]) == 10 and len(report["crc_after"]["inner"]) == 2, "integrity fields")
    code_diff = {i for base in (0x10000, 0x30000) for i in range(base, base+0xfff0) if original[i] != data[i]}
    require(code_diff == {0x120ad, 0x120b8, 0x320ad, 0x320b8}, "unexpected W2 changes")
    # These four instructions remain untouched, including the actual UNMAP capability gate.
    for base in (0x10000, 0x30000):
        for addr in (0x2066, 0x20a3, 0x2117, 0x496e):
            require(data[base+addr:base+addr+2] == original[base+addr:base+addr+2] == bytes.fromhex("2540"), "TRIM consumer changed")
    _, decoded = builder_v2.verify(original)
    mutations = []
    m = copy.deepcopy(manifest); m["edits"][0]["expected"] = "0000"; mutations.append(m)
    m = copy.deepcopy(manifest); m["baseline_sha256"] = "0"*64; mutations.append(m)
    m = copy.deepcopy(manifest); m["edits"].append(m["edits"][0]); mutations.append(m)
    m = copy.deepcopy(manifest); m["edits"][0]["bank"] = 0; mutations.append(m)
    m = copy.deepcopy(manifest); m["mode"] = "original-reference"; mutations.append(m)
    m = copy.deepcopy(manifest); m["status"] = "approved"; mutations.append(m)
    for m in mutations:
        try:
            builder_v2.validate_manifest(m, decoded, original)
        except ValueError:
            continue
        raise AssertionError("invalid manifest accepted")
    with tempfile.TemporaryDirectory(prefix="orico-w05-") as tmp:
        tmp = Path(tmp)
        old, new, exe = tmp/"original.bin", tmp/"candidate.bin", tmp/"test_identity"
        old.write_bytes(original); new.write_bytes(data)
        subprocess.run([args.cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic", "-I", str(core),
                        str(core/"cpu.c"), str(HERE/"test_identity_native.c"), "-o", str(exe)], check=True)
        native = json.loads(subprocess.check_output([str(exe), str(old), str(new)], text=True))
        w1 = tmp/"decoded-w1b0.bin"
        w1.write_bytes(decoded[0])
        sleep_exe = tmp/"test_sleep"
        subprocess.run([args.cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic", "-I", str(core),
                        str(core/"cpu.c"), str(HERE/"test_sleep_dispatch.c"), "-o", str(sleep_exe)], check=True)
        sleep = json.loads(subprocess.check_output([str(sleep_exe), str(w1)], text=True))
        require(sleep["switch_cases"] == 1024 and sleep["sleep_target"] == "0x128A", "sleep switch mismatch")
    require(native["native_cases"] == 82944 and native["candidate_port_oracle_mismatches"] == 0, "native matrix mismatch")
    require(source_hash == sha(args.baseline.read_bytes()), "original source changed")
    print(json.dumps({"baseline_sha256": BASELINE, "output_sha256": EXPECTED,
        "changed_bytes": 36, "changed_code_bytes": 4, "outer_crc": 10, "inner_checksum": 2,
        "negative_manifest_cases": len(mutations), "unchanged_trim_consumers": 8,
        "deterministic": True, "reference_identical": True, "source_unchanged": True,
        "hardware_validated": False, "release_approved": False, "original_sleep_dispatch": sleep, **native}, sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
