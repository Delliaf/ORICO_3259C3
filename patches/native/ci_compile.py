#!/usr/bin/env python3
"""Compile registered W08 modules without SPI input; verify a transfer bundle offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
PIN = "31bbf4a7bef5fabf02982e8b9f9a73f63079d542"
SOURCES = {
    "patches/builder.py": "59f5ece201417b64e4ed181304eb1e9fff249def",
    "patches/builder_v2.py": "abb340ea567dbd5ed0c45f7fca2dd67ed900d729",
    "patches/window1_codec.py": "b5acec43035105cb99af4f02c80df14c85ee09f3",
    "patches/native/build.py": "a00d82b08bd1b31babd7e2a061f993e9be54ca01",
    "patches/native/event_scan.py": "5ee3e1c101ced9d2743c97ecc3c5c322f4ef51ea",
    "patches/native/carry_zero.py": "603698dda2374be0e99aa2490d7e2230b090b6a7",
    "patches/native/status_dispatch.c": "334863b8cfe5166730a2ab4503c603fd713e606d",
    "patches/native/event_scan.c": "47efeb2f0a86fb71e67a7564328e4a41ad8fc1f8",
    "patches/native/carry_zero.c": "f495e6943f25fdcbad1c2749ce3f4989512edea6",
    "patches/native/w1_init.c": "8594f6280e09bb22994bef306efa99afc5ebe4f5",
    "patches/experiments/w1_eval.py": "5d820c25c9567b90c62d202c91932cee1b4d88dc",
    "patches/experiments/abi15_gate.py": "9cf18f202ffd88d972cca548cb856ac6259dd874",
    "patches/experiments/dependency-lock.json": "a1d34ecbe61f25ecf9b398ad45ab9145906281d3",
}
PACKAGES = {
    "sdcc_4.5.0+dfsg-1_amd64.deb": "81dfc9e3d469b11c3465a6ebae7034679b845f4a7de4435afb3a2e974abc1ff3",
    "sdcc-libraries_4.5.0+dfsg-1_all.deb": "3693c67f573663d400d95a2bad8d41ba1047decb608f4ee61d9d2e2fa96046a7",
}
# name, window, bank list, start, reserved size, linked size, expected compiled SHA256
MODULES = (
    ("status_dispatch", "W2", (0, 1), 0xa178, 85, 85, "23395c8c7a8633547f31b3a0720baf6e44bfa5946a60e2869f456d1f2a414c9e"),
    ("event_scan", "W2", (0, 1), 0xc685, 39, 39, "e11917639948f6b46db153236df981bc2e357ae1ce7567ef00d00f7d74b0bf3b"),
    ("carry_zero_ca3c", "W2", (0, 1), 0xca3c, 34, 31, "0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b"),
    ("carry_zero_caa2", "W2", (0, 1), 0xcaa2, 34, 31, "0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b"),
    ("startup_acd0", "W1", (0,), 0xacd0, 11, 11, "bb132bde30a7627d71d302ad494537b546e6af879e291f876088125762dafdd7"),
    ("startup_a999", "W1", (0,), 0xa999, 23, 23, "2f1a53554f307686c92e0a2a2682282bcd39dae7588b0a4f214355de26914f3f"),
    ("startup_a5d4", "W1", (0,), 0xa5d4, 35, 35, "24d92d858fe6c748e93500ba44ae916a72a1d583202c7c1195ce8e087bb92c3f"),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def verify_sources(root=ROOT):
    for name, digest in SOURCES.items():
        path = root / name
        require(path.resolve().is_relative_to(root.resolve()) and blob(path.read_bytes()) == digest,
                "source pin mismatch: " + name)


def metadata():
    return {"schema": 1, "kind": "w08-compiled-modules-only", "source_commit": PIN,
            "source_blobs": SOURCES, "package_sha256": PACKAGES,
            "compiler": "SDCC 4.5.0 #15242", "script_blob": blob(Path(__file__).read_bytes()),
            "original_input_used": False, "packed_image_qualification": "not-run",
            "release_approved": False, "hardware_validated": False}


def module_row(spec, code):
    name, window, banks, start, reserved, linked, digest = spec
    require(len(code) == reserved and sha(code) == digest, "compiled bytes mismatch: " + name)
    return {"name": name, "window": window, "banks": list(banks), "start": start,
            "reserved_size": reserved, "linked_size": linked, "sha256": digest,
            "profile": "report-only" if window == "W1" else "registered-hybrid-experimental",
            "compile_flags": ["-mmcs51", "--model-small", "--std-c11", "--opt-code-size"] +
                (["-DINIT=" + str(("startup_acd0", "startup_a999", "startup_a5d4").index(name))] if window == "W1" else []),
            "link_flags": ["-mmcs51", "--model-small", "--code-loc", hex(start),
                           "--code-size", hex(reserved), "--iram-size", "0x100"],
            "code_hex": code.hex()}


def verify_bundle(bundle):
    """Return exact pinned reconstructed bytes, NOT a CI attestation or packing approval."""
    require(type(bundle) is dict and set(bundle) == set(metadata()) | {"modules"}, "bundle schema")
    require(all(type(bundle[k]) is type(v) and bundle[k] == v for k, v in metadata().items()), "bundle metadata")
    rows = bundle["modules"]
    require(type(rows) is list and len(rows) == len(MODULES), "module count")
    result = {}
    for spec, row in zip(MODULES, rows):
        require(type(row) is dict and type(row.get("code_hex")) is str and
                re.fullmatch(r"[0-9a-f]{%d}" % (2 * spec[4]), row["code_hex"]) is not None, "module encoding")
        code = bytes.fromhex(row["code_hex"])
        expected = module_row(spec, code)
        require(set(row) == set(expected) and all(type(row[k]) is type(v) and row[k] == v for k, v in expected.items())
                and all(type(b) is int for b in row["banks"]), "module metadata")
        result[spec[0]] = code
    return result


def read_bundle(path):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    with path.open("rb") as f:
        data = f.read(65537)
    require(len(data) <= 65536, "bundle too large")
    return json.loads(data, object_pairs_hook=unique)


def restore_toolchain(work, cache):
    require(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"), "Linux amd64 required")
    dest = work / "usr-root"
    dest.mkdir()
    for name, digest in PACKAGES.items():
        if cache is None:
            url = "https://deb.debian.org/debian/pool/main/s/sdcc/" + name
            with urllib.request.urlopen(url, timeout=60) as f:
                data = f.read(64 * 1024 * 1024 + 1)
        else:
            data = (cache / name).read_bytes()
        require(len(data) <= 64 * 1024 * 1024 and sha(data) == digest, "package hash mismatch: " + name)
        package = work / name
        package.write_bytes(data)
        subprocess.run(["dpkg-deb", "-x", str(package), str(dest)], check=True, timeout=90)
    return dest / "usr"


def compile_bundle(work):
    # Imports are from the verified source-only checkout. No baseline is accepted.
    sys.path[:0] = [str(ROOT / "patches/native"), str(ROOT / "patches/experiments")]
    import build as status
    import event_scan as scan
    import carry_zero as carry
    import w1_eval as w1
    functions = [status.compile_status, scan.compile_scan,
                 lambda p: carry.compile_carry(p, 0xca3c), lambda p: carry.compile_carry(p, 0xcaa2)]
    functions.extend(lambda p, i=i: w1.compile_once(p, i) for i in range(3))
    rows = []
    for spec, compiler in zip(MODULES, functions):
        first = work / (spec[0] + "-first")
        second = work / (spec[0] + "-second")
        first.mkdir(); second.mkdir()
        code, report = compiler(first)
        require(compiler(second) == (code, report), "non-reproducible compilation: " + spec[0])
        require(report["sha256"] == spec[-1] and "4.5.0 #15242" in report["compiler"], "compiler report mismatch")
        rows.append(module_row(spec, code))
    bundle = {**metadata(), "modules": rows}
    verify_bundle(bundle)
    return bundle


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    build = sub.add_parser("build")
    source = build.add_mutually_exclusive_group(required=True)
    source.add_argument("--package-cache", type=Path, help="directory containing two pinned Debian packages")
    source.add_argument("--download-packages", action="store_true")
    build.add_argument("--output", type=Path, help="optional new module-only JSON file outside checkout")
    verify = sub.add_parser("verify")
    verify.add_argument("bundle", type=Path)
    a = p.parse_args(argv)
    try:
        verify_sources()
        if a.mode == "verify":
            bundle = read_bundle(a.bundle)
            verify_bundle(bundle)
        else:
            require(sys.flags.isolated and sys.flags.dont_write_bytecode, "invoke build with python3 -I -B")
            require(a.output is None or (not a.output.resolve().is_relative_to(ROOT) and not a.output.exists()),
                    "output must be a new file outside source tree")
            with tempfile.TemporaryDirectory(prefix="w08-compile-only-") as temp:
                work = Path(temp)
                original_path = os.environ.get("PATH", os.defpath)
                os.environ.clear()
                os.environ.update(PATH=original_path, HOME=temp, TMPDIR=temp, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
                toolchain = restore_toolchain(work, a.package_cache)
                os.environ.update(PATH=str(toolchain / "bin") + os.pathsep + original_path, SDCC_HOME=str(toolchain))
                require(Path(shutil.which("sdcc") or "").resolve().is_relative_to(toolchain.resolve()), "unpinned compiler path")
                bundle = compile_bundle(work)
            if a.output is not None:
                # Exclusive creation; clean up only a file this invocation created.
                f = a.output.open("x", encoding="utf-8")
                try:
                    with f:
                        json.dump(bundle, f, sort_keys=True, indent=2); f.write("\n")
                    verify_bundle(read_bundle(a.output))
                except BaseException:
                    a.output.unlink()
                    raise
        print(json.dumps({"mode": a.mode, "module_count": len(bundle["modules"]),
                          "module_sha256": {r["name"]: r["sha256"] for r in bundle["modules"]},
                          "source_commit": PIN, "original_input_used": False,
                          "packed_image_qualification": "not-run", "release_approved": False,
                          "hardware_validated": False}, sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
