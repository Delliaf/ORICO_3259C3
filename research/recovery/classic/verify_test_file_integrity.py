"""Read-only integrity check of an explicitly selected existing test file.

Capture a baseline before an approved isolated experiment, save the JSON outside
the tested disk, then compare the same file afterward. This does not establish
physical durability, flush semantics, or approval of a firmware release.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

SCHEMA = "classic-file-integrity-v1"
CHUNK = 1024 * 1024

def fingerprint(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("symbolic links are not supported")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("select an existing regular file")
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        first = os.fstat(stream.fileno())
        if not stat.S_ISREG(first.st_mode):
            raise ValueError("not a regular file")
        while True:
            data = stream.read(CHUNK)
            if not data:
                break
            count += len(data)
            digest.update(data)
        last = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if count != first.st_size or any(getattr(first, k) != getattr(last, k) for k in fields):
        raise ValueError("file changed while reading; evidence is inconclusive")
    return {"schema": SCHEMA, "bytes": count, "sha256": digest.hexdigest()}

def validate(baseline):
    if (not isinstance(baseline, dict) or set(baseline) != {"schema", "bytes", "sha256"}
        or baseline["schema"] != SCHEMA or type(baseline["bytes"]) is not int
        or baseline["bytes"] < 0 or not isinstance(baseline["sha256"], str)
        or re.fullmatch(r"[a-f0-9]{64}", baseline["sha256"]) is None):
        raise ValueError("invalid baseline")
    return baseline

def compare(baseline, path):
    baseline = validate(baseline)
    try:
        actual = fingerprint(path)
    except (OSError, ValueError) as exc:
        return {"state": "inconclusive", "reason": type(exc).__name__,
                "physical_durability_proven": False, "release_approved": False}
    return {"state": "match" if actual == baseline else "mismatch",
            "expected": baseline, "actual": actual,
            "physical_durability_proven": False, "release_approved": False}

def selftest():
    cases = []
    def check(name, value):
        if not value:
            raise AssertionError(name)
        cases.append(name)
    # Writes below are confined to newly created temporary fixtures.
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "fixture.bin"
        data = bytes(range(256)) * 8193
        p.write_bytes(data)
        base = fingerprint(p)
        check("streamed_hash", base["sha256"] == hashlib.sha256(data).hexdigest())
        check("streamed_size", base["bytes"] == len(data))
        check("identical", compare(base, p)["state"] == "match")
        p.write_bytes(data[:CHUNK] + b"\xff" + data[CHUNK+1:])
        check("same_size_corruption", compare(base, p)["state"] == "mismatch")
        p.write_bytes(data[:-1])
        check("truncation", compare(base, p)["state"] == "mismatch")
        p.write_bytes(data + b"x")
        check("extension", compare(base, p)["state"] == "mismatch")
        p.unlink()
        check("missing", compare(base, p)["state"] == "inconclusive")
        check("directory", compare(base, Path(d))["state"] == "inconclusive")
        p.write_bytes(b"")
        check("empty", fingerprint(p)["sha256"] == hashlib.sha256(b"").hexdigest())
        for name, changes in (("bad_hash", {"sha256":"x"*64}),
                              ("bool_size", {"bytes":True}),
                              ("unknown_schema", {"schema":"other"})):
            try:
                compare({**base, **changes}, p)
            except ValueError:
                cases.append(name)
            else:
                raise AssertionError(name)
        p.write_bytes(data)
        r = compare(base, p)
        check("no_release_inference", not r["physical_durability_proven"] and not r["release_approved"])
    return {"passed": len(cases), "checks": cases, "fixture_only": True}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    capture = sub.add_parser("capture")
    capture.add_argument("file", type=Path)
    verify = sub.add_parser("verify")
    verify.add_argument("baseline", type=Path)
    verify.add_argument("file", type=Path)
    sub.add_parser("selftest")
    args = parser.parse_args()
    try:
        if args.action == "selftest":
            result = selftest()
        elif args.action == "capture":
            result = fingerprint(args.file)
        else:
            result = compare(json.loads(args.baseline.read_text(encoding="utf-8-sig")), args.file)
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"match":0, "mismatch":1, "inconclusive":2}.get(result.get("state"), 0)
    except (OSError, ValueError) as exc:
        print(json.dumps({"state":"inconclusive","reason":type(exc).__name__}))
        return 2

if __name__ == "__main__":
    sys.exit(main())
