"""Read-only comparison of two explicitly selected existing test files.

A and B are user-selected labels, not physical bay attestation. No device I/O,
discovery, automatic writes, or controller commands.
"""
import argparse
import copy
import json
from pathlib import Path
import tempfile
import sys
from verify_test_file_integrity import fingerprint, validate, compare

SCHEMA = "classic-two-file-integrity-v1"
LABELS = ("A", "B")

def separate(paths):
    if paths["A"] == paths["B"]:
        return False
    try:
        return not paths["A"].samefile(paths["B"])
    except OSError:
        return None

def baseline_check(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "files"} or manifest["schema"] != SCHEMA:
        raise ValueError("invalid manifest")
    files = manifest["files"]
    if not isinstance(files, dict) or set(files) != set(LABELS):
        raise ValueError("require exactly A and B")
    for label in LABELS:
        validate(files[label])
    if files["A"]["sha256"] == files["B"]["sha256"]:
        raise ValueError("use distinct contents for the two test files")
    return files

def capture(paths):
    if separate(paths) is not True:
        raise ValueError("two distinct readable files required")
    result = {"schema": SCHEMA, "files": {p: fingerprint(paths[p]) for p in LABELS}}
    baseline_check(result)
    if separate(paths) is not True:
        raise ValueError("file association changed or unavailable")
    return result

def review(manifest, paths):
    expected = baseline_check(manifest)
    results = {label: compare(expected[label], paths[label]) for label in LABELS}
    separation = separate(paths)
    states = [r["state"] for r in results.values()]
    state = ("mismatch" if "mismatch" in states else
             "inconclusive" if separation is not True or "inconclusive" in states else "match")
    return {"state": state, "files": results, "distinct_file_identity": separation,
            "physical_bay_attested": False, "physical_durability_proven": False,
            "release_approved": False}

def selftest():
    checks = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
    with tempfile.TemporaryDirectory() as d:
        a, b = Path(d)/"a.bin", Path(d)/"b.bin"
        paths = {"A":a, "B":b}
        a.write_bytes(b"test A")
        b.write_bytes(b"test B")
        base = capture(paths)
        check("both_match", review(base, paths)["state"] == "match")
        check("no_path_in_manifest", str(a) not in json.dumps(base) and str(b) not in json.dumps(base))
        swapped = review(base, {"A":b,"B":a})
        check("swapped_contents", all(x["state"] == "mismatch" for x in swapped["files"].values()))
        a.write_bytes(b"test X")
        r = review(base, paths)
        check("A_corrupt_B_intact", r["state"]=="mismatch" and r["files"]["B"]["state"]=="match")
        a.unlink()
        r = review(base, paths)
        check("A_missing_B_intact", r["state"]=="inconclusive" and r["files"]["B"]["state"]=="match")
        b.write_bytes(b"test Y")
        r = review(base, paths)
        check("mismatch_over_unknown", r["state"]=="mismatch" and r["files"]["A"]["state"]=="inconclusive")
        a.write_bytes(b"test A")
        b.write_bytes(b"test B")
        check("same_path_not_success", review(base, {"A":a,"B":a})["state"]!="match")
        alias = Path(d)/"alias.bin"
        alias.hardlink_to(a)
        check("hardlink_not_distinct", separate({"A":a,"B":alias}) is False)
        for name, operation in (
            ("same_path_capture_rejected", lambda: capture({"A":a,"B":a})),
            ("hardlink_capture_rejected", lambda: capture({"A":a,"B":alias})),
            ("missing_label_rejected", lambda: baseline_check({"schema":SCHEMA,"files":{"A":base["files"]["A"]}})),
            ("identical_content_manifest_rejected", lambda: baseline_check({"schema":SCHEMA,"files":{"A":base["files"]["A"],"B":base["files"]["A"]}}))):
            try:
                operation()
            except ValueError:
                checks.append(name)
            else:
                raise AssertionError(name)
        r = review(base, paths)
        check("no_release_inference", not any(r[k] for k in ("physical_bay_attested","physical_durability_proven","release_approved")))
    return {"passed":len(checks),"checks":checks,"temporary_fixtures_only":True}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action",required=True)
    for name in ("capture","verify"):
        p = sub.add_parser(name)
        p.add_argument("--a",required=True,type=Path)
        p.add_argument("--b",required=True,type=Path)
        if name == "verify":
            p.add_argument("--baseline",required=True,type=Path)
    sub.add_parser("selftest")
    args = parser.parse_args()
    try:
        if args.action == "selftest":
            result = selftest()
        else:
            paths = {"A":args.a,"B":args.b}
            result = capture(paths) if args.action == "capture" else review(json.loads(args.baseline.read_text(encoding="utf-8-sig")), paths)
        print(json.dumps(result,indent=2,sort_keys=True))
        return {"match":0,"mismatch":1,"inconclusive":2}.get(result.get("state"),0)
    except (OSError,ValueError) as exc:
        print(json.dumps({"state":"inconclusive","reason":type(exc).__name__}))
        return 2

if __name__ == "__main__":
    sys.exit(main())
