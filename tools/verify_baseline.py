#!/usr/bin/env python3
"""Verify a local baseline against the checked-in manifest; never write to it."""
import argparse
import hashlib
import json
from pathlib import Path
from audit import load

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    manifest = json.loads((Path(__file__).resolve().parents[1] / "firmware/baseline.json").read_text(encoding="utf-8"))
    data = load(args.input)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != manifest["size_bytes"] or digest != manifest["sha256"]:
        raise SystemExit("FAIL: wrong baseline size or hash")
    print(f"PASS: baseline {len(data)} bytes SHA-256 {digest}")

if __name__ == "__main__":
    main()
