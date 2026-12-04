#!/usr/bin/env python3
"""Read-only integrity and coverage check of saved classified exports.

No decompilation, no execution, no address-level output. Historical pins
authenticate the saved plans, logs and tabular exports; a new deterministic
C inventory digest is a future comparison baseline, not a historical proof.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path

VIEWS = ("w1b0", "w1b1", "w2")
PIN_FILES = {
    "plan.tsv": "plan_sha256",
    "raw-edges.tsv": "raw_cfg_sha256",
    "export/raw-edges.tsv": "raw_cfg_sha256",
    "export/pcode.tsv": "pcode_sha256",
    "export/functions.tsv": "manifest_sha256",
    "ghidra.log": "ghidra_log_sha256",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_file(root, name):
    path = root
    for part in Path(name).parts:
        require(part not in ("..", ".", "/"), "invalid relative path")
        path = path / part
        require(not path.is_symlink(), "symlink refused")
    require(path.is_file(), "missing regular file: " + name)
    return path.read_bytes()


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def audit_view(root, view, expected, expected_c_digest=None):
    require(not root.is_symlink() and root.is_dir(), "invalid view root")
    saved = {}
    for name, pin in PIN_FILES.items():
        saved[name] = read_file(root, name)
        require(digest(saved[name]) == expected[pin], "historical digest mismatch: " + name)
    plan = saved["plan.tsv"].decode().splitlines()
    header = plan[0].split("\t")
    require(len(header) == 5 and header[:2] == ["H", view], "plan header")
    code = read_file(root, "code.bin")
    require(len(code) == int(header[2]) and digest(code) == header[3], "CODE identity")
    starts, bodies = {}, {}
    previous_end = 0
    for line in plan[1:]:
        f = line.split("\t")
        if f[0] == "I":
            require(len(f) == 4, "instruction row")
            pc, size = int(f[1]), int(f[2])
            require(previous_end <= pc < len(code) and 1 <= size <= 3 and pc + size <= len(code), "instruction extent")
            starts[pc] = tuple(f)
            previous_end = pc + size
        elif f[0] == "F":
            require(len(f) == 3, "function row")
            entry, members = int(f[1]), list(map(int, f[2].split(",")))
            require(entry not in bodies and entry in members and len(members) == len(set(members)), "function membership")
            bodies[entry] = set(members)
        else:
            raise ValueError("unexpected plan row")
    require(all(body <= starts.keys() for body in bodies.values()), "unclassified function member")
    require(len(starts) == expected["classified_instructions"], "instruction inventory")
    pc_rows = [tuple(row.split("\t")) for row in saved["export/pcode.tsv"].decode().splitlines() if row.startswith("I\t")]
    require(Counter(pc_rows) == Counter(starts.values()), "P-code inventory mismatch")
    refused = parse_json(read_file(root, "refused.json"))
    require(isinstance(refused, dict) and all(isinstance(v, str) for v in refused.values()), "refusal format")
    refused_entries = [int(x, 16) for x in refused]
    require(len(refused_entries) == len(set(refused_entries)) and not (set(refused_entries) & bodies.keys()), "refusal partition")
    require(dict(Counter(refused.values())) == expected["refused_entries"], "refusal reason totals")
    require(len(bodies) == expected["c_candidates"] and len(bodies) + len(refused_entries) == expected["candidate_entries"], "candidate partition count")
    manifest = csv.DictReader(saved["export/functions.tsv"].decode().splitlines(), delimiter="\t")
    require(manifest.fieldnames == ["entry", "instructions", "status", "c_chars", "diagnostic"], "manifest header")
    seen, names, tree = set(), set(), []
    c_bytes = 0
    for row in manifest:
        require(None not in row and None not in row.values(), "manifest row")
        entry = int(row["entry"])
        require(entry in bodies and entry not in seen and int(row["instructions"]) == len(bodies[entry]), "manifest membership")
        seen.add(entry)
        require(row["status"] in ("completed", "failed"), "manifest status")
        if row["status"] == "failed":
            require(row["c_chars"] == "0", "failed entry has C length")
            continue
        name = f"{entry:04X}.c"
        data = read_file(root, "export/c/" + name)
        text = data.decode()
        require(text.strip() and len(text.encode("utf-16-le")) // 2 == int(row["c_chars"]), "C length")
        names.add(name)
        c_bytes += len(data)
        tree.append((name, digest(data)))
    require(seen == bodies.keys(), "missing manifest entry")
    require(names == {p.name for p in (root / "export/c").iterdir()}, "C directory inventory")
    require(len(names) == expected["c_completed"] and len(seen)-len(names) == expected["c_failed"] and c_bytes == expected["c_bytes"], "C summary")
    union = set().union(*bodies.values())
    require(len(union) == expected["c_candidate_unique_instructions"], "candidate union")
    require(sum(map(len, bodies.values())) == expected["c_candidate_memberships"], "candidate memberships")
    tree_digest = digest(json.dumps(sorted(tree), separators=(",", ":")).encode())
    if expected_c_digest is not None:
        require(tree_digest == expected_c_digest, "C inventory digest")
    return {
        "historical_file_digest_checks": len(PIN_FILES),
        "classified_instructions": len(starts),
        "ordinary_candidates": len(bodies),
        "refused_candidates": len(refused_entries),
        "ordinary_unique_instructions": len(union),
        "outside_ordinary_regions": len(starts)-len(union),
        "c_files": len(names), "c_bytes": c_bytes,
        "c_inventory_digest_v1": tree_digest,
        "c_inventory_comparison": "matched" if expected_c_digest else "new_baseline",
        "refusal_reasons": dict(sorted(Counter(refused.values()).items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_plan_root", type=Path)
    parser.add_argument("--compare", type=Path, help="previous aggregate generated by this tool")
    args = parser.parse_args()
    require(os.environ.get("GITHUB_ACTIONS", "").lower() != "true", "private inputs forbidden in Actions")
    pin_path = Path(__file__).with_name("original-decompile-results.json")
    pins = parse_json(pin_path.read_bytes())["views"]
    comparison = parse_json(args.compare.read_bytes())["views"] if args.compare else {}
    require(not args.private_plan_root.is_symlink(), "symlink root refused")
    if args.compare:
        require(set(comparison) == set(VIEWS), "comparison views")
    results = {
        view: audit_view(args.private_plan_root / view, view, pins[view],
                         comparison[view]["c_inventory_digest_v1"] if args.compare else None)
        for view in VIEWS
    }
    print(json.dumps({"scope": "saved export integrity only; no new decompilation or semantic qualification",
                      "historical_pin_sha256": digest(pin_path.read_bytes()), "views": results},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
