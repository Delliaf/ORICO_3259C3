#!/usr/bin/env python3
"""Read-only validation of INT staging. No fetch, source execution or promotion."""
import argparse
import copy
import json
from pathlib import Path
import re
import subprocess


def need(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    def unique(pairs):
        data = {}
        for k, v in pairs:
            need(k not in data, f"duplicate JSON key {k}")
            data[k] = v
        return data
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def rid(record):
    return f"{record['id']}@{record['revision']}"


def validate_graph(records, external, baseline):
    by_id = {rid(x): x for x in records}
    need(len(by_id) == len(records), "duplicate record ID/revision")
    for key, x in by_id.items():
        p = x["payload"]
        need(x["baseline"] == baseline, f"baseline mismatch: {key}")
        need(x["status"] != "accepted", f"promotion in staging: {key}")
        if x["kind"] == "module":
            need(p["stage"] != "integrated", f"integrated module: {key}")
            for k in p["tests"]:
                need(k in by_id and by_id[k]["kind"] == "test", f"invalid module test: {k}")
        for loc in x["loci"] + p.get("original_ranges", []) + p.get("shared_ranges", []):
            need(loc["baseline"] == baseline and int(loc["start"], 16) <= int(loc["end"], 16), f"invalid locus: {key}")
        refs = [k for field in ("claims", "evidence", "dependencies", "review") for k in x.get(field, [])]
        for field in ("parent_evidence", "entries", "blocks", "abi", "edges", "shared_tail", "type_refs", "aliases", "producers", "consumers", "contracts", "tests", "dependencies", "review", "alternatives", "invalidates"):
            refs.extend(p.get(field, []))
        refs.extend(p[k] for k in ("entry", "body") if k in p)
        if x.get("supersedes"):
            refs.append(x["supersedes"])
        for ref in refs:
            need(ref in by_id or ref in external, f"dangling reference: {key} -> {ref}")
    active, done = set(), set()
    def visit(key):
        if key in done or key not in by_id:
            return
        need(key not in active, f"derivation cycle: {key}")
        active.add(key)
        x = by_id[key]
        for dep in x["evidence"] + x["dependencies"] + x["payload"].get("parent_evidence", []):
            visit(dep)
        active.remove(key)
        done.add(key)
    for key in by_id:
        visit(key)
    return by_id


def validate_catalog(catalog):
    groups = catalog["records"]
    seen_blob, seen_path = set(), set()
    counts = dict.fromkeys(catalog["refs"], 0)
    live_blobs = 0
    for g in groups:
        blob = g["blob"]
        need(re.fullmatch(r"[0-9a-f]{40}", blob) and blob not in seen_blob, "bad/duplicate blob")
        seen_blob.add(blob)
        need(g["aliases"], "empty alias group")
        live_blobs += any(not a["role"].startswith("HISTORICAL") for a in g["aliases"])
        for a in g["aliases"]:
            key = (a["commit"], a["path"])
            need(key not in seen_path and catalog["refs"].get(a["role"]) == a["commit"], "duplicate or mismatched source pin")
            seen_path.add(key)
            counts[a["role"]] += 1
    live_paths = sum(n for k, n in counts.items() if not k.startswith("HISTORICAL"))
    expected = dict(live_paths=live_paths, live_unique_blobs=live_blobs, all_paths=len(seen_path), all_unique_blobs=len(groups), duplicate_aliases=len(seen_path)-len(groups), historical_only_blobs=len(groups)-live_blobs)
    need(counts == catalog["counts"] and expected == catalog["metrics"], "source catalog count mismatch")
    return expected


def collect_pins(value):
    if isinstance(value, dict):
        if {"commit", "path", "blob"} <= value.keys():
            yield value["commit"], value["path"], value["blob"]
        for v in value.values():
            yield from collect_pins(v)
    elif isinstance(value, list):
        for v in value:
            yield from collect_pins(v)


def validate(root, verify_git=False):
    from jsonschema import Draft202012Validator
    root = root.resolve()
    directory = root / "docs/integration"
    staging = directory / "staging"
    index = load(staging / "INDEX.json")
    schema = load(root / "docs/management/schemas.json")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    records, paths = [], set()
    for item in index["records"]:
        path = (root / item["path"]).resolve()
        need(path.is_relative_to(staging) and path not in paths, "duplicate or escaped staging path")
        paths.add(path)
        x = load(path)
        validator.validate(x)
        need(rid(x) == item["ref"] and x["kind"] == item["kind"] and x["status"] == item["status"], "index/record mismatch")
        records.append(x)
    need(paths == {p.resolve() for p in staging.glob("*/*.json")}, "unindexed staging file")
    counts = {kind: sum(x["kind"] == kind for x in records) for kind in {x["kind"] for x in records}}
    need(counts == index["counts"], "staging count mismatch")
    by_id = validate_graph(records, index["external_reviews"], index["baseline"])
    catalog = load(directory / "SOURCE-BLOB-INDEX.json")
    metrics = validate_catalog(catalog)
    migration = load(directory / "LEGACY-MIGRATION.json")
    mappings = migration["mapping"]
    need(len(mappings) == 12 and len({m["legacy_id"] for m in mappings}) == 12, "legacy coverage mismatch")
    for m in mappings:
        if "staged" in m:
            need(m["staged"] in by_id, "unresolved legacy mapping")
    pins = set(collect_pins([records, index["external_reviews"], migration]))
    if verify_git:
        for commit, path, blob in sorted(pins):
            need(re.fullmatch(r"[0-9a-f]{40}", commit) and re.fullmatch(r"[0-9a-f]{40}", blob), "invalid git pin")
            p = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", f"{commit}:{path}"], capture_output=True, text=True, timeout=10)
            need(p.returncode == 0 and p.stdout.strip() == blob, f"missing or mismatched local git object: {commit}:{path}")
    return dict(records=len(records), counts=counts, source_metrics=metrics, legacy_ids=len(mappings), metadata_pins=len(pins), git_pins="pass" if verify_git else "not_run", scope="staging metadata only; no firmware qualification")


def selftest():
    baseline = "a" * 64
    def row(id, kind="evidence"):
        return dict(id=id, revision=1, baseline=baseline, kind=kind, status="proposed", payload={}, loci=[], evidence=[], dependencies=[])
    rows = [row("E"), row("T", "test"), row("M", "module")]
    rows[2]["payload"] = {"stage": "target_linked", "tests": ["T@1"]}
    rows[2]["evidence"] = ["E@1"]
    validate_graph(rows, {}, baseline)
    changes = [lambda a: a.append(a[0]), lambda a: a[0]["dependencies"].append("missing@1"), lambda a: a[0]["dependencies"].append("M@1"), lambda a: a[0].update(status="accepted"), lambda a: a[2]["payload"].update(stage="integrated"), lambda a: a[2]["payload"].update(tests=["E@1"]), lambda a: a[0]["loci"].append({"baseline": baseline, "start": "0x2", "end": "0x1"})]
    rejects = 0
    for change in changes:
        a = copy.deepcopy(rows)
        change(a)
        try:
            validate_graph(a, {}, baseline)
        except ValueError:
            rejects += 1
    need(rejects == len(changes), "negative graph control not rejected")
    catalog = dict(refs={"A": "1"*40, "HISTORICAL_A": "2"*40}, counts={"A": 1, "HISTORICAL_A": 1}, records=[dict(blob="3"*40, aliases=[dict(role="A", commit="1"*40, path="a.c"), dict(role="HISTORICAL_A", commit="2"*40, path="a.c")])], metrics=dict(live_paths=1, live_unique_blobs=1, all_paths=2, all_unique_blobs=1, duplicate_aliases=1, historical_only_blobs=0))
    validate_catalog(catalog)
    catalog["metrics"]["duplicate_aliases"] = 0
    try:
        validate_catalog(catalog)
    except ValueError:
        rejects += 1
    need(rejects == 8, "negative catalog control not rejected")
    print("INT_STAGING_SELFTEST_PASS: two positive fixtures, eight negative controls rejected; synthetic metadata only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--verify-git", action="store_true", help="verify already available Git objects; never fetch")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        selftest()
    else:
        print(json.dumps(validate(args.root, args.verify_git), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
