#!/usr/bin/env python3
"""Read-only, non-executable review representation for saved conditional regions.

Uses historical classified plans, exact saved P-code, and the existing inline
helper conventions. Does not replace raw edges, generate executable C, or
assert that the helper or ordinary call terminates. Private detailed output.
"""
import argparse
import ast
import csv
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path

from classified_decompiler import SPECIAL, VIEWS, flow, inventory, need, sha
from classified_semantic_flow import check_span, table, conditional_regions
from verify_saved_exports import audit_view, parse_json, read_file

HERE = Path(__file__).resolve().parent
# Historical root inventories checked during prepare_owner.py.
ROOT_PINS = {
    "w1b0": "61ffa4343265920f121d542562b6e0e87b973dd01fc3757d1c50eef4605d9e0d",
    "w1b1": "05a4f09509654bc1fa0ef7e5f5a9c86ac8da13a3e8db54baa9f8880f42cbf4f8",
    "w2": "636c46189782d7f4ec0a57c90ad4f84897f15afce3aeb620f7397e4b186300fa",
}
HELPERS = {
    "w1b0": {0x7cb5: ("inline-copy", 0), 0x7ce6: ("inline-switch", 1)},
    "w1b1": {},
    "w2": {0x5a62: ("inline-copy", 0), 0x5a93: ("inline-switch", 1),
           0x5ab9: ("inline-switch", 2)},
}


def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()


def read_roots(scratch):
    raw = read_file(scratch, "phase13/window1_closure.py")
    need(blob(raw) == "9c16896c7daab1d25cea10bbb3d7c0b11354addc", "W1 root source identity")
    assignments = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "ORPHANS" for t in node.targets)]
    need(len(assignments) == 1, "W1 root assignment")
    roots = ast.literal_eval(assignments[0].value)
    raw = read_file(scratch, "phase16/out/w2_orphans.csv")
    need(blob(raw) == "2fc40d642ec92aed472e4dfd297cec7b8f684628", "W2 root source identity")
    result = {"w1b0": set(roots[0]), "w1b1": set(roots[1]),
              "w2": {int(row["start"], 16) for row in csv.DictReader(raw.decode().splitlines())}}
    for view, entries in result.items():
        need(sha("".join(f"{r}\n" for r in sorted(entries)).encode()) == ROOT_PINS[view], "root inventory")
    return result


def read_plan(root, view, pins):
    audit_view(root, view, pins)
    code = read_file(root, "code.bin")
    starts, bodies = {}, {}
    for row in read_file(root, "plan.tsv").decode().splitlines():
        f = row.split("\t")
        if f[0] == "I":
            starts[int(f[1])] = (int(f[2]), f[3])
        elif f[0] == "F":
            bodies[int(f[1])] = set(map(int, f[2].split(",")))
    need((len(code), sha(code), len(starts)) == VIEWS[view], "view identity")
    return code, starts, bodies


def derive_overlay(view, code, starts):
    """Reuse previously evidenced table formats; archive row comparison is not repeated."""
    records, opaque = {}, []
    for pc, (size, _) in sorted(starts.items()):
        edges, _ = flow(pc, code[pc:pc+size])
        matches = [t for t, k in edges if k == "call" and t in HELPERS[view]]
        if not matches:
            if any(t in SPECIAL[view] for t, k in edges if k in ("call", "branch")):
                opaque.append(pc)
            continue
        need(len(matches) == 1, "ambiguous helper")
        helper = matches[0]
        kind, width = HELPERS[view][helper]
        if kind == "inline-copy":
            end, cases = pc+7, [(None, pc+7)]
        else:
            end, cases = table(code, pc+3, width)
        check_span(code, starts, pc, helper, end, [t for _, t in cases])
        records[pc] = {"kind": kind, "helper": helper, "data_start": pc+3,
                       "data_end": end, "key_bytes": width,
                       "continuations": [{"key": k, "target": t} for k, t in cases]}
    previous = 0
    for a, b in sorted((r["data_start"], r["data_end"]) for r in records.values()):
        need(previous <= a < b, "overlapping inline records")
        previous = b
    return records, opaque


def pcode_index(raw, starts, code):
    """Index the immutable saved export, without translating or duplicating P-code."""
    current, counts, first = None, {}, {}
    for line_no, row in enumerate(raw, 1):
        f = row.rstrip("\n").split("\t")
        if line_no == 1:
            need(f == ["H", sha(code), str(len(code))], "P-code header")
        if f[0] == "I":
            current = int(f[1])
            need(current not in counts and current in starts and
                 starts[current] == (int(f[2]), f[3]), "P-code instruction identity")
            counts[current] = 0
            first[current] = line_no
        elif f[0] == "P":
            need(current is not None and int(f[1]) == current and int(f[2]) == counts[current],
                 "P-code sequence mismatch")
            counts[current] += 1
        elif f[0] == "X":
            need(current is not None and int(f[1]) == current, "P-code exit identity")
        else:
            need(f[0] in ("H", "S", "R") and current is None, "unexpected P-code row")
    need(set(counts) == set(starts), "P-code inventory")
    return {p: {"instruction_line": first[p], "operation_count": n} for p, n in counts.items()}


def review_region(view, root, body, uses, raw_edges, exits, records, index):
    need(root in body and uses and uses <= body, "region inventory")
    rows = []
    calls = 0
    for pc in sorted(body):
        raw = raw_edges[pc]
        row = {"pc": pc, "pcode": index[pc], "raw_edges": raw, "exit": exits[pc]}
        if pc in uses:
            record = records[pc]
            need((record["helper"], "call") in raw, "overlay lost raw call")
            need(all(r["target"] in body for r in record["continuations"]), "missing continuation")
            row["conditional_overlay"] = {
                "continuations": record["continuations"],
                "kind": record["kind"],
                "assumptions": ["valid logical call frame", "historical helper context"]
                               + (["DPS0"] if view == "w2" else []),
                "helper_effects": "not modeled by this representation",
                "ordinary_return": False,
            }
        else:
            for t, k in raw:
                if k == "call":
                    calls += 1
                    row["call_effects"] = "opaque; normal return assumed for region closure"
                else:
                    need(t in body, "missing ordinary successor")
        rows.append(row)
    return {"entry": root, "status": "conditional-review-only", "members": rows,
            "ordinary_call_assumptions": calls, "helper_effects_preserved_in_raw_pcode": True,
            "termination": "not proved"}


def audit(scratch, out):
    original = scratch / "original-plan"
    history = parse_json((HERE / "original-decompile-results.json").read_bytes())["views"]
    expected = parse_json((HERE / "classified-semantic-flow-results.json").read_bytes())
    roots = read_roots(scratch)
    summary = {}
    for view in VIEWS:
        d = original / view
        code, starts, saved_bodies = read_plan(d, view, history[view])
        raw, exits, ordinary, refused, _ = inventory(code, starts, roots[view], SPECIAL[view])
        need(ordinary == saved_bodies, "ordinary body mismatch")
        saved_refused = {int(k,16):v for k,v in parse_json(read_file(d, "refused.json")).items()}
        need(refused == saved_refused, "exact ordinary refusal mismatch")
        saved_raw = Counter(tuple(r.split("\t")) for r in read_file(d, "raw-edges.tsv").decode().splitlines())
        need(saved_raw == Counter((str(p), str(t), k) for p, es in raw.items() for t,k in es), "raw edge mismatch")
        records, opaque = derive_overlay(view, code, starts)
        regions, rejected = conditional_regions(code, starts, roots[view], SPECIAL[view], records)
        union = set().union(*(b for b,_ in regions.values()))
        base = set().union(*ordinary.values())
        stats = {
            "classified_instructions":len(starts), "inline_copy_sites":sum(r["kind"]=="inline-copy" for r in records.values()),
            "inline_switch_sites":sum(r["kind"]=="inline-switch" for r in records.values()),
            "switch_records":sum(len(r["continuations"]) for r in records.values() if r["kind"]=="inline-switch"),
            "inline_data_bytes":sum(r["data_end"]-r["data_start"] for r in records.values()),
            "conditional_edges":sum(len(r["continuations"]) for r in records.values()),
            "opaque_special_transfers":len(opaque), "conditional_regions":len(regions),
            "conditional_memberships":sum(len(b) for b,_ in regions.values()),
            "conditional_unique_instructions":len(union), "refusals":dict(sorted(Counter(rejected.values()).items())),
        }
        need(stats == expected[view], "historical conditional aggregate mismatch")
        with (d / "export/pcode.tsv").open() as pcode:
            index = pcode_index(pcode, starts, code)
        need(sum(r["operation_count"] for r in index.values()) == history[view]["pcode_ops"], "P-code operation count")
        need(not (regions.keys() & ordinary.keys()), "conditional/ordinary entry overlap")
        reviews = [review_region(view, root, body, uses, raw, exits, records, index)
                   for root, (body, uses) in sorted(regions.items())]
        # Private metadata references immutable Ghidra P-code; not a new function or C export.
        detail = {"scope": "review only", "view": view, "pcode_sha256": history[view]["pcode_sha256"],
                  "records": records, "opaque_special_transfers": opaque,
                  "ordinary_refusals": refused, "conditional_refusals": rejected,
                  "regions": reviews}
        encoded = (json.dumps(detail, sort_keys=True, indent=2)+"\n").encode()
        (out / (view+".json")).write_bytes(encoded)
        summary[view] = {**stats, "ordinary_refusals_exact": len(refused),
                         "review_regions":len(reviews), "additional_unique_instructions":len(union-base),
                         "combined_unique_instructions":len(union|base),
                         "pcode_reference_memberships":sum(len(r["members"]) for r in reviews),
                         "ordinary_call_assumptions":sum(r["ordinary_call_assumptions"] for r in reviews),
                         "private_review_sha256":sha(encoded)}
    need(sum(v["additional_unique_instructions"] for v in summary.values())==2315, "historical union delta")
    return {"scope":"read-only conditional review; historical aggregates matched; archival per-row comparison not rerun",
            "views":summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_scratch", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    need(os.environ.get("GITHUB_ACTIONS","").lower()!="true", "private inputs forbidden in Actions")
    os.umask(0o077)
    need(not args.private_scratch.is_symlink(), "private scratch symlink")
    args.out.mkdir(mode=0o700, exist_ok=False)
    summary = audit(args.private_scratch, args.out)
    encoded = json.dumps(summary, sort_keys=True, indent=2)+"\n"
    (args.out/"summary.json").write_text(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
