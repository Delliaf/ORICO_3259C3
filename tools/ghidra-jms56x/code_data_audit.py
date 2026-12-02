#!/usr/bin/env python3
"""W2 CODE-as-data exposure triage, using pinned W01 evidence.

All intervals are logical CPU addresses, end exclusive. These are conservative
conditional domains, not global reachability or release approval. No image output.
Optional owner-local Ghidra graph analysis retains unresolved paths separately.
"""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

W01_PIN = "84ed3d5dc1eb173b3c223112f867d2959d1cd829"
W08_PIN = "2864602a4a844fe493950ebdee853c184c2d10ac"
W05_PIN = "b5f089e137be71ffe1967040611addfe79494f46"
CODE_SHA = "2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
GRAPH_SHA = "cf9ba0ee531811ac3da975aa957f6ca482274682f1792e01ac57f5d5fdb31c2c"
LIMIT = 0xdf65
SIZE = 0x10000
FULL = (1 << SIZE) - 1
EVIDENCE = {
    "movc_origins.csv": "2fa0237e3a7e2ea24d07ba1eef178681f6cb1b21",
    "inline_sites.csv": "90d5130dd9a330e64ac19f940768dab19b566485",
    "switch_targets.csv": "d45d678109310ac5039eddc05599cd6c4e67f60b",
    "sense_index.csv": "2f17f1f412a7404e4fa491808e9f40d717eea51a",
    "w2_pointer_calls.csv": "9e6ce5bba7b723f211b0bc6dc0ff37f6baed6d61",
}
# Pinned W05 manifests, W08 multi.py, exp02.py, f03.py, f03_capacity.py,
# memory_eval.py and prior PRACTICAL_ABI.md. Reserved extents, not byte diffs.
SPANS = {
    "F01_identity": (0x20ad, 0x20af),
    "F02_identity": (0x20b7, 0x20b9),
    "F07_standby": (0x6a99, 0x6a9c),
    "R1_power_page": (0x3e45, 0x3e47),
    "R2_mask": (0x0a9f, 0x0aa1),
    "R2_power_a": (0x3e3b, 0x3e3d),
    "R2_power_b": (0x3e63, 0x3e65),
    "F03_prefix": (0x308a, 0x30d4),
    "F03_capacity": (0x30d4, 0x3168),
    "status_dispatch": (0xa178, 0xa1cd),
    "event_scan": (0xc685, 0xc6ac),
    "carry_zero_ca3c": (0xca3c, 0xca5e),
    "carry_zero_caa2": (0xcaa2, 0xcac4),
    "generic_read": (0x59f7, 0x5a10),
    "generic_write": (0x5a10, 0x5a32),
    "copy_xdata": (0xab00, 0xab1c),
    "copy_code": (0xab1c, 0xab39),
}
EXP02 = ("F01_identity", "F02_identity", "F07_standby")
R1 = EXP02 + ("R1_power_page",)
R2 = R1 + ("R2_mask", "R2_power_a", "R2_power_b")
EXP05 = EXP02 + ("F03_prefix", "F03_capacity")
NATIVE = ("status_dispatch", "event_scan", "carry_zero_ca3c", "carry_zero_caa2")
HELPERS = ("generic_read", "generic_write", "copy_xdata", "copy_code")
PROFILES = {"EXP02": EXP02, "R1": R1, "R2": R2, "Classic_EXP05": EXP05,
            "Hybrid_EXP05": EXP05 + NATIVE, "Helpers_only": HELPERS,
            "Combined_W08_15": EXP05 + NATIVE + HELPERS}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def interval(start, end):
    need(type(start) is int and type(end) is int and 0 <= start < end <= SIZE,
         "invalid half-open interval")
    return ((1 << (end - start)) - 1) << start


def address_set(values):
    result = 0
    for a in values:
        need(type(a) is int and 0 <= a < SIZE, "invalid address")
        result |= 1 << a
    return result


def ranges(bits):
    """Compress a finite 16-bit address set into exact half-open intervals."""
    out = []
    while bits:
        start = (bits & -bits).bit_length() - 1
        tail = bits >> start
        length = (tail ^ (tail + 1)).bit_length() - 1
        end = start + length
        out.append([start, end])
        bits ^= interval(start, end)
    return out


def rotate(bits, count):
    count %= SIZE
    return ((bits << count) | (bits >> (SIZE - count))) & FULL


@lru_cache(maxsize=256)
def mask_set(value, mask, width=16):
    """Exact set of concrete values consistent with a known-bit pair."""
    need(width in (8, 16) and 0 <= value <= mask < (1 << width)
         and not value & ~mask, "noncanonical known-bit pair")
    bits = 1 << value
    for i in range(width):
        if not mask & (1 << i):
            bits |= bits << (1 << i)
    return bits


@lru_cache(maxsize=256)
def copy_domain(value, mask, max_count):
    """May-read set for sequential byte copies; 16-bit wrap retained."""
    need(1 <= max_count <= 256, "copy length")
    base = mask_set(value, mask)
    # Doubling avoids expanding every possible start address separately.
    result = 0
    offset = 0
    step = 1
    count = max_count
    while count:
        if count & 1:
            result |= rotate(base, offset)
            offset += step
        count >>= 1
        if count:
            base |= rotate(base, step)
            step *= 2
    return result


def read_evidence(root):
    tables = {}
    for name, digest in EVIDENCE.items():
        data = (root / name).read_bytes()
        need(blob(data) == digest, "evidence blob mismatch: " + name)
        tables[name] = list(csv.DictReader(data.decode("utf-8").splitlines()))
    return tables


def inline_ranges(tables):
    copy = switch8 = switch16 = 0
    for r in tables["inline_sites.csv"]:
        pc, a, b = (int(r[k], 16) for k in ("call", "code_data_start", "continuation"))
        need(a == pc + 3 and b == a + 4 and b < LIMIT, "inline copy extent")
        domain = interval(a, b)
        need(not copy & domain, "overlapping copies")
        copy |= domain
    groups = defaultdict(list)
    for r in tables["switch_targets.csv"]:
        groups[int(r["call"], 16)].append(r)
    for pc, rows in groups.items():
        width = int(rows[0]["key_bits"]) // 8
        need(width in (1, 2) and all(int(r["key_bits"]) == width * 8 for r in rows),
             "switch key width")
        keys = [r["key"] for r in rows]
        need(keys[-1] == "default" and len(keys) == len(set(keys)), "switch records")
        a, b = pc + 3, pc + 3 + (len(rows) - 1) * (2 + width) + 4
        domain = interval(a, b)
        need(b <= LIMIT and not domain & (copy | switch8 | switch16), "inline overlap")
        if width == 1:
            switch8 |= domain
        else:
            switch16 |= domain
    need(len(tables["inline_sites.csv"]) == 17 and len(groups) == 4
         and len(tables["switch_targets.csv"]) == 51
         and (copy | switch8 | switch16).bit_count() == 231, "inline inventory")
    return copy, switch8, switch16


def catalog_domains(tables):
    copy, sw8, sw16 = inline_ranges(tables)
    sense = {int(r["cpu_movc"], 16): r for r in tables["sense_index.csv"]}
    need(len(sense) == 9, "sense inventory")
    all_rows = tables["movc_origins.csv"]
    need(Counter(r["context"] for r in all_rows) == {"W1b0":16,"W1b1":3,"W2both":43},
         "MOVC inventory")
    domains = {}
    for r in all_rows:
        if r["context"] != "W2both":
            continue
        pc = int(r["cpu"], 16)
        kind, ev = r["origin_class"], r["conditional_evidence"]
        need(pc not in domains and pc < LIMIT, "duplicate/outside MOVC")
        if kind == "local-literal-base":
            match = re.fullmatch(r"base ([0-9A-F]{4}), A mask <= ([0-9A-F]{2}); conditional on contiguous prefix and selector0", ev)
            need(match is not None, "literal evidence schema")
            a, n = (int(x, 16) for x in match.groups())
            bits = address_set((a + i) % SIZE for i in range(n + 1))
            cond = "contiguous local prefix, DPS0; not all-path"
        elif kind == "local-base-across-call":
            need(pc in (0xc981, 0xce92) and "BDD2+low nibble R6" in ev, "UART provenance")
            bits = interval(0xbdd2, 0xbde2)
            cond = "normal UART return preserves DPTR/R6; no asynchronous change; orphan not proven"
        elif kind == "computed-sense-table":
            row = sense.pop(pc)
            f = int(row["field"])
            low = row["arithmetic"] == "low_product"
            need(f in (0, 1, 2) and row["arithmetic"] in ("low_product", "full_product"), "sense formula")
            need(int(row["indices_differing_from_full_product"]) == (170 if low else 0), "sense arithmetic inventory")
            bits = address_set(0x5beb + ((3*i) & 255 if low else 3*i) + f for i in range(256))
            cond = "all 256 byte indices at local arithmetic entry; actual index bounds unresolved"
        elif kind == "inline-runtime":
            if pc == 0x5a7a:
                bits = copy
            elif pc in (0x5a99, 0x5a9e, 0x5aa3, 0x5aa7, 0x5ab0):
                bits = sw8
            elif pc in (0x5abf, 0x5ac4, 0x5ac9, 0x5acd, 0x5ad6, 0x5adc):
                bits = sw16
            else:
                raise ValueError("unknown inline MOVC site")
            cond = "union of corresponding known caller data blocks; additional callers not excluded"
        elif kind in ("register-pair", "dual-dptr-copy"):
            bits = FULL
            cond = "unresolved pointer provenance; all 16-bit addresses remain possible in audit"
        else:
            raise ValueError("unknown MOVC origin class")
        domains[pc] = (kind, bits, cond)
    need(not sense and len(domains) == 43, "missing sense or MOVC")
    return domains


def exposure(bits, spans=SPANS):
    return {name: (bits & interval(*span)).bit_count() for name, span in spans.items()
            if bits & interval(*span)}


def pointer_leads(tables):
    """Phase16 local syntactic writers only; no all-path exclusions."""
    rows = tables["w2_pointer_calls.csv"]
    need(len(rows) == 13 and len({r["call"] for r in rows}) == 13, "pointer inventory")
    leads = {"read_direct_39": [], "read_literal_01": [], "write_literal_01": []}
    for r in rows:
        call, helper, writer = (int(r[k], 16) for k in ("call", "helper", "prior_writer"))
        need(writer < call < LIMIT and r["scope"] == "local syntactic writer only; not all-path provenance", "pointer evidence scope")
        key = {(0x59f7,"MOV R3,0x39"): "read_direct_39",
               (0x59f7,"MOV R3,#0x01"): "read_literal_01",
               (0x5a10,"MOV R3,#0x01"): "write_literal_01"}.get((helper,r["instruction"]))
        need(key is not None, "unexpected pointer writer")
        leads[key].append({"call": f"{call:04X}", "writer": f"{writer:04X}"})
    need([len(x) for x in leads.values()] == [6,4,3], "pointer counts")
    return {"scope": "local syntactic writer only; none excluded globally", **leads}


def catalog_report(domains, tables):
    finite = 0
    unknown = []
    rows = []
    for pc, (kind, bits, cond) in sorted(domains.items()):
        if kind in ("register-pair", "dual-dptr-copy"):
            unknown.append(f"{pc:04X}")
        else:
            finite |= bits
        rows.append({"pc": f"{pc:04X}", "origin": kind, "condition": cond,
                     "addresses": bits.bit_count(), "outside_logical_view": (bits & ~interval(0, LIMIT)).bit_count(),
                     "conditional_span_intersections": exposure(bits)})
    copy, sw8, sw16 = inline_ranges(tables)
    inline = copy | sw8 | sw16
    sense_aliases = []
    for r in tables["sense_index.csv"]:
        f = int(r["field"]); low = r["arithmetic"] == "low_product"
        hits = [(i, 0x5beb + (((3*i)&255) if low else 3*i) + f) for i in range(256)]
        hits = [(i, a) for i, a in hits if (inline >> a) & 1]
        if hits:
            sense_aliases.append({"pc": r["cpu_movc"], "index_address_pairs": hits})
    profiles = {}
    for name, targets in PROFILES.items():
        spans = {k: SPANS[k] for k in targets}
        profiles[name] = {"reserved_bytes_per_logical_bank": sum(b-a for a,b in spans.values()),
                          "finite_origin_intersections": exposure(finite, spans),
                          "unresolved_origins": unknown,
                          "code_data_reachability_proven": False, "release_approved": False}
    return {"scope": "pinned W01 static origin evidence; logical W2 only, not a global range proof",
            "pins": {"w01": W01_PIN, "w08": W08_PIN, "w05": W05_PIN},
            "origin_counts": dict(Counter(x[0] for x in domains.values())),
            "finite_union_addresses": finite.bit_count(),
            "finite_union_ranges_half_open": ranges(finite),
            "sense_possible_inline_aliases": sense_aliases,
            "pointer_writer_leads": pointer_leads(tables),
            "finite_outside_logical_view": (finite & ~interval(0, LIMIT)).bit_count(),
            "finite_origins": len(domains) - len(unknown), "unresolved_origins": unknown,
            "rows": rows, "profiles": profiles,
            "additional_paths_unresolved": True, "physical_mapping_verified": False}


def combine_pair(high, low):
    return ((high[0] << 8) | low[0], (high[1] << 8) | low[1])


def helper_domain(target, dps, kind, source):
    """Conditional caller domain, not proof of actual entry or return.

    59F7 type 0 IRAM, 1 XDATA, FE paged; other byte kinds CODE.
    DPS1 59F7 intentionally not narrowed without separate original proof.
    AB1C sets both DPTR pairs and copies R3 bytes, zero means 256.
    """
    need(dps in (0,1), "selector context")
    if target == 0x59f7:
        kinds = mask_set(*kind, width=8)
        if not kinds & ~(1 | (1 << 1) | (1 << 0xfe)):
            return 0, "no CODE kind in this conditional context"
        if dps != 0:
            return FULL, "DPS1 generic CODE pointer not independently narrowed"
        return mask_set(*source), "conditional generic CODE pointer R2:R1, DPS0"
    if target == 0xab1c:
        lengths = mask_set(*kind, width=8)
        max_count = 256 if lengths & 1 else lengths.bit_length() - 1
        return copy_domain(*source, max_count), "conditional sequential CODE copy R6:R7; maximum compatible length"
    raise ValueError("unexpected helper")


def graph_report(code_path, graph_path, domains):
    """Owner-local replay of previous conditional known-bit analysis.

    Not invoked by catalog-only audit. Refuse unreviewed graph/baseline pins.
    Missing access/call contexts are never treated as proof of no access.
    """
    import pcode_flow as p
    import context_flow as c
    code = code_path.read_bytes()
    need(len(code) == LIMIT and sha(code) == CODE_SHA, "original CODE identity")
    need(sha(graph_path.read_bytes()) == GRAPH_SHA, "unreviewed raw graph identity")
    g = p.load(graph_path, code)
    spaces, regs, roots, ops, edges, issues = g
    need(len(ops) == 25590 and all(code[pc] in (0x83,0x93) for pc in domains), "graph or MOVC identity")
    states, updates, dropped = c.analyze(code, g)
    by_pc = defaultdict(dict)
    for (pc, dps, bank), s in states.items():
        by_pc[pc][(dps, bank)] = s
    sites = {}
    raw_code_loads = {pc for pc, instructions in ops.items()
                      if any(op == "LOAD" and args[0][0] == "const"
                             and spaces.get(args[0][1]) == "CODE" for op, _, args in instructions)}
    for pc in sorted(set(domains) | raw_code_loads):
        context_rows = by_pc.get(pc, {})
        bits = 0
        missing = 0
        for ctx, state in sorted(context_rows.items()):
            _, access, opaque = p.execute(ops[pc], state, spaces, code, True)
            loads = [(value, width) for (_, op, sp, width), value in access.items() if op == "LOAD" and sp == "CODE"]
            if opaque or not loads:
                missing += 1
                continue
            for value, width in loads:
                need(width == 1, "unexpected MOVC width")
                bits |= mask_set(*value)
        if not context_rows or missing:
            bits = FULL
        sites[f"{pc:04X}"] = {"contexts": len(context_rows), "missing_or_opaque_contexts": missing,
                             "not_in_graph": pc not in ops, "not_in_catalog": pc not in domains,
                             "addresses": bits.bit_count(),
                             "intersections": exposure(bits), "global_proof": False}
    helpers = []
    for t in (0x59f7, 0xab1c):
        if t in roots:
            helpers.append({"pc": None, "target": f"{t:04X}", "edge": "root",
                            "status": "unqualified root", "intersections": exposure(FULL)})
    for pc, es in sorted(edges.items()):
        for target, edge in es:
            if target not in (0x59f7, 0xab1c):
                continue
            if edge != "call" or pc not in by_pc:
                helpers.append({"pc": f"{pc:04X}", "target": f"{target:04X}", "edge": edge,
                                "status": "unqualified entry", "intersections": exposure(FULL)})
                continue
            bits = 0
            reasons = set()
            for (dps, bank), state in sorted(by_pc[pc].items()):
                def rn(i): return p.read(state, ("INTMEM", bank*8+i, 1), code)
                hi, lo = (2,1) if target == 0x59f7 else (6,7)
                source = combine_pair(rn(hi), rn(lo))
                b, why = helper_domain(target, dps, rn(3), source)
                bits |= b
                reasons.add(why)
            helpers.append({"pc": f"{pc:04X}", "target": f"{target:04X}", "edge": edge,
                            "status": "conditional pre-call contexts only", "contexts": len(by_pc[pc]),
                            "reasons": sorted(reasons), "addresses": bits.bit_count(), "intersections": exposure(bits)})
    return {"graph_sha256": GRAPH_SHA, "code_sha256": CODE_SHA, "contexts": len(states),
            "updates": updates, "dropped_invalid_dps_sites": len(dropped),
            "graph_issues": len(issues), "code_load_sites": sites, "helper_edges": helpers,
            "scope": "previous conditional candidate graph, raw CODE loads and pre-call domains; not global reachability",
            "unresolved_indirect_or_other_entries": True, "release_approved": False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("evidence", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--w2-code", type=Path)
    ap.add_argument("--pcode-tsv", type=Path)
    args = ap.parse_args()
    need(bool(args.w2_code) == bool(args.pcode_tsv), "both optional graph inputs required")
    tables = read_evidence(args.evidence)
    domains = catalog_domains(tables)
    report = catalog_report(domains, tables)
    report["original_graph_analysis_run"] = bool(args.w2_code)
    if args.w2_code:
        report["context_analysis"] = graph_report(args.w2_code, args.pcode_tsv, domains)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")
    print("CODE_DATA_CATALOG_PASS sites=43 finite="+str(report["finite_origins"])
          +" unresolved="+str(len(report["unresolved_origins"]))
          +" graph_run="+str(report["original_graph_analysis_run"]).lower())


if __name__ == "__main__":
    main()
