#!/usr/bin/env python3
"""Phase24Z: source-composed W2 shared mailbox freshness/ownership counterexamples.

Uses exact pinned original-equivalent *bounded* C from Phase24W; never represents
an original silicon/native execution, scheduler, DMA, or realistic concurrent IO.
"""
import ctypes as C
import hashlib
import json
import pathlib
import subprocess
import tempfile

BASE = pathlib.Path(__file__).parent
SOURCE = BASE / "jm_w2_four_callers24.c"
EXPECTED_BLOB = "f375b456140778b8ff50d516220c2baa93851115"
PARENT = json.loads((BASE / "w2_direct_parent24.json").read_text())
assert len(PARENT["cc8e_acc0_gates"]) == 7
assert PARENT["cc8e_7098_bit5_632c_bit1_conjunction"] == "B71C"
assert PARENT["direction_c27d"] == "XDATA342C -> XDATA6300, 12B"
assert PARENT["direction_cc8e"] == "XDATA6300 -> XDATA342C, 16B"
assert subprocess.check_output(["git", "hash-object", str(SOURCE)], text=True).strip() == EXPECTED_BLOB
ORIGINAL = SOURCE.read_text()
BRIDGE = """
#include <stdint.h>
#include <string.h>
static uint8_t xram[65536];
uint8_t jm_xread(uint16_t addr) { return xram[addr]; }
void jm_xwrite(uint16_t addr, uint8_t val) { xram[addr]=val; }
void fixture_clear(void) { memset(xram,0,sizeof(xram)); }
uint8_t fixture_get(uint16_t addr) { return xram[addr]; }
void fixture_set(uint16_t addr,uint8_t val) { xram[addr]=val; }
"""
MUTANTS = {
    "short_reply_copy_12": (
        "copy_xdata(0x6300u,0x342cu,16u);",
        "copy_xdata(0x6300u,0x342cu,12u);",
    ),
    "premature_owner_clear": (
        "owner=R(0x6312u);W(0x343cu,owner);\n    zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);",
        "zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);\n    owner=R(0x6312u);W(0x343cu,owner);",
    ),
    "incomplete_mailbox_clear": (
        "zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);",
        "zero_xdata(0x6300u,12u);zero_xdata(0x6310u,3u);",
    ),
}

def exercise(source, root):
    (root / "unit.c").write_text(source)
    (root / "bridge.c").write_text(BRIDGE)
    subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-fPIC", "-shared", str(root / "unit.c"), str(root / "bridge.c"),
                    "-o", str(root / "unit.so")], check=True, capture_output=True)
    lib = C.CDLL(str(root / "unit.so"))
    lib.fixture_set.argtypes = [C.c_uint16, C.c_uint8]
    lib.fixture_get.argtypes = [C.c_uint16]
    lib.fixture_get.restype = C.c_uint8
    for func in ("jm_c27d_stage", "jm_cc8e_stage", "jm_d211_stage",
                 "jm_d5ed_stage", "fixture_clear"):
        getattr(lib, func).argtypes = []
        getattr(lib, func).restype = None
    put = lib.fixture_set
    get = lib.fixture_get
    def putbytes(addr, bs):
        for i, val in enumerate(bs):
            put(addr+i, val)
    def take(addr, length):
        return bytes(get(addr+i) for i in range(length))
    def clean():
        assert take(0x6300,19) == bytes(19), "mailbox not cleared up to 6312"
        assert get(0x6313) == 0x27, "6313 survives the original 19-byte clear"
        assert get(0x7018) == 0x21
    results = []

    # New request writes 12 bytes; response reads 16. No simulated
    # peripheral replaces the outstanding four-byte suffix.
    lib.fixture_clear()
    first = bytes(range(0x21,0x2d))
    stale = bytes((0xa4,0xb5,0xc6,0xd7))
    putbytes(0x342c, first)
    putbytes(0x630c, stale)
    put(0x3513, 2)
    lib.jm_c27d_stage()
    assert take(0x6300,16) == first + stale
    assert take(0x6310,4) == bytes((8,0,2,0x27))
    lib.jm_cc8e_stage()
    assert take(0x342c,16) == first + stale, "12/16 suffix freshness assumption violated"
    assert get(0x343c) == 2, "reply owner snapshot must precede clearing"
    clean()
    results.append({"case":"no_peripheral_refresh", "reply_first12":first.hex(),
                    "reply_tail4":stale.hex(), "owner":2,
                    "remaining_header_6313":get(0x6313)})

    # Two distinct C27D stages before a single completion. The shared
    # mailbox contains B's request and an older completion suffix, not A's.
    lib.fixture_clear()
    a = bytes(range(0x31,0x3d))
    b = bytes(range(0x51,0x5d))
    putbytes(0x630c, stale)
    putbytes(0x342c, a)
    put(0x3513, 1)
    lib.jm_c27d_stage()
    putbytes(0x342c, b)
    put(0x3513, 2)
    lib.jm_c27d_stage()
    lib.jm_cc8e_stage()
    assert take(0x342c,16) == b + stale, "cross-owner overwrite not seen"
    assert get(0x343c) == 2, "cross-owner header must be latest stage"
    clean()
    results.append({"case":"two_stages_no_completion", "first_owner":1,
                    "observed_owner":2, "observed_reply":(b+stale).hex()})

    # Both original D3CD-style descriptor resets discard a pending
    # request; no wrapper-level ownership check exists in this C layer.
    for routine in ("jm_d211_stage", "jm_d5ed_stage"):
        lib.fixture_clear()
        putbytes(0x342c, first)
        put(0x3513, 3)
        lib.jm_c27d_stage()
        getattr(lib, routine)()
        lib.jm_cc8e_stage()
        assert take(0x342c,16) == bytes(16)
        assert get(0x343c) == 15
        clean()
        results.append({"case":"pending_stage_then_"+routine,
                        "reply_zero":True, "owner":15})

    # Independent positive control: a fully supplied 16-byte reply and
    # matching owner *can* be copied exactly. This is a fixture, not DMA.
    lib.fixture_clear()
    full = bytes(range(0x70,0x80))
    putbytes(0x6300,full)
    put(0x6312,5)
    put(0x6313,0x27)
    lib.jm_cc8e_stage()
    assert take(0x342c,16) == full
    assert get(0x343c) == 5
    clean()
    lib.jm_cc8e_stage()
    assert take(0x342c,16) == bytes(16)
    assert get(0x343c) == 0
    results.append({"case":"full_reply_and_duplicate_completion",
                    "first_copy":full.hex(), "first_owner":5,
                    "second_owner":0, "second_reply_zero":True})
    return results

def gates():
    rows = []
    for bit0 in (0,1):
        for bit5 in (0,1):
            for busy_bit1 in (0,1):
                generic = bool(bit0)
                exceptional = bool(bit5 and not busy_bit1)
                rows.append((bit0,bit5,busy_bit1,int(generic),int(exceptional)))
    assert len(rows)==8
    assert (0,1,0,0,1) in rows
    assert (1,0,0,1,0) in rows
    assert (1,1,1,1,0) in rows
    return [{"7098_bit0":r[0],"7098_bit5":r[1],"632c_bit1":r[2],
             "seven_ordinary_cc8e_can_call":bool(r[3]),
             "exceptional_b71c_can_call":bool(r[4])} for r in rows]

with tempfile.TemporaryDirectory(prefix="w01_24z_") as tmp:
    root = pathlib.Path(tmp)
    positive = exercise(ORIGINAL,root)
    rejected = []
    for name,(before,after) in MUTANTS.items():
        assert ORIGINAL.count(before)>=1, name
        assert ORIGINAL.index("void jm_cc8e_stage") < ORIGINAL.index(before) < ORIGINAL.index("void jm_d211_stage"), name
        variant = ORIGINAL.replace(before,after,1)
        mutant_root = root / name
        mutant_root.mkdir()
        try:
            exercise(variant,mutant_root)
        except AssertionError as exc:
            rejected.append({"name":name,"rejected":True,"failure":str(exc)})
        else:
            raise AssertionError("incorrect mutant passed: "+name)
assert len(rejected)==3
report = {
    "phase":"24Z", "level":"reconstructed_source_composition_only",
    "original_equivalent_unit_blob":EXPECTED_BLOB,
    "input_parent_map_sha256":hashlib.sha256((BASE/"w2_direct_parent24.json").read_bytes()).hexdigest(),
    "original_reference_new_native_execution":False,
    "hardware_or_irq_dma_evidence":False,
    "case_count":len(positive), "cases":positive,
    "gate_truth_table":gates(), "negative_controls":rejected,
    "limits":"Deliberate fixture schedules; no evidence that overlapping commands, omitted DMA, duplicated completions or zero timing are reachable on real silicon. GCC executes W01 bounded semantic C, not original bytes. Guard rows are derived from Phase24Y lexical evidence, not live MMIO.",
}
print(json.dumps(report,indent=2,sort_keys=True))
