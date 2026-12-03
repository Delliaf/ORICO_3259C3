# DIAG.8p — exact-site native completion of bounded stock reconnect chain

2026-12-04; PR14/issue #1; owner scope unchanged. Follow-on to DIAG8o. Actual original W2 instructions execute in native ABI15 CPU. This is an isolated **source-only coverage experiment**, not a hardware register model, device control, standalone firmware candidate or demonstration of physical recovery.

## Pinned inputs and method

Existing owner archive `resources/owner_backups/binaries_only.zip` at resource commit `02e86fadfa8a4565642de6768beb4f3325f31f56` has SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. Both 524288-byte backups match original baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. No new original, private path, identifier or firmware image published.

Native source pinned to EMU `32d3483d59658f67408b1e9a729ee06882918d6b` (`emulator/core/cpu.c` blob `9d415598e8aec1af21f6a8b890dcf1ed4c6e3820`, original SHA256 `9f54fb61e3ae08b7ed56e761541cb401e42967a6733bfea7c7831c51b2182063`). Fresh isolated copy in assigned DIAG scratch only. `scoped_sfr_probe_8p.py` rejects wrong source digest or non-DIAG-scratch paths and builds **three explicit experimental conditions**: `none` (original native CPU), `th1-only` (only two stock direct immediate writes to SFR0x8D), and `two-site` (those plus one direct immediate write to SFR0xE8). Only permitted instruction sites, opcode, immediate values and `startup_latches==6`; values retained as opaque bytes, **no timer, UART transmission/baud, event, wake, rail, or peripheral side effects modeled**. Both original and experimental CPU execute unchanged original W2 CODE image.

Raw original observations:
- CPU W2 `DD2C: 75 8D F9` and `DDCB: 75 8D F2`, two alternative `MOV direct,#immediate` sites.
- CPU W2 `BB52: 02 00 2E`, branch to `002E: 30 00 05`; if the explicit bit0 condition is not satisfied, `0031: 75 E8 03` executes. Bit0 seed toggled only in test. `0xE8` target remains an unknown device-specific SFR; observed byte write alone does not establish hardware semantics or normal boot origin.
- `native_reconnect_8p.py` drives the same 1024-case explicit continuation input matrix and same-CPU separately invoked timer prefix as 8o. The two W2 logical views, four register banks, report/runtime/armed/latch/route/mode/link observations remain synthetic. No natural reset-to-entry or autonomous timer producer assumed.

## Three-condition independent native CPU results

1. **Unmodified strict CPU**: 1024 first continuation returns,512 alternate routes,512 reconnect attempts refused at SFR0x8D (256 each DD2C/DDCB); 0 complete.
2. **Exact-site 0x8D only**: 256 complete reconnects, 256 refused at SFR0xE8 (PC0031); 256 timer-prefix checks.
3. **Exact-site 0x8D + 0xE8**: 1024/1024 first continuation returns,512/512 alternate branch selections and **512/512 completed reconnect continuations**. All 512 separately invoked timer-prefix checks match the retained state of the returned continuation. 512 reconnects split 256 runtime-enabled cases rearmed/counter reset and 256 disabled cases preserved; 128 rearm while report source disabled. 35,456 attempted/retired instructions across test matrix. Explicit synthetic serial completion observations 1,536. Site write counts DD2C=256, DDCB=256, 0031=256. This matches the bounded CLASSIC reference aggregate counts, using a distinct CPU engine and the same explicit observation contract—not an independent hardware oracle or a joint physical W1/W2 execution.

Source `native_reconnect_8p.py` report SHA256 `c5d3224f204a4c3de4e2030c0c1d74160036f44987c7abf59b02703d6843160b`; repeated invocation byte identical. Other condition hashes: strict `f21ac255e957313d406c10ee6f7828d5a0299304208e3de3b8bcb9085ed3e1b1`; 0x8D-only `0a109ac722fa02de3d3e687f2f3687c086004977e2fdfc3d611d0e733ff03098`. Positive final private build CPU source SHA256 `0e46f22a1d37c47b013a7af2aa861a1c4dfb23f90f41efd1dc4c2c1798cd36e6`; native library compiled with Ubuntu GCC13.3.0 and Python3.12.3.

## Independent negative controls and constraints

`native_sfr_guard_8p.py`: 3 allowed positive single-instruction trials and **6 refused** cases (wrong literal or wrong opted-in profile at each of the three exact sites). All six refusals have no CPU state mutation, preserving strict reject; no generic SFR widening. Guard output SHA256 `a89a0beb917871f526c5278026a743a5c4e37265fa1d2fdaa11c10722d4e8e32`. Test-only mutated bytes never written to a firmware image or archive. `--wrong-report-oracle` on `native_reconnect_8p.py` rejects exit1 when treating report source as effective runtime enable. Wrong-source-digest/path prechecks are present in profile builder; no device run.

Reproduction: in **separate disposable DIAG scratch**, export `emulator/` from pinned EMU commit and copy the pinned original `emulator/core/cpu.c` to an immutable scratch `cpu_before.c`. Place these three DIAG Python files at isolated repo root, then for each mode:
```sh
python3 -B scoped_sfr_probe_8p.py cpu_before.c emulator/core/cpu.c --mode none
python3 -B -m emulator.tools.build
python3 -B native_reconnect.py PRIVATE/original.zip
python3 -B scoped_sfr_probe_8p.py cpu_before.c emulator/core/cpu.c --mode th1-only
python3 -B -m emulator.tools.build
# Existing 8o classifier accepts next refusal in native_reconnect_extended.py (private scratch).
python3 -B scoped_sfr_probe_8p.py cpu_before.c emulator/core/cpu.c --mode two-site
python3 -B -m emulator.tools.build
python3 -B native_reconnect_8p.py PRIVATE/original.zip
python3 -B native_sfr_guard_8p.py PRIVATE/original.zip
python3 -B native_reconnect_8p.py PRIVATE/original.zip --wrong-report-oracle # expected FAIL
```
For 0x8D-only mode, use strict diagnostic classification rather than assuming success; recorded stop is PC0031:SFR0xE8. `native_reconnect.py` remains in DIAG8o. The scoped profile tool refuses paths outside assigned scratch. No modifications to EMU-owned tree, other agent worktrees, main or production systems.

## Significance and handoff

The prior DIAG8o unmodeled-0x8D boundary is independently explainable by two exact original MOV instructions; after allowing only their byte retention, a specific `BB52 -> 002E -> 0031` path reveals another original SFR write. No automatic hardware effects have been hypothesized. With those three instructions interpreted as opaque writes, **bounded continuation control flow and local stock timer gating** match CLASSIC for this input matrix. Actual producer/ingress, hardware UART clock/rate, ROM mapping at low W2, reset/reconnect occurrence, physical power/parking, true USB transfer and durable completion remain unproven. Four formal F03/F05 blockers and EQ0/EQ1+ safety gates unchanged.

EMU should independently review whether to implement a strictly scoped reviewed observation profile, **not generic SFR allowance**. GHIDRA/W01 should review provenance of 0x002E and peripheral semantics without treating Ghidra export as execution. CLASSIC/INT/AUDIT can consume bounded dual-engine equivalence only for the explicit continuation contract. This is a research proof, not flash/export/release permission.
