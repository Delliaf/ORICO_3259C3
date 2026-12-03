# DIAG.8s — original W2 XDATA7058 bit4 provenance, software flag07 and reset-to-foreground audit

2026-12-04; DIAG PR14, Issue #1/#6/#17. New non-overlapping original-code tests following DIAG.8r. **No modified firmware, physical operations, USB writes, device access, source-tree edits outside DIAG or release qualification.** All source and aggregate evidence in this folder; unmodified owner stock original remains in private DIAG scratch only.

## Inputs and provenance
- Verified original retained ZIP `resources/owner_backups/binaries_only.zip` at resource commit `02e86fadfa8a4565642de6768beb4f3325f31f56`, archive SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; two 524288-byte images equal original baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. CPU W2 logical views 0/1 unchanged.
- ABI15 EMU source snapshot pinned `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d`, original `emulator/core/cpu.c` blob `8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596`. Isolated rebuilt native library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, Python3.12.3, GCC13.3.0. No CPU source changes. The flag test reuses unchanged owned `research/boot/diag/foreground_gate_8r.py` blob `e473e7b07b9a353e4ef49ea771d6f15571eb0164`, exact-site strict RootBus and no arbitrary MMIO support. Native model opt-in W2 reconnect still does not model peripheral effects.
- Relevant original code:
  - `CB23: LCALL C86E`. At `C88A`: `90 70 58 E0 44 04 F0 22`, stock RMW `XDATA7058 |= 0x04`. **Bit4 (0x10) is retained unchanged**, not set by this routine. Prior `7054/7055/7056/7059` register writes are tested only at exact original instruction sites, not promoted to physical meanings.
  - `D903`: `90 00 02 E0 30 E4 04 C2 07 C3 22 D2 07 D3 22`. Original **JNB ACC.4**: when external XDATA0002 bit4=0 it jumps to **SETB software bit07**, when bit4=1 it executes **CLR software bit07**. The polarity matters; do not infer physical connectedness from this byte.
  - Original foreground `7C7B` first branches on XDATA0002 bit4; for the bit4-clear branch it reads `7058` and tests bit4, then checks the IRAM bit07 one-shot guard. Prior DIAG8r proved actual `7CB0 -> DD40 -> DCA2` shadow-save chain under explicit input0x7058=0x14 (hypothetical).

## A: original 7058 RMW through native CB23 → C86E

`x7058_writer_8s.py` executes unchanged stock instructions at original CB23 call and returns at CB26. Exact XDATA site allowlist for 7054,7055,7056,7058,7059, no generic range. 144/144 cases (two W2 views, four register banks, six explicit initial 7058 values 00/04/10/14/80/FF and three other-register initial seeds 00/5A/FF). **144/144 preserve bit4**, 72 initially clear and72 set, zero changed; every 7058 result equals input OR 0x04. 3,600 native original steps,12 original XDATA accesses per case. Whole result SHA256 `f0013523b1d32361b9f1c37ef6f62c6bf13324edcb2e33b5a940cf625d2eddf1`, repeated byte-identical. Deliberately false oracle "this code changes bit4" rejected exit1. These are input-conditioned software results, not a global proof there is no other setter of bit4 in the entire original firmware or hardware.

## B: original D903 software bit07 and repeated gate

`flag_lifecycle_8s.py` uses unchanged original 7C7B and D903, native same-CPU state across manually staged boundaries, strict XDATA sites, and the 8r-owned verified finite RootBus. Two W2 views, four banks, two XDATA2 states (00/10), two XDATA7058 states (04/14), two initial flag07 states (0/1), two callback states (C6AC/7F5D): **128 unchanged-external-input scenarios**, each with three original 7C7B gate invocations and one D903 entry, 16 total successful shadow saves (first entry only, none on second pass). Original D903 sets flag07 when XDATA2 bit4=0 and clears it when bit4=1, with exact polarity asserts.
- **32 additional hypothetical external-event histories**, XDATA2 explicitly changed by `Bus.inject` from 00→10, D903 executed, then changed to 00 before third gated entry. 64 injection events are test-generated; no ordinary CPU/USB/IRQ producer claimed. With 7058 hypothetically 14, the transitions clear flag07 and permit **32/32 third-gate saves**. Across those 32 histories there are 48 saves total (first+third).
- Combined 160 cases, 10,144 native original steps and160 D903 entries, 64 explicit external event injections; result SHA256 `a066e7b39dcb69f9988bb41350add810b074e304baf6e16cf5c8036b0d782746`, repeated identical.
- Negative wrong-polarity oracle for D903 rejected exit1. **This proves only original-programmed response to externally supplied state**, not an observed physical disconnect/reconnect or automatic mainloop admission.

## C: actual original reset + 64 natural foreground turns per context

`natural_flag_audit_8s.py` reuses EMU original verified `LoopBus` and `UartBoot` **without adding event admissions, new XDATA default values or PC/SP reset injections**. Two W2 views × two previously reviewed W2 startup context tuples `(config,status,xdata2)=(0,0,0),(1,3,16)`; 4 cases ×64 complete foreground turns = **256 genuine original foreground turns**, 185,600 retired original instructions across 4 finite runs:
- Original `C86E` and `C88D/C890` 7058 update execute **8 times** across four contexts, actual original CB23 wrapper also eight times. The known source code's OR04 behavior and finite original boot trace agree.
- At **all 260 foreground-root sample points** (65 incl terminal point ×4), XDATA7058 equals **0x04**; software bit07 is **0** on all 260.
- D903 was entered **zero** times in this selected finite window. Reads of 7058 at PC7C92 occur **128** times, because that branch is followed for XDATA2=00 contexts (2 views ×64 turns). No natural bit4=1 in 7058, callback shadow gate, or one of the six D2DB pointer-producer events is established by these observations; no indefinite negative proof.
- Finite result SHA256 `22aceb6905e9b6b07d1c59236d9b420cfa657d9a96535337b051832e19a121b6`, byte-identical fresh replay; deliberately wrong assumption that D903 must execute in this window rejected exit1.
- This is genuinely continuous original reset→foreground native CPU execution under prior specific `LoopBus` input contract, **not** physical reset/USB host behavior and not evidence for untested contexts or external changes.

## Reproduce

In **fresh isolated DIAG scratch**, export `emulator/` from pinned EMU source commit (no modification to EMU shared branch), build `python3 -B -m emulator.tools.build`, include existing `foreground_gate_8r.py` (pinned blob above) beside these three DIAG Python files, then use an owner-local verified original ZIP:
```sh
python3 -B x7058_writer_8s.py ORIGINAL_OWNER_ZIP > writer.json
python3 -B flag_lifecycle_8s.py ORIGINAL_OWNER_ZIP > flag.json
python3 -B natural_flag_audit_8s.py ORIGINAL_OWNER_ZIP > natural.json
# Rerun and cmp each of the above for exact byte-equal output.
python3 -B x7058_writer_8s.py ORIGINAL_OWNER_ZIP --wrong-bit4-oracle    # EXPECTED exit1
python3 -B flag_lifecycle_8s.py ORIGINAL_OWNER_ZIP --wrong-flag-oracle   # EXPECTED exit1
python3 -B natural_flag_audit_8s.py ORIGINAL_OWNER_ZIP --wrong-natural-oracle # EXPECTED exit1
```

All inputs verified original, strict scoped native/XDATA profile, unknown site refuses; all three wrong oracles rejected. Preserve distinction between `7058 |=04` and unknown origin of bit4 (0x10), and between deliberately injected XDATA2 changes and actual event/IRQ provenance. EMU latest separate `7702/DADF/714E` bit72/status000F research does not supply the missing observed origin of XDATA7058 bit4; independent status/event root still unresolved. **Formal F03/F05 blockers and EQ/G0–G6 admission remain open**, no test/flash/export authorization implied.

Recommended DIAG/W01/GHIDRA/EMU next task: locate normal original IRQ/transport source that writes 7058 bit4, or establish that a specific hardware register changes externally; independently qualify real XDATA0002/D903 event admission and original upstream D2DB writer selection. Without this, do not claim physical reconnect or actual saved callback shadow persistence.
