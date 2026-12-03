# GHIDRA — 13 more original W2 C bodies qualified against native, Ghidra and exact generated C

Existing PR21 / Issue20. Follow-up to W2_CALLBACK_SEMANTICS_QUALIFIED.md. User requested substantive continued development and expanding coverage, not just another counted C region. Exact original W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; all 13 selected C source files are **the actual original Ghidra outputs** (previously saved in private original-plan/w2/export/c), each checked against a specific SHA256 in the private wrapper before GCC build. No decompiler body was rewritten; only explicit symbolic IRAM globals are bound to owner-controlled 256-byte memory. No physical target code or trace uploaded.

## Bound original software effects

The additional 13 entries, deliberately distinct from the seven previously qualified, are:
- D600: install three callback pointer pairs 58/59, 5C/5D, 54/55.
- DCCE: set software bit11, clear bit0C, assign 54/55.
- DC81: clear bit71, set bit13, assign 60/61.
- DF2D: clear ACC and IRAM41, clear bit0C; PSW parity recomputed from actual ACC.
- DED7: clear bits7C, 7D and75 (IRAM2F/2E).
- DE52 and DDDD: independent original bodies with the same bounded effect, clear bit12 and assign 64/65.
- DE37: clear bit10, assign 6C/6D.
- DDD4: clear bit13, assign 60/61.
- DEFA, DEE5 and DEBB: direct callback source pair assignments.
- DF48: clear bit12.

8051 bit names designate internal software bits, not actual power/IRQ or device lines. Selected candidate entries were already original ordinary-return C candidates, not newly inferred entry points or diagnostic jump fragments. A synthetic caller stack frame is supplied (SP A2 before RET, A0 after); this proves no automatic real ingress.

## Original independent differential tests

For each root: four PSW register banks x two DPS settings x eight bit-mask combinations x two independent data patterns = 128 tests, **1,664 tests across 13 entries**. Tests use actual original W2 machine bytes:
- Exact prior EMU-native C instruction interpreter snapshot, pinned by SHA/Git blob and compiled GCC13.3 with -std=c11 -O2 -Wall -Wextra -Werror -pedantic.
- Independently executed original Ghidra12.2 P-code on the JMS56x experimental 8051 language, fresh isolated original binary project, no analysis flow override.
- GCC-compiled **actual previously emitted Ghidra C source files** with explicit IRAM-memory macro bindings, no rewrite of target function bodies.

Actual machine-code native and Ghidra engines: **6,656 original instructions per engine**, all 1,664 traces byte-identical across full 256-byte IRAM, ACC/B, PSW (including bank and parity), SP, both DPTRs and DPS. Trace SHA256 **6a5ac0a4a9134021101e2c63d8363bece96ec0f87b4fbd2164180b4398d9fa32**. In each of all 1,664 runs the separately host-compiled generated C matched **all 256 IRAM bytes** against original instruction execution; emitted-C trace SHA256 **74716bcf71df0d8a61b55c907c70d64bb93ef5d32524f155cdb3af1e56989620**.

Deterministic native repeat is byte-for-byte identical. The full qualification wrapper runs three negative controls and rejects all three: one intentionally wrong native byte-effect oracle, one intentionally wrong generated-C IRAM byte and one intentionally wrong Ghidra oracle. Full clean wrapper reports CALLBACK_MORE_FULL_QUALIFICATION_PASS, exit0, original pinned source/C identities checked.

Together with the previous seven short W2 callback software setters: **20 distinct selected C bodies with source-level exact software IRAM effects qualified under explicit finite fixtures**, **2,560 case executions per original engine**, and **9,792 original instruction executions per engine**. They are NOT general firmware-level source equivalence, all-input proof, target ABI/ROM, complete stack aliasing, IRQ/USB/SATA behavior, actual callback reachability, physical durability or safe power control. All formal AUDIT blockers unchanged. No firmware or hardware operations.

## Owner-private reproduction

    sh test_w2_more_semantics.sh GHIDRA_ROOT ORIGINAL_W2_CODE PINNED_EMULATOR_CORE PRIVATE_ORIGINAL_GHIDRA_C_DIR FRESH_PRIVATE_RESULT

The script refuses altered original CODE, native interpreter blobs and any of 13 emitted C files by pinned SHA256; compiles native and emitted C, executes Ghidra headless, compares original CPU traces and generated-C 256-byte IRAM, repeats native run, verifies pinned deterministic original and generated trace hashes, rejects all three wrong-result controls and writes a private summary. Private exact test artifacts retained under GHIDRA scratch semantic-more-final.dBQmff/results, not committed. GitHub contains only test harness sources and sanitized metadata. Structural coverage remains separately tracked and cannot be inferred from this result.

Next increase true C semantic coverage for stateful scheduler/callback dispatch and XDATA owner operations with evidence-based caller frames; do not broaden conclusions beyond tested software bytes.
