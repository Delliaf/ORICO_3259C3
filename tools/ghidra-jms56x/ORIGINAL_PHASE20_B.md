# W07 original-image analysis checkpoint B — SP correction and Phase21 P-code (2026-12-02)

Read ORIGINAL_PHASE20_A.md for pinned original, inputs, current main rules, W01 Phase20/21 and emulator E3c. Prior source checkpoint 665fabdb9154307391d51d15b936e07c3d2178b0; extra probe 0c2bb3661036437d118a78e925ceb6d64355f83b. W01 advanced to Phase22 during work (issue #20 mentions 9412b0cf589f1db16b0bca48bdbe6a1a0e80ffbf); finish original pinned Phase21 experiment, consume new W1 evidence separately. No dependency branch changes.

## Corrected language profiles
`8051:BE:16:JMS56x-W1-SP-experimental` and `8051:BE:16:JMS56x-W2-SP-experimental`. Generator adds SFR81 direct and direct2 aliases to architectural SP; W2 inherits strict experimental Dual DPTR. W1 retains single DPTR and opaque paged MOVX (physical page unresolved). Stock and prior experimental profiles untouched. The direct instruction now changes architectural SP; raw SFR backing in Ghidra remains separate, so external SFR writes must not be used as substitute for register writes. Other SFR/bit aliases, PSW register-bank/IRAM coherence, POP SP edge case and original compiler ABI still unverified; generic .cspec placeholder unchanged. No physical silicon claim.

After disposable lab loss, restored source by exact Git commit, verified owner-local original ZIP and official JDK/Ghidra hashes in new isolated directory `/workspace/orico-ghidra-w07-phase22-r2` inside active ATL sandbox orico-w01-phase21, without changing W01 directories or system packages. bootstrap-isolated.sh completed and uses separate user.home. Ghidra 12.2, Temurin 25.0.5.1+2, Python 3.13.5. Command `sh test_original.sh "$G" "$SPI" "$E" "$EV" "$NEW_PRIVATE_OUTPUT"`. Outer connector timed out during long runner; subsequently inspected log and observed final ORIGINAL_FOUR_VIEW_PASS with all per-view markers. No separate final connector exit code available for that long invocation; markers are required by the script. Synthetic tests SP_ALIAS_PASS checks=29 each. W1b0 A1DF 5F, W1b1 22DB 4B, W2 both CF52 6F; all register=expected, backing stayed 9A. W1 each 5 assertions/1 executed instruction. W2 each 51 copy + 51 switch + 255 callback scenarios (357), 1083 assertions, 13130 original instruction steps, annotations 17/4/9/43, 231 inline data bytes and 51 table references. Combined W2 both views 714 scenarios, 2166 assertions, 26260 steps. Both W2 bytes identical, not independent silicon tests. Original W1 full execution/complete disassembly NOT RUN.

## Original Phase15 Dual DPTR and Phase21 PIO replay
Separate fresh unannotated W2 CODE project; execute actual original instructions, stack sentinel stops before unmapped CODE fetch, bank-0 register abstraction, synthetic RAM and responses only. Command:
```sh
GHIDRA_HEADLESS_MAXMEM=768M "$G/support/analyzeHeadless" "$NEW_PRIVATE_PROJECT_DIR" dptr-spi \
 -import "$VERIFIED_W2_WINDOW_BIN" -loader BinaryLoader \
 -processor 8051:BE:16:JMS56x-W2-SP-experimental -cspec default -noanalysis \
 -max-cpu 1 -scriptPath "$SOURCE_DIR" -postScript OriginalW2HardwareProbe.java -deleteProject
```
Require ORIGINAL_W2_HARDWARE_PROBE_PASS marker (headless may exit 0 after script failure). Actual exit 0:
```
ORIGINAL_DPTR_PASS cases=20
ORIGINAL_W2_HARDWARE_PROBE_PASS dptr=20 spi=49 checks=2566 steps=21028
```
AB00 XDATA-to-XDATA and AB1C CODE-to-XDATA; length 0/1/2/17/255 (0 means 256), EA bit 0/1, exact copy bytes, adjacent guards, restored selector0, synthetic SP and EA checked. BITS AF seeded directly in Ghidra, not proof of alias between SFR A8 and bit space. A22A original SPI PIO: 4 input values x 4 busy durations x 3 response patterns, 48 complete cases + one permanent-busy budget case. Trace compares ordered MOVX writes at addresses from actual selected DPTR and A, poll count and readback bytes against W01 Phase21 contract. No return at 250-step harness limit when permanent busy; not physical timeout proof. No actual peripheral or device I/O, no firmware modifications. Original instruction comparisons are bounded, not full ISA or end-to-end equivalence.

## Tested Git blob identities
- phase20_plan.py: a3a897631d97fd82eaf3437e1f2eef8235f69831
- OriginalDispatchProbe.java: 34758a894b1e2e1cea8f4423581e57fde09eb988
- Phase20Annotate.java: ee0557c650fd670cc3b339fb0dae422d70f894f4
- install_sp_profiles.py: b8c2ff34500363328c99fd99a46b8848e0d45e46
- bootstrap-isolated.sh: f9ede8587996bd90dd3a19b23803e199f7b5ef8c
- SPAliasTest.java: 4927f54027ffb70397301b344ac7c3e04abb874a
- test_original.sh: e6f30938322d3795a6bd5e3e7f777d44c8c9fb98
- code_context.py: c62e446aea97ec2936c124a3cc445161a795aea3
- OriginalW2HardwareProbe.java: ba75e91d744ae36e13ac5aa802b8f4af2ea9bd77
All nine matched actual local source bytes. E0 and Phase20 input source hashes checked by scripts. No raw image, generated projects or proprietary listing in branch.

## Use and next scope
For W1/W2 use code_context.py --profile jms56x-w1-sp or jms56x-w2-sp; old profiles remain selectable for comparison. phase20_plan.py is baseline-specific and fail-closed; Phase20Annotate.java only on fresh verified W2 project, after actual P-code probes. It changes analysis metadata only; don't treat annotated fallthrough as original instruction semantics. No full C decompilation/CFG export or interprocedural propagation yet. Prioritize (a) inspect/register-bank and bit/SFR alias mismatches against native/uCsim, (b) per-function ABI from 59F7/5A10, AB00/AB1C and Phase17/19 thunk (not a universal .cspec), (c) Phase22 W1 dispatch, (d) function graph/C export and provenance-linked labels. Keep unknown MOVX/ROM/physical bank explicit. Rollback by using previous profiles or removing only new generated language files in stopped isolated Ghidra. No merge or release authorization.
