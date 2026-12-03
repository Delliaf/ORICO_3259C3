# GHIDRA — original conditional branch destinations, diagnostic C expansion

GHIDRA PR #21 / Issue #20. Technical parent ee464418f8678f12fac2d4eb5805c44928e88380. Expanded actual original 8051 W1b0/W1b1/W2 code classifications, not optional tool polishing. This step exclusively selects previously **unreviewed destinations of original classified conditional transfers** (including CJNE/DJNZ/JB family according to immutable classified_decompiler flow rules). Each selected destination is a decoded original instruction boundary and each originating source remains outside previous structural review coverage. No forced code boundaries or computed-target guesses.

**Critical:** a conditional jump destination is a basic-block/tail entry with an unknown valid caller frame and hardware execution context, NOT proof of a callable function. C outputs are diagnostic views of bounded original instructions. They MUST NOT be added to the 1,449 ordinary rooted C candidate count, treated as semantic equivalents, automatically linked or released.

## Actual Ghidra export results

| Logical original view | Unreviewed original conditional targets | New Ghidra diagnostic C fragments | Extra unique classified instructions | C bytes |
|---|---:|---:|---:|---:|
| W1b0 | 155 | 135/135 | 1,046 | 290,434 |
| W1b1 | 35 | 33/33 | 265 | 9,955 |
| W2 | 8 | 5/5 | 23 | 8,212 |
| **Total** | **198** | **173/173** | **1,334** | **308,601** |

Original classified direct conditional incoming edges are W1b0 186, W1b1 43 and W2 9 (238 total). 25 target roots are refused by pre-existing ordinary-return structural rules (20/2/3 respectively), preserved without fabricated C. All earlier ordinary code/conditional/review and direct-jump diagnostic plans were pinned to SHA256 exact private input, and prior coverage union was recomputed per view.

Ghidra 12.2 PUBLIC, existing JMS56x experimental 8051 language, exact original CODE and ClassifiedDecompile.java, fresh isolated project for each view:
- W1b0: 20,911 instructions, 235,402 original P-code ops and 24,546 raw CFG edges; 135/135 new C outputs, zero failed.
- W1b1: 4,270 instructions, 43,390 P-code ops and 4,966 edges; 33/33 C outputs, zero failed.
- W2: 29,363 instructions, 343,054 P-code ops and 32,317 edges; 5/5 C outputs, zero failed.
- Every original code byte unchanged; new complete raw CFG and P-code byte-for-byte identical to earlier saved full original exports. C manifest includes exact 173 roots, instruction membership totals and digests, all C files nonempty. Source-selection, original CODE copies, private plans and per-view summaries repeated in a second private scratch run: byte-identical.
- No second headless C run, native emulator semantic test or actual physical-device operation claimed.

Project structural accounting: 52,079 -> **53,413 / 54,544 (97.93%)** classified instruction starts, +1,334. This **includes** 266 former direct-jump diagnostic C fragments, 173 new conditional-branch C fragments and prior non-executable P-code reviews. It is not a percentage of proven firmware logic, tested ABI, native behavior, reconstructed C correctness, actual reachability or release readiness. Ordinary rooted C candidates remain 1,449. Independently original native/Ghidra/source-effect-qualified C functions remain seven.

## Reproduction and privacy

    python3 -B conditional_branch_island_expansion.py PRIVATE_GHIDRA_SCRATCH --out NEW_PRIVATE_OUT

For each view, isolated original Ghidra headless using NEW_PRIVATE_OUT/view/code.bin, matching plan.tsv hash, 8051 profile, noanalysis and original ClassifiedDecompile.java. Compare unchanged CODE, full raw CFG and P-code byte-for-byte against the pinned full export, function manifest and C contents. Private input images, detailed plans and C outputs remain only in assigned GHIDRA scratch cond-islands.UdeWvd/result. Repository includes only tested source and sanitized aggregate.

Next: bounded original P-code review for the 25 refused conditional destinations, plus source/caller-context native qualification for any eligible fragments. All hardware, release, ROM and data-integrity audit blockers unchanged. No firmware patch, flash, shared build or neighboring worktree mutations.
