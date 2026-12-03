# GHIDRA — nine original W2 arithmetic jump tables: independent original execution

Existing GHIDRA PR #21 / Issue #20; previous checkpoint 9abee0db5fe94f1a175dd459f3549ce1388f902c. The user requested continued original reconstruction, rather than a synthetic 100% score. This stage reconstructs **actual provenance** for 95 previously uncovered W2 classified instruction starts, separately executes the original machine instructions in *two* engines, and keeps decompiled-C, real inlet and hardware proof outside its scope.

## Original immutable evidence and selection

W2 original logical CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, 29,363 classified instruction starts. Nine 8051 JMP @A+DPTR arithmetic dispatch sites are recovered from exact original classified bytes, not computed-decompiler guesses: 0C86, 0FB1, 1BC6, 43AF, 5DCE, 7742, 8013, 81C8, 954D (CPU W2 logical addresses). Eight sites have literal MOV DPTR,#table; MOV B,#3; MUL AB; XCH A,DPH; ADD A,B; XCH A,DPH; JMP @A+DPTR byte signatures, one site 1BC6 has literal MOV DPTR,#1BC7; MOV R0,A; ADD A,R0; ADD A,R0; JMP @A+DPTR.

Exact nine table bases contain **95 original classified LJMP stubs** in contiguous 3-byte entries, counts 8/9/8/13/11/13/12/9/12. Each stub starts at the table base +3*bounded selector index, decodes as original 0x02 high low, and its final destination is another classified original instruction **already covered by prior review**. All 95 stub starts were *not* covered by previous 53,689/54,544 structural union; none is silently double-counted. Four other computed jump sites (5A78,5AAD,5AD3,5AEB) are **different mechanisms** and are not absorbed in these arithmetic tables. Earlier W2_COMPUTED_REPLAY.md has a local C-lift bounded analysis; this result adds independent actual original native/Ghidra replay and a new structural union computation, without conflating the two evidence levels.

## Actual independent original machine/P-code qualification

For each of 95 in-table indices, set four 8051 PSW banks and two IRAM background patterns: **760 separate original machine-code executions**. Original W2 native emulator, pinned EMU source git blob identities, and Ghidra12.2 original-P-code JMS56x experimental language independently execute the exact original table setup, indirect JMP and actual original LJMP stub until the final target, where execution stops before executing target-body instructions.

- **760/760** native and Ghidra complete; **5,952 retired original machine instructions per engine**, correct exact original LJMP destinations.
- For every case, architectural result **byte-identical**, including ACC/B, PSW, SP, both DPTRs, DPS0 and complete 256-byte IRAM. Full original trace SHA256 0d2f8f27b40d4dc077ba9c853e517191de55e11b937fd297e0977cd16f906a0a.
- Native run repeated independently, byte-identical result. Two wrong-target oracle controls were deliberately injected, and independently rejected by native and Ghidra (neither emitted a PASS marker).
- Original CODE pinned and unchanged. Separate complete source-level original static table inventory ran twice, with **byte-identical private original table mapping and public aggregate**. No actual generated/decompiled C is executed in this stage. No DPS1 assumption. Actual physical input provenance, branch guard reachability, IRQ, bus, timing or target-body behavior remain unproved.

## Structural accounting and honest boundary

Previous GHIDRA structural union: **53,689 / 54,544** classified instruction starts. Proven table-stub provenance adds **95 distinct W2 original classified instructions**, making **53,784 / 54,544 (98.61%)**. W1b0/W1b1/W2 remaining **760 classified starts**. No new ordinary callable C candidate count: **1,449** prior ordinary C-rooted candidates unchanged. Prior separately labeled 266 unconditional jump and173 conditional jump *diagnostic C fragments*, and20 selected bounded W2 source-effect-equivalent C functions, remain separate counters. The 95 dispatch stubs are original control-transfer table records, not 95 callable functions or general decompiler source equivalence. The new percent is **structural coverage only**; not proof of any released NAS Edition, physical hardware safety, ROM/BIOS compatibility, storage durability or complete translated code.

## Reproducible owner-private procedure

Static original inventory (full per-stub original addresses/code in GHIDRA role private scratch):

    python3 -B original_w2_computed_table_inventory.py GHIDRA_SCRATCH --out FRESH_PRIVATE_OUTPUT

Actual independent original machine/P-code positive and negative controls:

    sh test_original_w2_arithmetic_tables.sh GHIDRA_ROOT ORIGINAL_W2_CODE PINNED_EMULATOR_CORE FRESH_PRIVATE_OUTPUT

The runner refuses original W2 CODE hash mismatch and EMU interpreter source-blob deviations. It GCC-builds exact native source, runs native, runs Ghidra headless original P-code, checks exact full state trace, repeats native, and checks both intentionally wrong jump-target oracles. Private original images, mappings and traces remain in assigned scratch w2-arithmetic.yQe0T6/result and w2-arithmetic-full.KC2qIm/results, **not** uploaded to repository or public CI. Only script source, sanitized result and report are versioned.

Next: classify remaining 760 original decoded instruction starts by actual incoming-control provenance and unknown ROM/ISR/code-data behavior; do not make unsupported arbitrary roots into functions or claim semantic 100%. Independent source-level qualification of stateful scheduler/data-owner paths remains open; no firmware edit, physical operation, merge or formal AUDIT gate closure.
