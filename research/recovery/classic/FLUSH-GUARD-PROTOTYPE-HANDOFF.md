# W05 F05 — detached FLUSH error guard prototype

2026-12-03, PR11 / issue5. Parent cb653ea59233c19a43e9bf1862c21ef8d4356573. Research-only detached machine-code prototype, NOT a flash manifest, image or release. No changes to R1/R2/E1/E2 or existing candidate identifiers.

## Provenance and constraints

Owner-local original project0565 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, both W2 views equal; ZIP81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and Phase16 archive1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 verified. Original generated W2 lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. Prior F05 IU test pinned by SHA256 d66e3d1c1322acc9f32ca04a2140c82636299eac1ade402e0ae4f1473666b30c (Git blob f09decf67b262da591b5a5fecbed38b6d511f831). Local GCC/Python, no ATL, no CI dispatch or workflow change, no original/decoded image or full listing publication.

Main AGENTS e21b543, WORKSTREAMS713a8c2, current4897c7d, board4dcf6cd, ARTIFACTS fd50dd7 rechecked at checkpoint. Live heads W01/DIAG b31533924ecf30c170d34e68a3d2a052cfb2226a (DIAG.7g capability registry and ownership request), emulator eec7d49b826edfde82a28fc74746086a1a42a2b0 (continuous independent W2 loop, no physical transfer), Ghidra cf50962791ce9fdfdd34d95f9c313e7e448655cb (copy/IRQ conditional bank1 corruption witness), W08 469e5a9f6fd52543cf04aaca67ea2619e2d37d5d. Prior W08.28 descriptor replacement and W04 FLUSH evidence reviewed; no new dependency code imported. Latest W08 not used to pack. Ghidra IRQ boundary evidence reinforces need for ownership and interrupt qualification.

## Implementation and exact scope

Original W2 CPU B8E4 starts MOV 6C,#D8; B900 starts MOV 6C,#CB. Replace only those two three-byte instructions with LJMP to detached helper entries in a virtual CODE page at E000. The rest of the original W2 tail remains in the model; no physical location proposed. The test extends the virtual code array past the original classified span DF65 only in memory and regenerates C-lift switch cases from the independently encoded helper instructions. This is not a real firmware image; **E000 must not be used as a placement reservation**, and the virtual zero gap is not evidence of unused original bytes. Exact original hook operands checked before replacement; no original input overwritten. Both flash-bank views tested. Helper size131 bytes, six changed hook bytes, no actual packed image.

The common guard requires bit10, IRAM46=0B, foreground54:55=DDA4, logical IRAM40<15, XDATA3513==IRAM43, and CDB35/91 at35DF. State0B alone is insufficient: original STOP path35B9 also sets it. On failure original B8FF first writes the diagnostic flag, then the new hook calls original CCAC with R7=26 only when IRAM42==0. Original sense table5BEB index26 maps to 04/44/00 (HARDWARE ERROR / INTERNAL TARGET FAILURE); this generic classification is a proposed policy, not an ATA-specific sense translation or formal standard compliance claim. Preserve classified prior nonzero IRAM42 and prior result. On ready-good response hook additionally compares copied343C with IRAM43; mismatch sets diagnostic3414.bit6 and follows error path. Restore PSW/ACC/DPTR0/R7 after helper, keep original success D883 and failure CBAD callback tails. No direct alteration of CBAD,5901,D16B,A001,935F, wait gate or other firmware functions. No generation token, ownership lock or IRQ exclusion added. The tested context relation is synthetic, not established physical disk mapping.

## Actual scheduler matrix

Reuse exact prior IU test with explicit scoped edits: all five events, prior flag0/1, both CDB variants, both banks,4 PSW register-bank selections, logical0/1. Original taskfile preparation and scheduling, explicit descriptor events, DCD9 with four poll steps and external TI, ordinary E8/IE byte-latch model. Both full runs exit0, byte-identical result:320 sessions,2624 scheduler/entry turns,818592 translated instructions,62208 ordered reads,81568 writes,12096 UART TX,48384 poll steps.

- 32 ordinary success/no-prior-error sessions retain status GOOD, 16-byte IU.
- 32 actual error and32 timeout no-prior-error sessions now latch26 before original5901 clears diagnostic. 32 explicit wrong-returned-owner sessions now latch26 as well, rather than success. CBAD still runs; DDA4 and DF45 preserve error before IU formation.
- 128 prior-error sessions preserve result23 before status staging, including success, error, timeout and wrong-owner. In these fixtures the original sense renderer emits07/27/00; no replacement by generic26. This is a preservation control, not a claim prior code23 was caused by FLUSH.
- 64 pending sessions remain pending and retain busy.
- 256 completed cases run actual scheduler-selected A58D/A001/935F, no manual response builder, exact staged IU buffer. 224 stage CHECK CONDITION, length34, sense as expected;32 stage GOOD, length16. Stop A5CD after935F, before B69E/tag retirement or physical delivery. 935F itself calls CCAC(0) after copy; the staged response survives, but lifetime through actual hardware delivery/retirement remains an independent gate. The fixture does not model real USB or SATA, actual IRQ delivery, or autonomous command admission.

## Hook scope and register/stack matrix

4512 direct tail cases in both regenerated C lift and separate original-opcode VM, exact ordered XDATA reads/writes, selected VM state and all nonstack IRAM plus PSW/ACC/DPTR0 in C lift. Both bank views/all four PSW banks; all256 CDB opcodes at each hook plus single-guard variations, logical14/15/255, independently selected ATA index vs logical result slot, prior1/2, absent prior slot and stale slot. 4288 bypass cases retain original callback and XDATA output (not timing/read equivalence);112 scoped latch,96 scoped prior preserved,16 scoped success. 177424 lift steps,8816 reads,208 writes, max additional stack7 bytes above caller frame. Two exact runs. No new mutation controls beyond the explicit original-tail comparison, negative guard variants and prior stock FLUSH matrices.

**Known blockers deliberately retained:** 16 success-hook current-selector mismatch cases bypass and retain original success path because the proposed guard cannot establish ownership in that state; this is not a fail-closed solution to arbitrary selector races. Prior flag2 remains unchanged (BOT builder only tests flag1), flag1 with zero slot remains inconsistent, stale nonzero slot with flag0 is overwritten only in scoped failure. No same-owner stale-generation detection. No DPS1 qualification: saving literal DPTR0 is not sufficient for arbitrary DPS1. No nested IRQ, nonzero alternate SP, cross-window mapping, all-path CODE-as-data, native strict E8, actual USB delivery, physical fault or release proof. Scope check adds XDATA reads and stack usage even on bypass, so timing/IRQ equivalence is not claimed. Guard must not be promoted simply because local tests pass. No merge, no hardware operations.

## Reproduction and artifacts

    python3 research/recovery/classic/flush_guard_prototype.py /owner-local/binaries_only.zip /owner-local/extracted-phase16 research/recovery/classic/test_flush_lifecycle_iu_phase16.py
    python3 research/recovery/classic/test_flush_guard_scope.py /owner-local/binaries_only.zip /owner-local/extracted-phase16

Exact Git source/result blobs verified:
- prototype 72e7f7d037098acfcd61f0b8c4f343ebb28a26a3 / 2d535b695a9d6b5d7933c97b16bef431d0b9bd53, result SHA256 a1bdcf106dee944c417aca97a9ab65c103cffd76dbeb69f2fc91000d2478619c.
- scope 11600a625d881da4c68c27ee9e0047c8ace16da8 / 024fdebcdc61b4ce0c5f02dff18b7b613dbceb85, result SHA256 c0fa4783e4e9758011752e9ae7611783f09d888829b999841ab8cf8b5acfeb56.

Combined4832 scenarios,996016 translated steps per full pass, exact repeat; not full-system validation. Rollback by reverting new research files, original unchanged. Next immutable request owner/generation proof with W01/W07/DIAG, guard IRQ/SP/DPS and error lifetime through B69E/B974, independent strict native replay and W08 reviewed CODE placement before even proposing a packed manifest. W04 review generic sense and all other non-data commands. All other Classic tasks remain governed by readiness register; G2 partial/G3–G6 open.
