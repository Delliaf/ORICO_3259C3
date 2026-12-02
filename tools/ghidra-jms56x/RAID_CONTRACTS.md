# W07 W1b0 RAID descriptor and transfer fragment contracts — 2026-12-03

PR #21 / #20; parent 0ad6e2b2654a0d7f4f6686966fc7be5131bd762d. Main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e and README/STATUS/ROADMAP/findings/architecture/workflow read. Live W01 Phase23C/DIAG2h 081ee6a128e5bce2f8220328209b3e02d3e0b9f6, handoff blobs 5081914fa5ad94655d62f99481fe0981b1dfc39a and 4baefd26fc5550d6cc3811783b096db1cee79c1c; earlier RAID report 5810a210194270e3f05d094c81fcebd58da88b60, independent C projection ddd70e8210da3a8f10c5b3a242fb513a891e3945 read. E4A STARTUP 9a2e11989e153f89d28786cb4c50614d361ae97a and W08.14 8c980dbede547b9edfe413675d2d1d0435f0a213 (report d61bc29f68b4f9d8dc541698235c5456206a8db5) consumed. No new W08 replacement requested; no change to W08 qualification. Scope tools/ghidra-jms56x only.

## Inputs and boundaries

Prior lab lost after disposable reset. Restored in own /workspace/w07-raid-0ad6e2b in already-running orico-w01-phase21, no sibling edits, restart or package installation. Owner retained ZIP pin 02e86fadfa8a4565642de6768beb4f3325f31f56 verified SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, pinned E0 parser efef63b5e3ddb0b6d5336c26baa075a906a6c629, W1b0 logical payload SHA256 1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac, length44540, context SHA256 02d8cc88cb29eb0755025b4e3719534a000bb7448025a6c4f9434de7be93c19a. Pinned bootstrap Ghidra12.2/Temurin25.0.5.1+2, W1 ALU profile dynamic bank, flat DPTR. Native ABI15 core from exact E4A STARTUP pin, cpu.c 869e3277aa83a5784eafd71ac6482cec049865c9, cpu.h 7b5c698ab8d9ae2db1d7fd9789f89308b749de8a, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Original CODE unchanged, no physical mapping assumption.

A: actual original W1b0 caller staging4330..4335 writes IRAM29 to logical XDATA EC81, LCALL4336->7857, ordinary RET7929 returns4339. Prior cache gate432E not executed in this test. 7857 reads descriptor index from EC81, selector from EB3D+index, source pointer IRAM43:44, optional tail pointer46:47, SFR92 fill and bit84 (SFR80 bit4); field selection XDATA EAE4+index. No formal Rn arguments or semantic return proven. Output base E5A4+60*selector, initializes 40 spaces and 20 fill bytes, packs byte-swapped text and optional tail. Caller-prefix and nested call effects are included. B: no physical descriptor transport or out-of-domain pointer/selector proof.

A: 72C6..72F6 is a fragment inside collector7218, NOT an independent RET routine. Original branch72C4 enters on nonzero F7A3 after F781 check, fragment ends SJMP72F5->72FA; predecessor gates and whole collector iteration not executed. Inputs SFR9B (context), 9C (slot), B6 (mask), logical XDATA E78C and BE32 counter EAB8+4*context. Writes F781=1, E78C OR mask, FE/FF little-endian pointer (DE00+512*context+64*slot)|1, FC84=40 FC85=00, increments counter modulo2^32; IRAM39:3A intermediate address. No new transfer engine or actual completion assumed. No generic C prototype applied to fragment.

## Actual Ghidra replay and independent oracle

RaidContractsReplay.java executes original instructions, records actual LCALL targets, tracks stack peak and exact exit, rejects paged MOVX or accesses outside explicit fixture, captures all 256 IRAM bytes and selected registers and final XDATA. All four register banks, SP5F/A0, contexts0..2, seeds00/01/35/FF. Descriptor: selectors0/5, tail off/on, 384 scenarios. Transfer: all slots0..7, 768 scenarios including counter wrap. Native/physical SFR side effects are not simulated; Ghidra SFR RAM seeded explicitly where used. No IRQ.

| Mode | Cases | Steps | Ordered writes | Reads | Peak stack delta |
|---|---:|---:|---:|---:|---:|
| 4330..4339 |384|1018560|35136|44064|6 (includes original call)|
| 72C6..72FA |768|82944|6144|3840|4 (additional within caller)|
| Total |1152|1101504|41280|47904| |

All complete, exact continuation and net SP0, PSW bank unchanged. Descriptor range1181..5241 steps, transfer108 each. Descriptor nested calls 5834/583A/58BA/5915/7C4E/A826 plus7857; transfer184D/19AA/1A5A/1A67/2064/7C9D/7CA9/AD65. Stack sample excludes any IRQ or pre-existing caller depth, so not global stack qualification.

verify_raid_contracts.py independently regenerates fixture and expected writes/final memory from high-level bounded descriptor/transfer algorithms (informed by W01 report), verifies read values against replayed fixture and exact write sequence, pointer and final DPTR for transfer, full row inventory and stack peak. Captures union of changed IRAM bytes and callee set as private machine-readable contracts.json. Read check is consistency, not independent derivation of exact read order. Full register/IRAM state captured, but oracle does NOT prove every register/IRAM value, clobber list is observational. Descriptor mode FE/FF output columns sampled without seeding because not used by execution; Ghidra emits uninitialized-read warnings at output capture after4339, those columns are not validated or claimed as preservation evidence. All other stated checks passed. No universal ABI, parameter typing, independent full-state native equivalence or W01 C/SDCC rerun.

Actual Ghidra PASS cases1152 steps1101504 checks2294501, import success; oracle PASS cases1152 writes41280 reads47904. Private trace SHA256 e98e8c319a0eab3de374f853ba89307c5003585b9f1b542f9e2e62ee7cbaef13.

## A — strict native prefix boundaries

native_raid_strict.c uses unmodified ABI15 EMU_FLAT, 48 fixtures per mode, total96, no broad SFR allowance or bypass. All stop with expected unsupported SFR read; native fault leaves CPU IRAM/SFR/PC and bus counts unchanged at the failed instruction. Prefix side effects retained, NOT complete cases:
- Descriptor CPU788F MOV A,92 traps SFR92 after45 XDATA writes (EC81, four pointer staging writes, 40 spaces) and6 reads; stack SP+2 (7857 frame remains), final20 bytes untouched.
- Transfer CPU AD69 ORL A,B6 traps SFR B6 after1 write F781=1 and1 read E78C; E78C unchanged, SP+2 (AD65 nested frame remains). Later SFR9B/9C/FE/FF not reached in strict replay. No proposal to globally permit these registers. Scoped model and independent replay needed if emulator stream chooses to implement them.
- RAID_STRICT_STOPS_PASS cases96 successful_prefix_steps38592 expected_sfr_traps96, exit0.

## Reproduce

With pinned original W1b0, native core and isolated JAVA_HOME/PATH/JAVA_TOOL_OPTIONS:
    sh test_raid_contracts.sh "$G" "$W1B0_CODE" "$PINNED_NATIVE_CORE" "$NEW_PRIVATE_OUT"
Actual unified wrapper exit0 RAID_CONTRACTS_FULL_PASS: strict boundary harness, regenerated profiles, second Ghidra matrix, independent oracle and exact prior trace hash. Source blobs verified:
- RaidContractsReplay.java 64269ab6c9d480e48152fd2d0b2030a1b07027fc
- verify_raid_contracts.py ca6878425b927c72c4b826b9c3fded7b9e51a33e
- native_raid_strict.c 24f7df968aac1bba5b890fc4b80e89cd3714c2b8
- test_raid_contracts.sh 2282492a8a120a9a4bacc28e6951404a303c2326

Next: prioritize actual EC1A/AD44 two-node callback and W2 foreground startup/USB-SCSI graph per live W01/ABI15; compare W01 54544 exact classification inventory when available. Resolve scoped SFR effects with emulator before claiming complete independent RAID replay. W1 individual decompiler overrides, W08 next candidate helper contracts, global IRQ stack still open. No original/derived traces or pseudocode committed, no firmware, hardware, sibling, CI, resource, merge or release changes.
