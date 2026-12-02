# CODE-as-data cross-view checkpoint (2026-12-03, W07 #20 / PR21)

Parent 86bf70e6019388d5a821d055bfa9963be3306ea6; main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e governance and board read. Owner visual JMS561U, no inferred physical MMIO. Coordinator #17/PR34 recovery verified, assigned w07 tree, no lifecycle/install/sibling writes.

## Inputs and results

Owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, two matching raw reads 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, header match. Verified W1 transform/inner checks, decoded archive identity, W2 equality, all view hashes. Outer CRC not revalidated in this script. Exact re-decode W01 archive listings and orphan extents, disjoint ranges; 54,544 recovered boundaries (20911/4270/29363), 16/3/43 MOVC (W2 identical). Not independent Ghidra graph or complete reachability. Five W1b0 inline constant and six switch blocks, conservative extent; W1 local literal sets 8/1. W1 UART 9CEA: 148 direct edges,152 literal contexts incl wrappers,1522/1395 first/reread union. 2114: 91 edges,93 contexts,1342/1256 union,13 unclassified raw matches. Neither has unresolved known direct contexts. W1 full conditional unions 2231/1358. W2 D6EF/D8B3: nine known literal contexts each, MOVC D6F4/D8B8 unions129/97 addresses incl terminators. No unclassified raw matches/external direct interior edges at these W2 entries. Conditional on prefixes, normal UART return, no IRQ/stack alias, W2 DPS0, same logical mapping. No all-path proof. All unknown contexts retain TOP.

Optional hash-gated prior W2 catalog merge: 41 sites,1741 union addresses; 5A0E/AB2E still lack finite catalog domains. W01 426a01a740a3f69d1535d9b00d33c1b37feeaa66 Phase23E.1/.2 DIAG6k/6l; 94da6fcd961a3fb2e046b164392eaa4600c2d893 DIAG6m/7d; 993e26303cd505adccf361b412481798df9e92dd Phase23F reviewed. Local W01 witnesses (654F reads instruction bytes5901..5903,03E1 preserves pointer, mutable descriptor pointer) not global domains. DIAG6l reject cleanup not host disclosure. Prior39 conditional sets carried over, not newly proved exhaustive. Emulator 3f9584fa8356ab3024f0287089d49bb3c00d7a17 reaches logical240B, next2428->D847->DEDE/714C trap, not hardware.

## Current candidates

W05 32c75be5a7bdc2a5d6b2b465713b32e48f0e5a40 includes E1/E2 ABFF..AC16. Per W2 bank, reserved/declared changed: EXP02 7/5, R1 9/6, R2 15/9, E1 33/26, E2 33/29. All zero finite intersections, original preconditions PASS in separate local checks of transcribed manifest fields; no packed image comparison. W08 301b0f3a28e687f089ebc8f0eb3fabf6dde82de4 W08.17 W1b0 ACD0(11),A999(23),A5D4(35) all zero conditional overlap; W08 reports 5/15/21 changed bytes, not independently linked. W2 source blobs unchanged from W08.15, all seven prior reserved profiles zero intersections with 1741. No cross-window mapping proof. Schema2 manifest checks exact original bytes, bank/offset, overlap, reserved vs declared changed byte ranges; no approval.

## Reproduction

    python3 -m unittest -v test_code_data_crossview
    python3 test_code_data_audit.py --evidence /private/pinned-five-csvs
    python3 code_data_crossview.py /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip /owner-local/binaries_only.zip /owner-local/crossview.json --catalog-evidence /private/pinned-five-csvs --manifest /private/manifest.json

Python3.13 owner-local original static run exit0 without optional merge/manifest; separate actual baseline preconditions and W1 extent checks PASS. ATL four new and fifteen prior groups PASS (all exact CSVs incl negative controls); merge tested separately with sanitized actual W2 site/range metadata. Full optional CLI not run in one environment; no new native/Ghidra replay. Source SHA256 986eaf25fcb2d392f49ab657cc9374cb7f34a6942e6e4ef9f64232adef077969, tests d34549cf2026d1b6719fa8343eb926e364bcf40275a6d9d9e11cf1bbae25affd match local/ATL. Original-only JSON SHA256 8c0f00139bb7ae95620f8f404beaa6fa65547bc53362f71bf520d9eb63d19dbc. All original/archive/generated data outside commits. No firmware, hardware, CI, merge or release.

Next actual Ghidra caller flow, UART return/DPS/bank contexts, 5A0E/AB2E producer/consumer ranges and indirect/IRQ coverage, reconcile Ghidra candidate graphs against W01; then W1 shared entry/ABI and W2 240B startup. No global exclusion of CODE aliases yet.
