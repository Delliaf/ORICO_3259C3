# Original CODE-as-data local replay checkpoint (W07 #20 / PR21, 2026-12-03)

Parent 5e854de08138d15dcc557349df45505f9177eb02. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged. W01 b50d1711e05384ceff357654db0388ac3b258925 Phase23G: local RW/deferred record retirement, 64 unresolved producer prefixes, no physical arrival. W08 c3185b2348502ee0ae3dae1343b8658ede132795 W08.18: same previous W2 Hybrid spans + W08.17 three W1b0 extents; no new edits to audit. Joint CODE mapping/IRQ proof open. W05 32c75be5, emulator 3f9584fa unchanged at dispatch. No hardware/firmware, sibling or lifecycle operations.

## W1 actual local caller prefixes and UART gate

New code_data_w1_replay.py uses exact owner-local archive and backup identity checks from code_data_crossview.py. Instrument pinned Phase10 VM MOVC, synthetic UART ready bit99, supply explicit XDATA gate E7E4 (W1b0) or D265 (W1b1). Each known literal prefix and wrapper context (152/93), four PSW banks, two IE values, gate zero/nonzero; execute original instructions from prefix through logger RET/known caller continuation. Check every ordered CODE read and UART SFR write including LF->LF+CR; no reads/writes if gated; check IE and bank unchanged. Tail cases stop on RET. W01 VM has separate return stack and bit storage, not real SP/bit alias proof; readiness and gate not observed hardware; not independent of W01. No unknown indirect/IRQ/root exclusion.

| View | Cases | CODE reads | UART writes | Unclassified raw entry matches |
|---|---:|---:|---:|---:|
| W1b0 |2432|24816|12456|0|
| W1b1 |1488|21112|10664|13|

All 13 W1b1 raw entry matches start inside recovered instructions, not new decoded call boundaries; alternative decoding not excluded globally. Two owner-local runs identical, exit0. Python3.13 compile PASS. Source SHA256 fb11bccd36d4e4eda727eee79a0f720b681b1620bdabbe6a66a41cb7a790241d, ATL copy identical. No owner-local inputs/strings/trace committed.

    python3 code_data_w1_replay.py /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip /owner-local/binaries_only.zip

Next independent Ghidra W2 P-code graph and original caller replay; retain unknown domains.

## W2 independent Ghidra original replay and conservative graph (2026-12-03)

Existing coordinator ATL, dedicated W07 Ghidra 12.2/JDK25, ALU profile installed in that toolchain only. Pinned original retained ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, E0 parser efef63b5e3ddb0b6d5336c26baa075a906a6c629, W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54. Both W2 logical views identical per prior verified cross-view audit; this run imports bank0 only. Reused the already retained original archive, never uploaded it. Initial hidden-directory path rejected by Ghidra; renamed own scratch and reran successfully.

Actual ExportFlowPcode regenerated 25590 instructions,48188 bytes,299982 ops,28221 edges,0 conflicts,11 unresolved. Exact previous TSV hash cf9ba0ee531811ac3da975aa957f6ca482274682f1792e01ac57f5d5fdb31c2c. Previously unrun optional code_data_audit.py graph mode exit0, report SHA256 862132afd6732529861661c61148c73e514c77388c3d49f9d5d88b2a850f4d42. 204104 contexts,246882 updates,0 dropped invalid DPS. **All 43 site domains are TOP (65536)** in this conservative graph including 8 absent candidate sites (5ABF,5AC4,5AC9,5ACD,5AD6,5ADC,C979,C981); no extra raw CODE load sites. This does not invalidate the 41 *conditional catalog* domains, but none proves all-path safety. 28 helper edges: two unqualified roots,25 direct pre-call contexts,one unqualified tail DAF6. All ten generic-read pre-call unions TOP; 13 AB1C direct pre-call domains finite,228E/23DA TOP. Post-entry effects, alternate roots and interrupts not excluded.

CodeDataReplay.java actual original instructions, Ghidra P-code EmulatorHelper, exit0 and import success. 18 literal UART caller prefixes (calls and tails), four PSW banks, two SP, two IE states, DPS0:288 cases. Four more DPS1 cases from actual prefix 2440: selected DPTR1 points to other known string rather than the immediate pair; exact read/return checks pass. This is a local conditional counterexample to assuming literal prefix alone bounds effective MOVC source, not proof DPS1 is reachable in the live caller. 104 helper local-entry cases (13 candidate addresses x four PSW banks x 59F7/AB1C), synthetic incoming registers/return frame, checks exact CODE address and value, generic return ACC or copy destination. These include existing replacement regions; no global caller reachability proof. UART readiness explicitly modeled at DCD9; not physical UART or interrupt proof. Total 396 cases,3764 CODE reads,3656 UART writes,46652 steps,62876 checks. Source SHA256 e6bce26b431da839e000f0f6fb592dca3efdabc84c72e8b1210f14b043a2eed2. No firmware patch, no independent native replay of these new cases, no original bytes committed.

Reproduce using the pinned original W2 segment and prior CONTEXT_FLOW.md exporter workflow, then:

    python3 code_data_audit.py PRIVATE_EVIDENCE PRIVATE_REPORT.json --w2-code PRIVATE_W2/segment-0.bin --pcode-tsv PRIVATE_EXPORT/pcode.tsv
    analyzeHeadless PRIVATE_PROJECTS code-data-replay -import PRIVATE_W2/segment-0.bin -processor 8051:BE:16:JMS56x-W2-alu-experimental -noanalysis -scriptPath W07_TOOL_DIR -postScript CodeDataReplay.java

Retain full TOP for unknown paths. Next map the eight missing MOVC instruction candidates without treating them as reached roots, separate graph coverage and per-entry ABI, then generic-pointer producer and IRQ/indirect closure. W05 E1/E2 and W08.18 replacement safety remains open. No merge or release authorization.

## W2 separate orphan-candidate graph coverage (2026-12-03)

Main unchanged af824d57fcc004bfb7fdcfd5e55e2f842b1e840e. W01 b50d1711e05384ceff357654db0388ac3b258925, W08 c3185b2348502ee0ae3dae1343b8658ede132795 unchanged. Latest W05 19ec97a5bb47f2e208ebb3f80b331e22ebc7016a ingress/error ownership handoff: no new edit spans; inconsistent inputs unresolved. Emulator fcd1f541b8dca36e34b01653a0287e43b119eacd E4A-W2-240B-PIO: two original startup transactions, 30 reset-origin cases, next DCD9 UART and 5A93 selector. No physical proof or new CODE safety.

New MovcCandidateCoverage.java verifies original and prior graph hashes and explores two bounded explicit candidate roots 5AB9 and C96A, stopping at known graph boundary 5AE6 and region end C98E. No old graph byte overlap, no implicit promotion to reachable roots. Actual Ghidra run exit0 / import succeeded: 52 instructions,81 bytes,646 P-code ops,57 edges,3 external unexpanded,1 computed unresolved,1 terminal. All eight previously absent MOVC instructions confirmed with actual CODE LOAD P-code; no extras. Original bytes hash unchanged. Combined *inventory* coverage 43/43 W2 MOVC, 25642 unique candidate instructions; not a merged execution graph. All-path TOP unchanged. Source SHA256 a5d862940eb5701ce2a8e57ef548b0a319a12f1a9a268980ede86543b1293f6d; private output TSV SHA256 c00ca7669ab3b2f30dfaf61a140877070dab8ce735aef5ff08f31c3d3cc0106c. One actual run only. No raw image or generated graph committed.

    analyzeHeadless PRIVATE_PROJECTS movc-candidate -import PRIVATE_W2/segment-0.bin -processor 8051:BE:16:JMS56x-W2-alu-experimental -noanalysis -scriptPath W07_TOOL_DIR -postScript MovcCandidateCoverage.java PRIVATE_EXPORT/pcode.tsv PRIVATE_CANDIDATES.tsv

Next W2 computed selector 5A93 and UART startup cross-engine checks, actual helper caller provenance, W1 shared tails and individual ABI, preserve unknown IRQ/ROM/physical mapping. W07 not complete.
