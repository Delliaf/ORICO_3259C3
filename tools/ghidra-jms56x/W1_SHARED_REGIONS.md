# W1 shared-tail entry-scoped planning (2026-12-03)

W07 #20 / PR21, parent b8b58bad93901deda864758dfd6f948ab83429d4. Current main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged. Coordinator recovery7374089800. Same verified owner original ZIP as GENERIC_POINTER_CONTRACT.md; pinned E0 parser efef63b5e3ddb0b6d5336c26baa075a906a6c629, W01 Phase12/13 evidence 205f39661faeb761c238b75e47b43b8e4801e534 and existing W1 ordinary symbol evidence pins. Both decoded W1 logical views match prior exact hashes. No physical bank/ROM mapping inference. Latest W01/DIAG fff76e89dc439b81a7db73457402e37151695c71 Phase23J.3c / ROM_EDGE, W05 47068e058068de79b4186fde48c80f9bb6aed3d0, W08 b216c487bacf16ff210628dc8c9d330964755ab9, emulator e37b0c577007321abdce58a695bd15923026ea82 consumed. DIAG direct edges inside classified views, remaining computed JMP and callback context unresolved; literal callbacks are not proof of actual IRQ/physical ROM.

Actual restored Ghidra12.2 W1 ALU graph runs exit0/import succeeded. Bank0 19699 instructions,39962 bytes,224004 ops,23187 edges,15 unresolved,0 conflicts; graph SHA256 7536ad8f88fecca1b970e6fc4be36af2b9913ab3df3e690931f55e6c23fd9750. Bank1 3669 instructions,7518 bytes,37281 ops,4219 edges,7 unresolved,0 conflicts; graph SHA256 6ed88a16b33c44a7e49cbe2446add36fe2ebafe3e2f18f0a97fdac1790c4d661.

New w1_shared_regions.py verifies original and raw graph identity, reuses exact ordinary partition algorithm with labels from original generated ordinary plan (fragment labels excluded), checks ordinary bodies unchanged. For cross-entry/overlap rejections, use existing entry-scoped region() from shared_regions.py. All nodes require a graph path to ordinary RET, not proof of termination. No invented call/return, no global ownership, special/unresolved/no-RET entries not reclassified. Two identical complete planner output directories per bank, prior eight synthetic graph groups PASS and Python compile PASS.

| bank | ordinary entries | ordinary unique instructions | shared-tail candidate entries | region memberships | combined unique instructions | multiple-owner instructions | remaining rejected |
|---|---:|---:|---:|---:|---:|---:|---:|
|0|447|5119|161|4777|8210|944|4|
|1|86|1773|34|358|1916|144|2|

Bank0 plan SHA256 b50aed7884c433ea83427f5cd4a40c01f2bde07fa6ebbbc0bb029b362ea47ac0; summary520f746cf4900e773c9e048eab1ca0ee32c6c461e8d27ff9291e3ca397aaf017. Bank1 plan0c162b3083cd3673e5fd8d078aecfd95a302a32f52862910b70405455bf9ec7e; summary60bedad67caf041efd536542cd1f6fe1dffab79cfd6871bee0a4c747927727dd. Source SHA256 75e3bf1d6972e5137384cc29802d0ea5b76e35b53bf3ce703e9c752c1a5f2aaf. The six remaining rejections: bank0 two no-ret, one special-continuation, one unresolved; bank1 two no-ret. All 195 cross-entry candidates accepted as entry-scoped plans, not 195 new disjoint functions. 3234 additional unique candidate instructions across two views. Decompiler/structural verification running separately, not yet qualified. No raw image, generated C or graph committed.

    python3 w1_function_plan.py PRIVATE_W1.bin PRIVATE_GRAPH.tsv PINNED_EVIDENCE PRIVATE_ORDINARY --bank BANK
    python3 w1_shared_regions.py PRIVATE_W1.bin PRIVATE_GRAPH.tsv PRIVATE_ORDINARY/functions.tsv PRIVATE_SHARED --bank BANK

Next actual entry-scoped decompilation in both W1 banks, structural verifier, then individual ABI and DIAG projection. No firmware, hardware, lifecycle, sibling, merge or release actions.
