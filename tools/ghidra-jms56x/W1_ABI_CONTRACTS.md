# W1 conditional individual leaf ABI contracts (2026-12-03)

W07 #20 / PR21, parent f30f95f939a06bfb5ed64e68b4fd978b68d47976. Same verified baseline, both W1 raw graph hashes and live dependency handoffs as W1_SHARED_REGIONS.md. Native core exact three blobs as GENERIC_POINTER_CONTRACT.md. New w1_abi_contracts.py uses existing Leaves and independently tracked micro-P-code read-before-write/definite-write and free-bit preservation analysis from abi_contracts.py. Each call target, separate entry PSW bank, one modeled DPTR, synthetic SP=A2 with intact frame at A1/A2, 13 locations ACC/B/PSW/SP/DPTR/R0..R7. No common calling convention, physical SFR/page/IRQ or C parameter inference. Acyclic complete normal-return leaf subset only. Unknown effects/stack integrity/inventory disagreement fail closed. 13 existing synthetic regression checks PASS; Python compile PASS. Two identical complete output directories per bank.

| bank | direct call targets | leaf entries | qualified contexts | refused contexts | register rows | full free preservation | known output | may read before write | may write |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|0|598|243|921|51|11973|8075|1993|2827|3898|
|1|111|13|46|6|598|423|93|117|175|

Excluded bank0 355 targets (53 call/special exit,1 cycle,215 external store,84 unmodeled output,2 unsupported P-code); bank1 98 (25,1,50,22). Not all normal entry regions or all caller contexts. Contracts TSV hashes b0 5971ff7732ed3f4585b71d22e9fdbddab382010666d7172e2c5cd0dc37c77d9f, b1 493f3bca2ba87371060fd73257e7d327d8699b7d5be6e1213353b80ddccdefbb. Summary hashes b0 4b7c2668c1f7d4dd27ebdcc6de5d7a372187439cbaa602360bc875a6f159e86a, b1 779589ed50ce137821a41beba8154c6c487f8c3ff2855f69784f3851b2f9c532. Source SHA256 5f8d503edde47a30231aeb87e6cdd7e26fe7f8245c464de1ba89ac7a674988e0.

New w1_abi_vectors.py combines proven free-bit preservation and exit masks for four concrete seeds per qualified context, rejects conflicts, uses existing W1ReturnReplay and native_w1_return_replay. Bank0 plan3684 cases/243 entries SHA256 04acc1a3bfbc4723d2f5d9a7f94c39342eb1f15addd6d0286dbcf918e8bc2ac1. Native bank0 actual run3000 passed/198 targets/783000 mask comparisons/19096 retired instructions; 684 strict SFR traps (94:32,96:80,97:48,9B:492,9C:16,BE:16), not passes. Native strict core unchanged. Bank0 Ghidra pending, bank1 vector/replay not yet run at this checkpoint. Vector source SHA256 6e071f3e840f4db5fd1046bb6497bdd771166cc4d55d98b026c315c4dcf55c8d. No original, P-code, contract/vector contents or raw traces committed.

    python3 w1_abi_contracts.py PRIVATE_W1.bin PRIVATE_GRAPH.tsv PRIVATE_ABI --bank BANK
    python3 w1_abi_vectors.py PRIVATE_W1.bin PRIVATE_ABI/contracts.tsv PRIVATE_VECTORS.tsv --bank BANK

Next finish both Ghidra and native mask replays and negative controls; integrate qualified entry-specific annotations without treating read-before-write as function arguments. No hardware, firmware, sibling, lifecycle or release changes.
