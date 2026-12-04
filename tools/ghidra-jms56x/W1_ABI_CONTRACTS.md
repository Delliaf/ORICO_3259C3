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

## Concrete mask qualification in both W1 views

Actual restored Ghidra12.2 ALU profile/JDK25.0.5.1 and original W1 code; existing W1ReturnReplay.java and strict native_w1_return_replay.c with current identical pinned native core blobs. Bank1 vector SHA256 da8585a3ffff5a77fe9b06602f299277c7d3ecfb41c48f7bb1044fca67d89ba7,184 cases. Bank0 plan3684 as above. Ghidra processes exit0/import succeeded, every modeled exit/preservation mask passed. Native strict SFR faults are exclusions, not passes or real hardware faults.

| bank | Ghidra cases | Ghidra checks | Ghidra retired steps | native completed | native targets | native checks | native retired steps | strict SFR faults |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|0|3684|972582|23644|3000|198|783000|19096|684|
|1|184|48582|1092|164|11|42804|924|20|

Bank1 strict fault only SFR96 (20). Total3868 Ghidra cases/1021164 checks; native3164 completed/825804 checks/704 faults. Four synthetic seeds per qualified context; checks include unmasked bytes (zero mask), not all are independent assertions of known values. No full-state exact engine comparison here; each validates predicted partial masks. Unknown hardware/SFR semantics remain unknown. Initial negative control picked a native-trapping first bank0 vector, rejected by no-completed-case assertion, not a meaningful mask test. Corrected negative control: actual bank1 entry146F, seed00 PSW bank0, one-vector native run passed (7 steps,261 comparisons), then expected SP A0->A1 mutated only in fixture, native returned failure with explicit register mismatch got00A0 expectedA1. No original bytes modified.

    gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I PRIVATE_CORE PRIVATE_CORE/cpu.c native_w1_return_replay.c -o PRIVATE_NATIVE_RUN
    PRIVATE_NATIVE_RUN PRIVATE_W1.bin PRIVATE_VECTORS.tsv
    analyzeHeadless PRIVATE_PROJECTS w1-abi-BANK -import PRIVATE_W1.bin -loader BinaryLoader -processor 8051:BE:16:JMS56x-W1-alu-experimental -cspec default -noanalysis -max-cpu 1 -scriptPath W07_TOOL_DIR -postScript W1ReturnReplay.java PRIVATE_VECTORS.tsv -deleteProject

Next entry-specific annotations and DIAG CPU projection/callback checks; no full ABI/semantic or release proof. No original/generated contract/vector/trace data committed.

## Ghidra conditional ABI annotations

W1ABIAnnotate.java imports the exact hash-pinned contracts/refusals in either original W1 logical view. Validates original SHA256, profile, row structure, masks, complete qualified/refused bank coverage before any mutation. Adds entry PRE_COMMENT with per-PSW-bank read-before-write, may-write, definite-write, known exit values/masks and preserved free-bit masks. Explicitly identifies refused contexts. No functions created, no inferred prototypes, no changes to CODE; existing comments are appended to if distinct. Actual Ghidra12.2 headless imports: bank0 243 entries/921 contexts changed243, second invocation changed0 unchanged243; bank1 13 entries/46 contexts changed13, second changed0 unchanged13. Both import succeeded and checks of unchanged CODE/function count passed. Negative control added one newline to contract TSV; rejected with unqualified ABI evidence, no success marker. Source SHA256 40fcccc1bfd7fcd896df412a2878b60f5362a8887dff131813ce5ea7caadabe6. No generated project or proprietary output committed. The importer deliberately pins these qualified original contracts; future contracts need requalification and explicit hash update. It does not claim that comments supply executable C ABI or automatically propagate call prototypes.

    analyzeHeadless PRIVATE_PROJECTS w1-abi-annotate -import PRIVATE_W1.bin -loader BinaryLoader -processor 8051:BE:16:JMS56x-W1-alu-experimental -cspec default -noanalysis -scriptPath W07_TOOL_DIR -postScript W1ABIAnnotate.java BANK PRIVATE_ABI/contracts.tsv PRIVATE_ABI/refused.tsv

Current dependency handoffs checked: W01/DIAG 95c2b8d Phase23J.3f and ROM edge audit; W05 ae5968a native recovery scope and callback lifecycle, shared stack and selector context unresolved; W08 b216c48; emulator 65d4c3c second-block startup, strict AB08/SFR85 traps remain. No new physical inference. Next actual callback/CPU projection and strict nested ABI contracts, W2 shared exporter regression and unresolved computed/ROM/IRQ edges. No hardware, firmware, sibling, lifecycle or release changes.
