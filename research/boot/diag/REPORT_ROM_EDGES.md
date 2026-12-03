# DIAG — direct flow closure and W1 SFR callback pointers

2026-12-03, PR14, following READ BUFFER checkpoint 7ffb20e. Exact owner physical baseline hash, W1 transform and inner checks, both W2 copies and text reassembly verified again. Additional 410 orphan instructions validated nonoverlapping and re-encoded. No physical commands.

## Direct control flow

All 11481 decoded direct branch/call targets within 54544 classified instructions are existing instruction starts in the same view (5235/1021/5225 edges for W1b0/W1b1/W2). 38 computed JMP @A+DPTR sites (18/7/13) separate. Closure is conditioned on the prior recursive discovery/classification, not new global reachability or proof Mask ROM absent. No external direct target within this graph. RET/RETI dynamic stack, computed targets, physical overlay/handover, missing code and unknown hardware remain outside this result.

## SFR callback candidates

W1b0 81 immediate high/low pairs written to A3/A2 (36) or B3/B2 (45); W1b1 31 (14/17). Each literal address points at a same-view instruction start (58/20 distinct pair+target combinations). All other direct operand references to these four bytes in the classified views are reads (16/10); not bit accesses, not evidence about physical SFR semantics. W2 zero direct byte refs. 11 exact computed jump prefixes copy low/high into DPL/DPH, clear ACC and execute JMP @A+DPTR: W1b0 AB37/AB49/AB5B from B2/B3 and AC2B/AC3A/AC49/AC58 from A2/A3; W1b1 2575/25F9/2613 from A2/A3 and2740 from B2/B3. No discovered immediate writer targeting Mask ROM. These are software callback pointers in the tested model, not an external debug API. Other known dynamic pointer sources, alternate entries, hardware mutation, interrupt tearing between high and low writes, and CPU execution-bank selection not resolved.

Actual local writer and compatible consumer prefix replay on same synthetic VM, stops BEFORE computed jump and target body. Four PSW banks x EA0/1, DPS0, each literal producer paired with each matching consumer, 2232+472=2704 cases; nested 896 writer initializations, not additional independent case count. All correct DPTR, ACC0, EA preserved, no XDATA writes. No global proof that all cross-product pairs are reachable; no independent Ghidra/native or actual IRQ/ROM mapping.

## W01 bench correlation
Independently reopened original owner trial021 PRIVATE_RAM locally: 37B2..B3=18 15 LE5400 (word217 according to Phase23J.3a), 3752..53=01 00 (word169), 4C00..07 all zero,3FA9..AC=01000000. 3600..05=220345007800,3414..15=0000. These match current W01 handoff; retained IDENTIFY buffer and advertised VPD discrepancy, non-atomic, actual transaction/port provenance still open. No raw capture published. W01 already owns producer chain; coordinate event observation rather than reimplement.

## Reproduction
    python audit_rom_edges.py /owner-local/Phase16 /owner-local/verified_flash.bin
Two exit0 runs, exact JSON comparison. Source SHA256 4a680357335ecaa1ac20cc5a22167f4171fa8b0b877d91180b608c4138605b2a, tested blob 9044a0bb3e611a33734b4f708aa55fedba1e6fe8; full local result SHA256 925700b6e28e3f8f9a3d8d0eeb73c746c481f6a5995858316c7a3bb3a50d8627. ROM_EDGE_RESULTS.json compact. No full dump of ROM or direct CPU read discovered. Next resolve remaining computed/stack targets, inspect physical CODE view and qualified hardware boundary; no speculative MMIO sweep or mode change. No lifecycle action or release. Parent 7ffb20e47f07203a638fd0f3486439032f5ce50d.
