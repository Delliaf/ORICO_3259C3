# GHIDRA — provenance register for the remaining 745 original classified instruction starts

Existing GHIDRA PR #21 / Issue #20. Technical predecessors d6edea2c8bfba43531a60462b19148a702c0ffc8 (original W2 95 computed table stubs and 760 independent native/Ghidra executions) and four post-trampoline original P-code review starts.

This register is a **negative-evidence triage**, not new structural coverage. It computes the union of **all previously pinned owner-original ordinary, conditional, partial, direct/conditional diagnostic C, refused original CALL/JMP P-code reviews, 95 W2 proven table stubs and 15 W2 post-helper conditional continuation** starts. Every prior C/review plan hash and original CODE/view identity is checked before computing residual sets. Original decoded instruction start does not imply machine execution; no missing functions are invented from isolated RET, orphan-code, 8051 vectors, adjacent bytes or lack of a direct incoming edge.

| Logical original view | Classified starts | Structural reviewed | **Remaining** | No classified direct inbound in original CFG | Separate contiguous residual runs |
|---|---:|---:|---:|---:|---:|
| W1b0 | 20,911 | 20,397 | **514** | 85 | 71 |
| W1b1 | 4,270 | 4,133 | **137** | 27 | 22 |
| W2 | 29,363 | 29,269 | **94** | 16 | 15 |
| **Total** | **54,544** | **53,799** | **745** | **128** | **108** |

All remaining original classified starts with incoming edges have incoming edges only from **other not-yet-reviewed starts**. No remaining instruction has a previously reviewed *direct* source successor in this fixed CFG. This does **not** rule out indexed JMP, Mask ROM, hardware vector delivery, stack-induced return, dynamic callbacks or code-as-data jumps. Missing direct edges are not proof that firmware never executes the block.

High-yield unreviewed contiguous original groups (address is original logical CPU CODE, never raw flash offset):
- W1b0: 792A (30 starts), 9D22 (22), 467D (21), 9920 (21), A3B8 (19); require W1 original call/ROM/stack/indirect-reference provenance before function extraction.
- W1b1: 1AF8 (35 starts), 2614 (16), 16DD (12), 23DE (12), 17E0 (7); preserve isolated RET and W1 secondary-stage special-frame ambiguity.
- W2: B748 (22 starts), C922 (19), D042 (13), BA4C (12), CD24 (9); some have no classified direct incoming and may depend on original computed/call context.

The original 8051-classified CODE includes potential vector-pattern LJMP starts at W1b0/W1b1 0000,0003,0013 and W2 0000,0003,000B,0013,001B,0023,002B,003B. These patterns are ISA-oriented research leads, not proof of actual JMS561U silicon interrupt wiring, Mask ROM routing, silicon reset delivery or execution under observed owner hardware. Treat hardware vector semantics as **unresolved**. The private root list retains every one of the 745 exact addresses and inbound classification, but only the sanitized counts and limited priority examples are published.

Repeat owner-private scan:

    python3 -B original_residual_code_triage.py GHIDRA_SCRATCH --out NEW_PRIVATE_RESULT

A second exact original input run generated **byte-identical private per-view residual inventories and aggregate result**. No additional C or source semantic tests are claimed in this stage. Original CODE, detailed incoming edges and per-instruction private root lists stay in role scratch residual-triage.uw8Sa8/result. Project-level result 53,799 / 54,544 = **98.63% structural review**, not source equivalence; still 1,449 ordinary rooted C candidates plus 439 separately labelled diagnostic C fragments (266+173) and only 20 independently bounded generated-C software IRAM-effect-qualified W2 bodies.

Recommended handoff questions:
- W01 / GHIDRA: what exact original CPU call, computed selector, return frame or ROM vector can reach the listed W1b0/secondary islands without a forced new root?
- EMU / DIAG: does an independently instrumented actual original firmware path reach any listed W1/W2 entry under non-destructive synthetic input? Record exact predecessor PC, bank/PSW/stack, and events, not just a possible jump-table signature.
- CLASSIC / W08 / AUDIT: do not infer physical media behavior or firmware safety from structural percentage, vector-like bytes, or synthetic original emulator success.

No user production HDD, flash, firmware, physical safety or release gate was touched/closed.
