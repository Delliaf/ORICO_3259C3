# GHIDRA — four original W2 post-5AE6 control boundaries

Existing GHIDRA PR #21 / issue #20, dependent on exact technical checkpoint d6edea2c8bfba43531a60462b19148a702c0ffc8. Source is owner-original read-only W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, classified instruction starts, original P-code and raw control-flow exports. No firmware patch, CPU target C recompilation, disk or hardware operation.

Four previously unreviewed conditional **continuations after exact original LCALL 5AE6 (12 5A E6)** were identified at W2 CPU addresses 6A80 -> 6A83, 771A -> 771D, 7A12 -> 7A15, D232 -> D235. Their incoming original edge is a **barrier**, not an ordinary proven RET. The trampoline has computed return/indirect destination context. Do not claim execution reaches the next byte after LCALL, real callback completion, or any of its following branches. Two later continuation blocks happen to meet the ordinary RET-shape heuristic, but their actual call-frame and helper side effects are still unknown and are **not** promoted into new callable functions.

Read-only original saved Ghidra P-code indexed review for each continuation, preserving exact original instruction/edge membership and stopping at opaque helper, computed or RET boundaries. Previously pinned W2 29,254 structurally reviewed starts included the new 95 original arithmetic-table LJMP stubs; every newly reviewed instruction start is distinct from that previous union.

| Original LCALL site | Conditional continuation | New distinct instruction starts in reviewed union | Scope |
|---|---|---:|---|
| 6A80 | 6A83 | 6 | Review-only, opaque helper |
| 771A | 771D | 5 | Review-only, computed/RET boundaries |
| 7A12 | 7A15 | 1 | Review-only, RET-shaped beyond unknown helper |
| D232 | D235 | 3 | Review-only, RET-shaped beyond unknown helper |
| **Total** | **4** | **15** | **No new callable C** |

Overall GHIDRA structural unique classified starts: **53,784 -> 53,799 of 54,544 (98.63%)**. Remaining **745**. Source reviewed twice against original byte data, producing byte-identical private original P-code review and aggregate files; no generated C or native/Ghidra replay for the post-call context is asserted. The separate 760-case actual native/Ghidra original arithmetic-table replay is evidence about *table dispatch only*, not any of these four call-return paths.

Owner-private reproduction:

    python3 -B w2_trampoline_postcall_review.py GHIDRA_SCRATCH --out NEW_PRIVATE_RESULT

Only source and sanitized result published; original per-instruction P-code, raw CFG and CODE remain in assigned GHIDRA role scratch w2-post5ae6.8CroFe/result. Formal AUDIT, target ABI, ROM, actual USB/SATA IRQ/DMA, data persistence and release gates unchanged. W01/EMU/DIAG can use these four exact bytes as **context questions**, not as proven live callback return behavior.
