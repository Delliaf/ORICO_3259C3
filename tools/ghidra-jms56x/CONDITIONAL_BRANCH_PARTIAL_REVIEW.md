# GHIDRA — 25 refused original conditional branch destinations, P-code bounded

GHIDRA Issue #20 / PR #21. Continuation after conditional branch diagnostic Ghidra export d29b388ecebfe64e708e03ef8eefad16d18aa25f. Original classified W1b0/W1b1/W2 conditional branch destination roots refused as ordinary C due to no-return-path, nonordinary terminal, or special/unknown CALL. These are **non-executable P-code structural reviews** with original raw CFG provenance and no guessed continuation, ABI, computed jump, firmware or hardware meaning.

Only prior pinned original classified CODE and previously validated exact 173 diagnostic C fragment original plan hashes are used. Previously selected 198 exact original conditional roots independently rediscovered from real instruction bytes. Of these 173 already had actual original Ghidra C diagnostics, leaving 25 refused. Their first original P-code operations and exact successor offsets/terminal labels are recorded as owner-private review rows; RET and computed endpoints remain explicit and are never forced into normal RET functions.

| Original view | Refused conditional target roots | New distinct original classified instruction starts | Review memberships |
|---|---:|---:|---:|
| W1b0 | 20 | 258 | 3,128 |
| W1b1 | 2 | 6 | 10 |
| W2 | 3 | 12 | 42 |
| **Total** | **25** | **276** | **3,180** |

No infinite loop is silently turned into an ordinary C body; these 25 finite review closures retained exact computed / RET boundaries. Full second independent exact original P-code review yielded **byte-identical private review JSON and summary for all three views**. No new Ghidra C or native execution in this follow-on review stage; original CODE and P-code exports unchanged.

Cumulative exact structural classified-start coverage: **53,689 / 54,544 (98.43%)** with **855** instruction starts outside present reviewed union. This includes previously marked conditional/direct-jump diagnostic C fragments and partial P-code-only regions. Original ordinary rooted C candidate count remains **1,449**, source-level independently original/Ghidra/native-qualified C count remains **7**, and new callable functions or source-level semantic equivalences **0**.

Reproduce:

    python3 -B conditional_branch_partial_review.py PRIVATE_GHIDRA_SCRATCH PRIVATE_CONDITIONAL_BRANCH_RESULT --out NEW_PRIVATE_OUT

Private P-code/indexed review, original binary and generated diagnostic C remain in GHIDRA role scratch cond-partials.EFGB6A/result; only bounded source, documentation and sanitized counts in GitHub. All physical storage, ROM ABI, hardware IRQ/clock, persistence/parking and formal AUDIT/release blockers stay open. Next prioritize actual native/Ghidra/compiled-source semantic checks for meaningful callback/command pathways and classify remaining 855 starts by grounded incoming-edge provenance before adding review coverage.
