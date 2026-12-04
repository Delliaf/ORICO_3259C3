# GHIDRA — actual W1 callback and W2 IRQ/recovery region coverage

Existing Issue #20 / PR #21, parent 5b7fad0de61820b3e5c5953d564ff73cbf0f1bcd. Owner requested continued work, not an infrastructure-check-only answer. Work performed on assigned private permanent server with existing orico-run role wrapper; no lifecycle/config changes or other-role working writes. Branch synced before run. Main AGENTS role gates retained. Sources:
- Prior GHIDRA W1_CALLBACK_GUARDS.md, W1_CALLBACK_ORDER.md, W1_SCHEDULER_FRAME.md and W2_CALLBACK_PREFIXES.md: W1 SFR-pair dispatch, linked scheduler frame, computed callback boundaries, and context limits.
- CLASSIC EXP02-RESET-EVENTS-HANDOFF.md, EXP02-PARKING-HANDOFF.md, SUSPEND-RESET-ABI14-HANDOFF.md, IRQ-RING-ABI15-HANDOFF.md and SCHEDULER-IDENTIFY-OWNERSHIP-HANDOFF.md: IRQ software entry, reset/recovery, USB/suspend, and RW callback candidates. Their bounded witness origins do not imply physical delivery.
- W01 Phase24K/latest normal scheduler and EMU observed joint-boot handoffs remain separate semantic/native evidence. No sibling implementation imported.

## New coverage, original code only

Actual owner-private logical original 8051 views, pinned CODE hash, 54544 existing classified instruction starts, pinned original Ghidra12.2 full P-code and raw CFG. Existing ordinary C regions, previous historical conditional review, command, power, and scheduler expansions cross-checked before selection. No previously covered instruction entry re-exported. No new parser assumptions, dynamic target override, ROM guesses, or altered firmware.

| Logical view | New ordinary C regions | New ordinary unique | New conditional unique | Additional partial-review unique | Source C bytes |
|---|---:|---:|---:|---:|---:|
| W1b0 | 11 | 623 | 0 | 110 | 17715 |
| W1b1 | 0 | 0 | 0 | 67 | Not run (no new ordinary candidates) |
| W2 | 5 | 71 | 98 | 223 | 5986 |
| **Total** | **16** | **694** | **98** | **400** | **23701** |

W1b0 has 11 P-code-referenced partial roots with computed and RET boundaries, including callback wrappers and linked scheduler. W1b1 has 6 partial computed-dispatch roots; no C is claimed. W2 adds 8 original interrupt-related entry reviews ending at actual RETI boundaries and 1 other computed review; one new conditional region is still only a structural review with opaque helper effects, not executable C. One documented W1b0 start 5D14 is unclassified in pinned plan: deferred without inferred extent or C. Root counts are review records, not independent callable functions or proof of host/device event reachability.

New original actual Ghidra12.2 headless isolated fresh projects:
- W1b0 20911 classified starts, 235402 P-code operations, 24546 raw CFG edges, **11/11 completed**, zero failed; original CODE unchanged.
- W2 29363 classified starts, 343054 P-code operations, 32317 raw CFG edges, **5/5 completed**, zero failed; original CODE unchanged.
- For each view the newly generated raw CFG and P-code export files are byte-identical to the independently retained historical export; all C files nonempty, root/membership counts exact and per-file digests retained privately.
- Recomputed the selection/review a second time from the pinned private source in a fresh role scratch: all plans, summaries and three detailed review files byte-identical to first pass. Fresh second Ghidra execution NOT RUN (not necessary for this exact historical P-code comparison).

New global structural totals (distinct classified instruction starts, **not** semantic correctness):
- ordinary C: 1270 regions, 31507 unique instructions;
- ordinary plus 15 conditional review regions: 34017 unique;
- including 5 earlier and 26 new partial review origins: 34517 of 54544 classified starts (63.28%).
Original unknown ROM, ABI/helper effects, firmware runtime coverage, W1/W2 real communication, IRQ events, SFR electrical meaning, parking/durability, dynamic dispatch and physical release qualification remain open. No target firmware image, flash, hardware operation, CI private upload or AUDIT gate closure.

## Reproducible owner-private procedure

Run with verified pinned original-plan and W01 root research material in GHIDRA role private scratch:

    python3 -B callback_recovery_expansion.py PRIVATE_SCRATCH PRIOR_CONDITIONAL_REVIEW PRIOR_COMMAND_REVIEW PRIOR_POWER_REVIEW PRIOR_SCHEDULER_REVIEW --out NEW_PRIVATE_OUT

For W1b0 and W2 only, run the established fresh original Ghidra ClassifiedDecompile.java export using NEW_PRIVATE_OUT/<view>/code.bin and plan.tsv, pinned exact plan hash, matching JMS56x-W1/W2 experimental processor, no analysis, 768M Ghidra headless heap, one CPU. Confirm CLASSIFIED_DECOMPILE_PASS, completed/failed, CODE unchanged; verify full raw P-code and CFG byte-for-byte against historical exact export, and C entry/byte inventory. W1b1 not rerun in headless since no ordinary-return F rows.

Private original-derived data and full C remain owner-private in ghidra scratch callback-recovery.adbFL9/result. Source and aggregates only published in GitHub; rollback by reverting this bounded research commit. Next extend new evidence-qualified data/error and callback paths beyond selected roots, rather than recoding already qualified ordinary functions.
