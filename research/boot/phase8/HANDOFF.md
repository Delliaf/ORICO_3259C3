# W01 phase8 HANDOFF

Existing PR #14, branch research/W01-mptool-deep, parent b3a2aa816914b9d8dfd74f49221a79b50a49e6b5. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE8_RU.md and selected_pseudo.c. Owner-local original unchanged; no firmware/device operations or new F IDs.

Run from extracted archive root, Python 3.13.5:
```
PYTHONPATH=phase7:phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase8/lifecycle.py /path/binaries_only.zip phase2/audit.py phase8/out
```
Repository layout: PYTHONPATH=research/boot/phase7:research/boot/phase5/completion:research/boot/phase5:research/boot/phase4:research/boot/phase3:research/boot/phase2:research/boot, script research/boot/phase8/lifecycle.py and tools/audit.py. Expected 12 tests, 152485 synthetic cases; regenerate summary.json, entry_refs.csv, target_refs.csv. VM limited; no hardware.

Key addresses W2: 811F/7BB2 state 1→2→3, 6841 and 77E0 release/promotion, 4500 bitmap scan and GOOD vs CHECK CONDITION IU preparation (state2 vs state1). B69A/B69E decrements 41E3+(780D>>5); CFF4 tag. D6A7 invariant-failure writes 3FD0=20 then loop D6B7; not proven physical hang. B781 records FIS gating; A178/CCAC→D16B confirms per-LUN error retention over 131072 input combos. W04: verify tag context, status/error and physical durability ordering; state2 path 835E does not read 3488+LUN. D853(0) clears result after 5618 prepares error response but IRAM42 remains set. No claim of full USB delivery/NCQ completion. Investigate 634C..634F producer, real ownership, +5..+7, queue reuse, W05 reset and W06 actual power. Independent review before integration; keep findings and root status under coordinator.
