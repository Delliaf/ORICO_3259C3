# W01 Phase 5 HANDOFF

Existing PR #14, research/W01-mptool-deep, parent 451cf32b1a4441f54f4db4a1248c0b6d17ff32a8. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE5_RU.md, selected_pseudo.c, semantic_delta.csv, out/entry_evidence.csv. No firmware changes, hardware calls or new F IDs.

Reproduce from archive root (Python 3.13.5; owner-local original ZIP):
```
PYTHONPATH=phase2:phase3:phase4:research/tools python phase5/gpio_trace.py /path/binaries_only.zip phase2/audit.py phase5/out
```
GitHub checkout: use PYTHONPATH=research/boot/phase2:research/boot/phase3:research/boot/phase4:research/boot and tools/audit.py. Expected 8 tests pass; 2547 synthetic scenarios, not physical measurements. All inputs checked against baseline and Window1 inner CRC. No full firmware reconstruction or change in graph coverage. Prior archive retained.

Key results: W1b0 8D64/A009 save/restore five FA registers via FCD0..D4; A06B changes FB0F/FB0D and pads based on SFR E6 (not full transaction rollback). W1b1 14C3 computes FA00+2*F787, actual valid index unknown; 2450 pair writes depend on F011/F111. W1b0 A480 writes FA0D according to F211/F311 only if F19F nonzero; 7DC5 direct caller but candidate indirect entry. b0 9F72 explicitly initializes LED lookup tables, not proven EEPROM. b1 COPY labels direct logger refs; sample 17FF tested with two explicit stubs, callback scheduling not fully resolved. No rail mapping.

Next: trace producers F19F/F211/F311/F787, SFR E6 and callback 1A/1B, map pad selection to physical board only with independent evidence; W05 preserve recovery and error completion; W06 confirm actual part/rail/reset polarity. No broad FAxx patch or speculative Always On. Mask ROM/full C still open. Release gates unchanged.
