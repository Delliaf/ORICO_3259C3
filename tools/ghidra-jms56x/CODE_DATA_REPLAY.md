# Original CODE-as-data local replay checkpoint (W07 #20 / PR21, 2026-12-03)

Parent 5e854de08138d15dcc557349df45505f9177eb02. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged. W01 b50d1711e05384ceff357654db0388ac3b258925 Phase23G: local RW/deferred record retirement, 64 unresolved producer prefixes, no physical arrival. W08 c3185b2348502ee0ae3dae1343b8658ede132795 W08.18: same previous W2 Hybrid spans + W08.17 three W1b0 extents; no new edits to audit. Joint CODE mapping/IRQ proof open. W05 32c75be5, emulator 3f9584fa unchanged at dispatch. No hardware/firmware, sibling or lifecycle operations.

## W1 actual local caller prefixes and UART gate

New code_data_w1_replay.py uses exact owner-local archive and backup identity checks from code_data_crossview.py. Instrument pinned Phase10 VM MOVC, synthetic UART ready bit99, supply explicit XDATA gate E7E4 (W1b0) or D265 (W1b1). Each known literal prefix and wrapper context (152/93), four PSW banks, two IE values, gate zero/nonzero; execute original instructions from prefix through logger RET/known caller continuation. Check every ordered CODE read and UART SFR write including LF->LF+CR; no reads/writes if gated; check IE and bank unchanged. Tail cases stop on RET. W01 VM has separate return stack and bit storage, not real SP/bit alias proof; readiness and gate not observed hardware; not independent of W01. No unknown indirect/IRQ/root exclusion.

| View | Cases | CODE reads | UART writes | Unclassified raw entry matches |
|---|---:|---:|---:|---:|
| W1b0 |2432|24816|12456|0|
| W1b1 |1488|21112|10664|13|

All 13 W1b1 raw entry matches start inside recovered instructions, not new decoded call boundaries; alternative decoding not excluded globally. Two owner-local runs identical, exit0. Python3.13 compile PASS. Source SHA256 fb11bccd36d4e4eda727eee79a0f720b681b1620bdabbe6a66a41cb7a790241d, ATL copy identical. No owner-local inputs/strings/trace committed.

    python3 code_data_w1_replay.py /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip /owner-local/binaries_only.zip

Next independent Ghidra W2 P-code graph and original caller replay; retain unknown domains.
