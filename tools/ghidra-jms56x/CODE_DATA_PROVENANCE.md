# W07 CODE-as-data provenance triage — 2026-12-03

PR #21 / Issue #20; parent ed7c0b1eacfdb84e2cc23238d9442cf0eaa988b0. Main after coordination reorganization af824d57fcc004bfb7fdcfd5e55e2f842b1e840e: AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, STATUS bac65523be7528c2dc4c026f36f950be54ea281f, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425, coordination/current.json 4897c7d56d0b37771a308a94877fb003f2340822, BOARD-20261203 4dcf6cd7cd4fab251d975701991b0a0544618225, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66 read directly from main; README/ROADMAP/findings/architecture/workflow/validation also consulted. Active branch and owned path unchanged; no merge/rebase. Historical PR9/12/13 evidence accepted in main, no joint qualification assumed.

Live W01 Phase23D/DIAG2i 84ed3d5dc1eb173b3c223112f867d2959d1cd829 (Phase23D report ecf8c745d5877bf7ca063ceab27ef775b80cf446, handoff 5e0e1872405866f31c88a79bfb593433cd23dad7, DIAG handoff 00e6741ecd8db996671a0af8d4eefc8a74dcba34), W08.15 2864602a4a844fe493950ebdee853c184c2d10ac (handoff ae21913b9236d9b730b620fb5893af1034a3d531), W05 b5f089e137be71ffe1967040611addfe79494f46 (abort handoff 2d599051f8ba4a157f83cec68f2779db8cd6b0a3), E4A-W2-C013 46f0959e5d10329efa74ee113bb912de3888a92c (handoff 03354b9e72cf110eb8030e73fe2d9a2ed95e0cad, report 838406806a3ab7550b2e73fe5d76485d7c2a4e08) consumed, recent issues #1/#5/#8/#15/#17/#20 read. W08 CODE-data counterexamples motivate this checkpoint. W01 actual queue and ATA logical descriptor evidence and emulator strict stop D0C3/XDATA5023 retained, not new W07 execution. W05 R1/R2 and W08 compositions remain separate.

## Board and environment boundary

Owner-reported JMS561U package on PCBA-05-000-0456, likely 512KiB SPI NOR, 30MHz reference and documented chip pin labels accepted as external board evidence only. No inference of physical GPIO routes/polarity, CPU/timer clock, ROM map or SFR/MMIO mapping; no new model permissions or hardware action. Project0565 is a software identifier, not chip identity.

All ATL sandboxes stopped. Explicit start of own existing orico-w07-ghidra refused with actual error "this account has no compute credit left, so new compute cannot start". No sibling sandbox restart, package install or new instance. Local execution environment Python3.13.5 available; direct raw.githubusercontent.com DNS lookup failed. Continued using GitHub connector read-only existing evidence and local Python. No original archive or decoded CODE/graph available in this runtime. Original baseline was NOT rehashed/reimported/reexecuted this checkpoint. No new Ghidra/native/uCsim/SDCC results. Existing earlier baseline and Phase20 original validation referenced by hash. All original-derived outputs kept local. This is a source-only fallback with actual tests, not a replacement for full original replay.

## A — exact evidence-table provenance, B — conditional address domains

Five already-versioned W01 evidence CSVs were reconstructed locally from GitHub source text and their exact Git blob hashes checked before parsing, all at live W01 pin above:
- research/boot/phase20/out/movc_origins.csv 2fa0237e3a7e2ea24d07ba1eef178681f6cb1b21
- research/boot/phase20/out/inline_sites.csv 90d5130dd9a330e64ac19f940768dab19b566485
- research/boot/phase20/out/switch_targets.csv d45d678109310ac5039eddc05599cd6c4e67f60b
- research/boot/phase20/out/sense_index.csv 2f17f1f412a7404e4fa491808e9f40d717eea51a
- research/boot/phase16/out/w2_pointer_calls.csv 9e6ce5bba7b723f211b0bc6dc0ff37f6baed6d61

W01 Phase20 report c6944321602b8b6eee9fa9d4382ca32319c58f6a; original prior machine-C tests and W07 phase20_plan.py evidence validation not rerun here. 62 classified MOVC entries: W1b0 16, W1b1 3, W2 43. W2 identical logical views previously established; only logical W2 analyzed here, no bank/ROM assumption. New code_data_audit.py uses exact 65536-bit address sets; preserve sparse sets, half-open intervals, wrap, unknown kinds, explicit local assumptions. 16 local literal bases (contiguous local prefix/DPS0), 2 across-call UART bases (normal return preserves DPTR/R6, no asynchronous modification), 9 computed Sense origins (all 256 index values, separate full and low product formulas), 12 inline-runtime sites (corresponding 17 copy blocks and 4 switch tables, 231 total known bytes), and 4 fully unresolved dynamic pointer origins. 39 conditional finite origins, union 1515 distinct addresses across 23 half-open intervals. 16 outside prior logical extent [0,DF65): DF65..DF74 inclusive, at 55F5 and C4B9 under their local DE75+byte assumption. Do not equate this with a physically mapped ROM or actual out-of-view read. Four unresolved sites 5A0E, AB2E, D6F4, D8B8 remain unrestricted in the audit. Additional indirect/call/root/IRQ paths remain unresolved even at finite-origin sites; 39/43 is not a reachability-completeness metric.

## B — audit known reserved replacement spans

Manually reviewed, explicitly pinned extents from W05 classic-exp02.json blob 3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896, classic-exp02-power-page-r1.json df0fcfcc26f2d0548179480d0917d3a9d80b928f, classic-exp02-power-policy-r2.json 84bdb8a0974e9d8a0250f850d5f64192ede07306; W08 exp02.py 593f85fbfa41e327718b6859018a561988f3f55a, multi.py 5eeae2475f5246a1b0caac1c9d01f7c886f7b5e5, f03.py 396376e76e77acdcd25d0fac1ee39d7daa18f088, f03_capacity.py 184fdff114d5d744decac43973b8300f65cb5623, memory_eval.py a53bd04e137f8b87a72f1695ba2333479adf2742 and earlier W07 PRACTICAL_ABI.md. Hardcoded registry describes reserved logical intervals, not exact changed bytes of actual packed images; verify/update pins and registry for any new candidate. Seven independent profiles, no new compositions or packing.

| Profile | Reserved bytes per logical W2 bank | Intersections with 39-origin conditional union |
|---|---:|---:|
| EXP02 |7|0|
| R1 |9|0|
| R2 |15|0|
| Classic EXP05 |229|0|
| Hybrid EXP05 |421|0|
| Helpers only (W08.15) |116|0|
| Combined W08.15 |537|0|

All four unresolved origins may intersect every target interval. Empty finite intersection does NOT establish global CODE-data equivalence, actual caller source domain, safe replacement, IRQ/entry completeness, hardware or release. The reported counts of W08 changed CODE bytes in actual images have a different denominator and must not be substituted here. All profiles explicitly output code_data_reachability_proven=false and release_approved=false. No change to W08 gates.

## B — new conditional cross-domain alias and actionable caller leads

W01 Sense full-product formula base5BEB+3*index+field, field0..2; low-product variant base5BEB+((3*index)&FF)+field. For all byte indices the full-product union is 768 bytes, low-product union258 bytes. Do not clamp to inferred 65-record table. Six full-product sites 5691/56A6/56BE and61AD/61C2/61DA permit a *conditional* 20-byte intersection with the known 16-bit inline switch table at [5CF2,5D06), call5CEF, when index87..94. 40 site/index/address pairs, 20 distinct addresses; low-product sites do not intersect this table in their local model. Not a demonstrated actual out-of-table input, hardware failure, or new finding ID. Need trace producers of indices before considering any modification. This conditional cross-domain alias is separate from zero intersections with current replacement spans.

Phase16 local syntactic writer leads for 59F7: six direct loads R3 from IRAM39 at CPU calls03F8/40E0/4126/417E/41EB/654F; four local literal kind01 at89BC/89EA/8A0B/C246. Three local kind01 writer leads for 5A10 at2F30/2F3A/2F44. None is a proven all-path kind or complete caller inventory. Trace IRAM39 reaching definitions and R2:R1 separately; do not treat all ten reads as CODE or globally exclude the four local XDATA-kind calls. AB1C source R6:R7 and length R3 (zero=256) require actual pre/post-call context and stack nonalias proof.

## Implementation and tests

New code_data_audit.py also has OPTIONAL owner-local raw graph mode: verify previous W2 logical CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 and raw graph SHA256 cf9ba0ee531811ac3da975aa957f6ca482274682f1792e01ac57f5d5fdb31c2c (previous PRACTICAL_ABI.md), run existing pcode_flow/context_flow with explicit valid DPS assumption, compute exact known-bit concrete address domains for all raw CODE loads and pre-call generic-read/copy contexts. Mark missing/opaque access, noncall/root entries and invalid-selector exclusions. Treat 59F7 DPS1 CODE pointer as unrestricted pending separate proof. For 59F7, type0/1/FE are not CODE; for AB1C maximum compatible count includes256 if zero possible. Conservative wrap and independent source/count may-set. Pre-call domains do not establish callee entry if stack writes alias bank registers; no all-path or full graph claim. Optional original graph path NOT RUN or integration-qualified in this runtime; test only pure domain algorithms and pinned catalog. Recheck actual graph shape and any additional CODE reads when original inputs become available.

Actual local Python3.13.5:
- python3 -m py_compile code_data_audit.py test_code_data_audit.py exit0.
- python3 test_code_data_audit.py --evidence EVIDENCE_DIR, 15 unittest groups PASS twice exit0. All 6561 canonical byte known-bit pairs vs brute force, 39 representative 16-bit masks, 1280 copy length/start cases incl wrap, 40 partial copy mask cases, all 256 type codes, all 256 length codes, boundary and invalid masks, profile nonoverlap, exact catalog/alias/writer counts. Mutated evidence rejected for all five blobs; malformed extent and missing row rejected. Synthetic arithmetic checks are not original execution counts.
- python3 code_data_audit.py EVIDENCE_DIR NEW_REPORT.json twice exit0 CODE_DATA_CATALOG_PASS sites=43 finite=39 unresolved=4 graph_run=false; cmp exact report SHA256 b20a44020663a0f02db17f717412eba010cf46f20d1c363c029aaebe866acbdd. Both source blobs compared against committed versions:
  - code_data_audit.py c41c1d4342e5fafadf3b654d4e269aedc53a8977
  - test_code_data_audit.py 7ef21226c5cb475d3cb15a9380e09a32196ab774

Reproduce: copy exact five already-versioned CSVs from the pinned W01 checkout into a new local evidence directory (four phase20/out and one phase16/out); no original ZIP needed for catalog-only mode. Run commands above. Keep generated reports private. After ATL restored and verified original graph regenerated in isolated environment, additionally run:
    python3 code_data_audit.py EVIDENCE_DIR NEW_CONTEXT_REPORT.json --w2-code W2_CODE --pcode-tsv PCODE_TSV
Require exact graph/baseline pins, review raw/context reports separately and independently test caller post-frame state and dynamic sources. No fallback that silently uses unreviewed graph hashes.

## Blocker and next precise work

Objective compute credit exhausted; original Ghidra/native execution and complete W01 54544-instruction reconciliation cannot be completed in this environment. No claim final W07 deliverable complete. Next: restore own pinned bootstrap and owner-local baseline, regenerate exact 25590-node W2 raw graph, run optional graph audit, use bounded return summaries and real actual caller P-code paths to resolve 5A0E/AB2E/D6F4/D8B8, including IRAM39 and actual CODE copy ranges; trace Sense producer bounds 87..94 separately. Then W2 D0C0/C09B/240B graph and actual callback/IRQ/ROM boundaries as live emulator/W01 advance; preserve outstanding W1 ABI and inventory tasks. All limitations preserved. No firmware, hardware, other workstream, shared registry, resource, CI, merge or release changes. Rollback by omitting new audit tooling only.
