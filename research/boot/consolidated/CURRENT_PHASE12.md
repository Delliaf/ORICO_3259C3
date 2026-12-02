# W01 — current consolidated amendment, phase 12

Research only, original baseline 105.1.0.7. Start here for latest W1 results; previous unified INDEX.md and EVIDENCE_RU.md preserve phase11 conclusions. All prior phases and verification remain intact. No standalone image, no hardware test or approval.

- [Phase12 report](../phase12/REPORT_PHASE12_RU.md), [handoff](../phase12/HANDOFF.md), [summary](../phase12/out/summary.json), [gap map](../phase12/out/gap_map.csv), [root evidence](../phase12/out/new_roots.csv), [switch cases](../phase12/out/switch_cases.csv), [SFR A6](../phase12/out/sfr_a6_refs.csv), [recovery XDATA references](../phase12/out/recovery_refs.csv).
- Historical [index phases 1–11](INDEX.md), [evidence](EVIDENCE_RU.md), [integrity audit](INTEGRITY_RU.md), [open questions](OPEN_QUESTIONS.md), [reproduction instructions](REPRODUCE.md).
- Reproduce all phases using archive-local `consolidated/reproduce_phase12.py`; inputs same as REPRODUCE.md. Local-only full graph and edge lists regenerate in phase12/out. Do not upload proprietary data or full generated listings to GitHub. Verify archive latest manifest `SHA256SUMS_PHASE12_UNIFIED.txt`; prior manifests preserved.

## Superseding numerical results

W1 b0 20783 candidate instructions / 42195 of 44540 bytes (94.73%), b1 4014 / 8283 of 10236 (80.92%). W2 prior 28562 / 53829 of 57181 (94.12%) unchanged. The new graph includes 59+4 roots; all 6 b0 switch calls now traced; 253+514 orphan-code-shaped bytes remain; all other gap bytes classified as inline data, probable string/lookup data or zeros. No claim that every candidate is executable or that every orphan is unreachable. 8 new test groups passed, 19278 checks; prior 109 groups verified in phase11, not counted as new. 12 deterministic CSV/JSON outputs match on repeat, test log timing differs only. Existing reports use earlier coverage historically.

## Evidence delta / remaining work

| Scope | New exact software evidence | Limitation / next closure requirement |
|---|---|---|
| W1 callback graph | B3:B2=0016 at 9F6B; AB37/49/5B dispatch; E792 initialized ACD0→ABF1, A88E registration, 14:15=99A2 | dynamic SFR contexts, other computed assignments, ROM mapping not proven; orphan ranges listed, not seeded |
| Code/data | six inline switch tables, 5 inline constants, probable string/lookup/zero spans, complete partition | cannot assert full source recovery or free space |
| W05 reset | E7C9 register/unlink A61A/A8EB, AA8D callback, AD3A zero gate→9CB1, selected mask cleanup and notifications | no quiesce/order/race/power proof; physical incident cause unknown |
| SFR A6 | only aligned direct writes B4 at 6C74/147D; 19+2 references | hardware read value and indexing/polarity unknown |
| W1↔W2/ROM/SPI | unchanged: separate init ranges, image roundtrip, MFG != mask ROM | independent physical map and boot evidence needed |
| W04 | previous FIS/tags/sense/FLUSH path | actual DMA, NCQ, FUA, durable ordering still open |
| W06 | GPIO/pad/IDDQ distinctions | physical rails, protection and reset measurement on isolated rig after authorization |
| W01 other | NVRAM/host DLL fields and MFG partial | complete target configuration consumers, host and ROM ABI still open |

This completes the bounded fixed-point W1 graph work, not the whole W01/ORICO project. No additional finding IDs assigned. No software power suppression, firmware flashing, or deployment authorized. Coordinate W04, W05, W06 and W08 before integration.
