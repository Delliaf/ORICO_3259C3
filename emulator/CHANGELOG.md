# Emulator workstream changelog

2026-12-02 — E0: SHA/CRC, two-bank Window1 codec intake and immutable Window2 views. Source checkpoint a254c9fa9430ade6d9fa3716029f74502a7e7f27; docs checkpoint c85ab06f92edf518d2054cbefbd01b5e909aa201. 9/9 Python tests PASS. Original image NOT RUN.

2026-12-02 — E1: exact Phase14 helper header, runtime native 8051 decoder, strict faults, opaque ABI, Python probe/CLI, one-command native build, 8 C groups (567640 step/trap checks) and 13/13 Python tests PASS. Sanitized C rerun PASS. Source/test checkpoint 7687ba151a844511125be79b7a862fb3de1e4a64. No physical validation. All work scoped to emulator/. See docs/E0.md, docs/E1.md, docs/scenarios.md. Next E2; no merge or release.

2026-12-02 — E2a: explicit XDATA policies/events/trace, experimental fixed-pair dual DPTR profile, ABI v2 callbacks and CPU+bus in-memory snapshot/replay. Source checkpoint 86700f5c139ec2dd489e1814e0f81dd9d6d1c272. 19/19 Python tests + 567640 C checks PASS locally; legacy C sanitizer rerun PASS; ATL Python 3.12.14 BusTests 3/3 PASS. Original SPI not available; physical validation and E2b IRQ/ROM remain open. See docs/E2A.md.

2026-12-02 — E2b-IRQ: opt-in explicit interrupt controller, two priorities, nested entry/RETI, pending/mask state and deterministic replay; ABI v3. Source checkpoint af245242f35f89a45b9783cce2f69020bd314462. ATL full build 25/25 Python + 567640 C checks PASS; legacy C sanitizer PASS. Synthetic IRQ only; physical map, uCsim differential, Mask ROM and original SPI NOT RUN. See docs/E2B_IRQ.md.

2026-12-02 — E2b-CODE: immutable sparse CODE map, explicit unresolved ROM traps, opcode/operand/MOVC/IRQ checked fetch and bank/window context identity; ABI v4. Source checkpoint d2d6289cb890263393fbfc10480c27ee393123e1. ATL 32/32 Python groups, exhaustive 65536 address classification, 567644 C checks and C ASan/UBSan PASS. No physical map, ROM execution, original SPI or uCsim differential. See docs/E2B_CODE.md.

2026-12-02 — E2b-RESET: explicit synthetic cold/warm reset policy and independent uCsim comparator. Source checkpoint ef0369ab30bd92377507984786d2bbb5bf0b2584. ATL 35/35 Python, 567644 C checks, C ASan/UBSan and 264 uCsim differential cases PASS. Physical reset and original SPI NOT RUN. See docs/E2B_RESET.md.

2026-12-02 — E3a: independent sparse virtual media, cache/FUA/FLUSH, model power loss, deterministic TRIM, fault injection and snapshots; 48-bit LBA bounds. Source checkpoint aa506ffd9dfb984731bf58e316fc73a9aaa421df. ATL 41/41 Python, 567644 C and 264 uCsim cases PASS; 1000-operation seeded media oracle. No host-file persistence or controller integration. See docs/E3A_MEDIA.md.

2026-12-02 — E2c: explicit opt-in MOVX page A0/96 hypotheses, ABI v5; 8192 Ghidra P-code/native comparisons and 264 uCsim PASS, strict defaults unchanged. Source 383d3cfff43c8f5fdcb28ff05c1b861c8a0b5c7a. See docs/E2C_PAGE.md; handoff #20. No silicon evidence.

2026-12-02 — E3b: SQLite persistent sparse overlay, transactional FUA/FLUSH/TRIM, reopen/crash and failure tests; abstract dual-port ATA commands, IDENTIFY and synthetic SMART. Source d5570c2cbee558dcf09fc3e77fd6e19adaea46ea. ATL 56/56 Python, 567644 C, 264 uCsim PASS; targeted storage/ATA 18/18. See docs/E3B_FILE_ATA.md. No firmware-driven transport/hardware validation.

2026-12-02 — E3c: deterministic dual-port timed queues, abstract NCQ tags and barriers, explicit hang/timeout/abort/reset/link events, queue replay and bounded scatter/gather DMA. Source e5a453714014d2452f3562dcd3dd71389a60ba18. ATL 71/71 Python, 567644 C, 264 uCsim PASS; targeted queue/DMA 15/15. S18 synthetic timeout/reset analogue, not firmware causation. See docs/E3C_QUEUES_DMA.md. No physical FIS/MMIO/USB or original SPI execution.

2026-12-02 — E4A/E4C: verified original SPI, eight real code reset-entry probes, W2 candidate scratch clear 8176 bytes and 25081 instructions before SFR A8 fault, original helper 2048 independent C comparisons, A22A 6144 cases with candidate PIO, permanent busy diagnostic stop and D846/716D trap. Source ddc151739db3e26f96c66fa621703037eb46e2af. 76/76 Python, 567644 C PASS; final five targeted tests and repeated original reports PASS. See docs/E4A_ORIGINAL_E4C_SPI.md. Physical boot, full machine-C differential and all firmware-driven end-to-end scenarios still open.

2026-12-02 — E4A-IE/IRQ: optional A8 byte/bit latch and explicit IE-source gates, ABI6; both original W2 boot paths execute A964/A966 then stop at A968/E8 after 25083 instructions. 128 original IRQ vector/prologue/first-MMIO tests, repeat traces identical. Source 34dfe2c038cc7de4c4b4b3cd18cd69b93aad18c5. 81/81 Python, 574301 C checks and C ASan/UBSan PASS; SPI 6144/6144 repeat PASS. See docs/E4A_IE_IRQ.md. Physical IRQ assignments, E8 and full ISR/boot remain unknown.

2026-12-02 — E4A-ISR: original W2 status matrix 12752 cases, 3264 actual RETI returns with saved SFR/PC restoration, 9488 explicit traps; all cases replayed from snapshot. Source 046c3dddef95160f13d4c476080b3368f83f0de1. 81/81 Python, 574301 C PASS. See docs/E4A_ISR_MATRIX.md. Status and 7CE0 latch are explicitly synthetic, no new physical semantics.

2026-12-02 — E4B: explicit ATA completion event bridge into original W2 IRQs, joint snapshot/replay, no silent error acknowledgment. 8 original event cases and 32 original W1 virtual ATA payload checksum comparisons vs pinned W01 C (302992 instructions), repeat outputs identical. Source 4660bbde0bc84882d529ef636e7a2c75af867ca6. 87/87 Python, 574301 C PASS. See docs/E4B_EVENTS_ATA.md. No physical routes, firmware-issued ATA, DMA or USB path inferred.

2026-12-02 — E4B-TASKFILE: ABI7 explicit write-only AA/BA latch, original W1 bounded copy capture and taskfile decoder, virtual ATA to original W2 IRQ chains; 1024 copy comparisons vs pinned W01 C, 176 chains (128 RETI, 48 expected errors/traps), deterministic replay. Source 77fdb6b066fd80f2ba04d55f14768b859ef489db. 91/91 Python, 576865 C checks and C ASan/UBSan PASS, prior original SPI/events repeated PASS. See docs/E4B_TASKFILE.md. No physical trigger, bank switching, DMA or full USB path.
