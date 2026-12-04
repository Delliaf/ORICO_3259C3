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

2026-12-02 — E4B-READBACK: ABI8 read-only AB/BB and candidate FC..FF pointers, original W1 response readback/descriptor, bounded experimental payload transfer. 960 C-reference comparisons, 288 payload chains, 192 accepted incl. 48 zero-length, 96 bounds rejections, 576 failed-result rejection checks, 12 continuation traces; final reports repeat identical. Source cb64d4659ccf38b504fec5d64272adf61df440da. 94/94 Python, 582497 C and C ASan/UBSan PASS after sandbox recovery. See docs/E4B_READBACK.md. Actual hardware DMA, tokens, queue cleanup and USB unresolved.

2026-12-02 — E4B-QUEUE: ABI9 explicit read-only context and C4/C5 fixtures; original W1 97D7/9483, 284 list calls, 260 guard rejections, 256 W1/ATA/W2 scenarios (192 local cleanup through ACB8 to 8272, 64 retained failed queues); replay and repeated reports. Source 7f20a630c33bf155d120878d7b6789a00b96ac4b. 97/97 Python, 587106 C and standalone ASan/UBSan PASS, prior readback repeated identical. See docs/E4B_QUEUE.md. No physical token/queue initialization, autonomous DMA or USB completion.

2026-12-02 — E4B-COMPLETION: ABI10 explicit service context latches, original W1 marker writers A7AA/A430 and discriminators 73F4/76A6; 1879 comparisons vs W01 marker classifier, 352 chains (288 local successes, 64 hypothetical error callbacks with actual W2 traps retained), 8272 prefix reaches 82B9/8F, observed 480-byte overlap vs 464-byte nonoverlap. Source 0ab7b18b377c451f5b3f47cc4ba45cf44ce6ea3b. 100/100 Python, 589412 C and standalone ASan/UBSan PASS, repeat and prior queue reports identical. See docs/E4B_COMPLETION.md. Actual routing, integrity and host transmission unresolved.

2026-12-02 — E4B-INTEGRITY: original 8272..8310 complete finalizer, explicit FB stream and host CRC hypothesis, ABI11. Pre-loss 4096 C-reference stream cases and 512 CRC candidate cases, 4608 snapshot replays; 103/103 Python,590948 C, standalone ASan/UBSan PASS. Disposable lab lost before source export; restored source d1dc7aedf5368a9604159b59882395bc5d9db7a7 requires rerun; untested service-chain extension excluded. See docs/E4B_INTEGRITY.md. No physical CRC or USB delivery.

2026-12-02 — E4B-FINALIZER: ABI11 restored tree rerun PASS (103 Python,590948 C,ASan/UBSan,4608 original finalizer cases and matching aggregate). Native ABI unchanged; nested caller returns 74DB/7781 and 99A2 original dispatch verified; 96 chains/25 dispatcher cases repeat identical, 3 integrity tests and prior completion report unchanged. Source 03b1a03c8cc905b61f5f98893401fde013e6f033. See docs/E4B_FINALIZER.md. Physical integrity and transport unresolved.

2026-12-02 — E4B-REQUEST: ABI12 explicit F2/F3 and 8F=03, original gate 6DC7 and E799 publication; 1536 cases vs W01 C,96 group01 management chains and preflight rejections,4096 single-bit host CRC checks. 106/106 Python,593508 C,standalone ASan/UBSan PASS, repeat matrix identical. Source cb7bab712ab8d417c03e152bc8d91f47b4be0707. See docs/E4B_REQUEST.md. Physical integrity/callback/USB unresolved.

2026-12-02 — E4B-DEFERRED-ATA: original 02/03 and 03/03 entry/deferred paths connected to request gate and ATA lifecycle. 288 entry/deferred checks,48 successful chains,16 actual W2 error chains retained without response; ABI13. 108/108 Python,595044 C,standalone ASan/UBSan PASS, repeat matrix identical. Source d693abd23ad701b6574946a5a586de0a58563b2f. See docs/E4B_DEFERRED_ATA.md. Physical callbacks, CRC/DMA/USB remain unresolved.

2026-12-02 — E4B-WRITE: shared virtual media across original WRITE/FLUSH/FUA/SET FEATURES/READ service requests; 16 sequences,304 successes,64 retained failures,80 target power cycles, peer isolation. ABI13 unchanged; 108 Python/595044 C regression PASS log. Exact three source blobs verified, source 919335b8b8745b40459f41add64ae379d68dc419. Sandbox stopped before second matrix/comparison confirmed; see docs/E4B_WRITE.md. Physical DMA/USB/FLUSH semantics unresolved.

2026-12-02 — E4B-PERSISTENT: original ABF1 computed dispatch and persistent W1/W2 service sessions. 1280 dispatcher cases,240 successful commands,16 retained faults,120 FD readiness observations,1008 computed jumps; repeat identical. Previous write counts reproduced and deferred report identical. 11 targeted Python PASS; ABI13 unchanged. Source 4b2d00164590d49720bb85a5865c51613811d448. See docs/E4B_PERSISTENT.md. Actual main loop and physical readiness unresolved.

2026-12-02 — E4B-MAIN-LOOP: actual A5D4/ACD0 root/service initialization,93C3 ring loop,6E10 gate registration and AADD idle removal; ABI14 PC/value/opcode-scoped gate-tail latches. 512 isolated turns,274 writer cases,16 persistent sessions/2992 loop turns/240 successes/16 retained faults. Repeat identical; prior persistent report identical. 110 Python/598884 C/ASan+UBSan PASS. Source 8fa2d3bab8dc39cdd34b5364a583394d0a572d67. See docs/E4B_MAIN_LOOP.md. Physical events/transport and cold boot unresolved.

2026-12-02 — E4A-STARTUP: continuous original W1b0 logical reset through full93A2 initialization, booted service retains SP5F/root+EC1A, ABI15 scoped startup latches (incl E8/A6), explicit original config transfer and UART completion. 4 positive/8 negative or alternate boot cases,2 W2 prefixes,8 sessions/104 successes/8 faults/1936 turns/592 background calls. Repeat identical; previous main-loop digest unchanged. Initial ABI15 full suite110 Python/598884 C, final3 targeted PASS. Source 82548b8dbc82f071f5ee396d8aa333789811c25d. See docs/E4A_STARTUP.md and INTERVENTIONS.md. Physical reset, W2 full boot and USB/SCSI open.

## E4A-W2-C013 (2026-12-03)
- Restored final ABI15: full 113 Python/598884 C, ASan/UBSan, original startup and main-loop SHA exact.
- New optional guarded W2 startup profile: continuous PC0000 -> actual C013 RET -> BAB8/D0C0 -> strict D0C3/XDATA5023, 25825 retired instructions (+189), two views,12 cases/12 replays. 44 exact-site/value candidate bytes on deepest profile, explicit 0017/5056 inputs, no unknown-read guesses or external events.
- Final 117 Python/598884 C PASS; new report repeat exact. See docs/E4A_W2_C013.md, HANDOFF.md, INTERVENTIONS.md. Native ABI15 unchanged, 240B/physical transport/hardware still open. No firmware or sibling changes.

## E4A-W2-BAB8 (2026-12-03)
- Native exploratory W2b0 advances to BAE8/XDATA704A, 25988 retired instructions (+163).
- Independent pinned Phase16 actual-call probe: 530 cases,512 returns to C0AA,18 omitted-input traps,8 mutant rejections; two reports byte-identical. New standalone guarded native mode staged, NOT RUN (ATL compute credit exhaustion); prior ABI15 unchanged.
- See docs/E4A_W2_BAB8.md and HANDOFF.md; no firmware/hardware or sibling changes.

- BAB8 native qualification after ATL recovery: 26/26 cases and replay, 8 actual returns C0AA/SP73,18 omitted traps,25992 instructions; 117 Python/598884 C PASS. See report amendment; strict next D9E9/7026.

## E4A-W2-C09B (2026-12-03)
- Actual C09B return and 003E/B38F, DE01 bounded poll, new strict C871/XDATA7054 at26219. 16 reset cases/16 replays and3 targeted groups PASS; explicit nonzero poll remains pending. See docs/E4A_W2_C09B.md.

## E4A-W2-240B (2026-12-03)
- Actual reset to A9AF LJMP240B, both W2 views,26252 instructions/SP71,24 cases/replays,12 entries/12 strict traps. Final 123 Python/598884 C PASS. Next DEE1/714C at26270. See docs/E4A_W2_240B.md.

## E4A-W2-240B-PIO (2026-12-03)
- Actual 240B D847 and A234 SPI sequences, explicit idle/two busy counts/four-byte reply; 30 original reset cases/replays,18 reach strict DCD9/SFR98,8 wait,4 omitted traps;4 targeted groups PASS, repeat exact. See docs/E4A_W2_240B_PIO.md.

## E4A-W2-240B-UART recovered source (2026-12-03)
- Six exact previously tested source blobs recovered after ATL stopped; first native34 cases/replays and3 targeted groups PASS, repeat/full regression/sanitizer NOT CONFIRMED. Optional W2 UART TI profile and actual 5AAD selector; see docs/E4A_W2_240B_UART.md.

## E4A-W2-AB39 reference (2026-12-03)
- Independent owner-local Phase16 fragment replay:132096 selector cases,1048 AB85 local returns,22 expected negative outcomes; both banks agree, two exact reports. Native continuation blocked by stopped assigned ATL. See docs/E4A_W2_AB39_REFERENCE.md.


## Restored ATL qualification — 2026-12-03
Coordinator restoration #17 comment7363106175; clean assigned worktree at 9610ebef7b4410d986a5e942f87f10ea8f09e67f. Reacquired owner-authorized pinned archive outside Git, SHA verified. Exact UART report recovered by new native execution:34 cases/34 replays, SHA256 972bc9d893a9d19903409997a5ebdb096b570da1998a11a94996d41278515b99, Git blob d90d07dbbe4ba87e00f14044f6a2e292c281a693, identical to previously observed original run. Full build --test exit0:130 Python tests,598884 C step/trap checks across18 groups. Prior repeat/full regression uncertainty resolved; sanitizer not rerun. No hardware or lifecycle actions. Current next AB39 continuous native transfer. W01/DIAG 41016b4 physical host-visible RAM capture is conditional, not reset default or DMA producer; W05 080d8ea scope; W08 f86adf2; W07 4dd9342 selector independent evidence.

## E4A-W2-AB39 native transfer checkpoint
- Strict optional transfer contract source and four targeted unit groups PASS; native full matrix pending, no qualification claim. See docs/E4A_W2_AB39_NATIVE.md.


## Native matrix qualified — 2026-12-03
Request fde5830c54a14808ab59c26922b92271 completed exit0. 54 reset-origin native scenarios and54 exact terminal snapshot replays; both W2 banks identical. 22 fresh eight-byte transfer cases reach strict D74A/7C20 at26880..27023 instructions; 2 absent4FF8,6 missing716D,6 missing initial714C,6 absent data atAB68/3601;12 bounded permanent busy waits. Matching 7F/9D and three special C2 selectors reach AB39 and D74A. Report SHA256 b54c0245846f975a6bfb7e0178e9c5463f5b67cdc02cb9091672e9fd4872fa4e, matrix d08234f77b7e43787cab2188c1b2d014d800e4c1e11acf027df1c0ddf8c94d53, exact report blob839aa428ea265309523fd4e8e4f52d215163af3e. Four targeted groups PASS; independent second whole matrix and full new regression not run yet (shared CPU contention). Prior parent130 Python/598884 C PASS. No physical DMA inference or new C/firmware. Next D746/B93E, explicit 7033/70F5 etc.

## E4A-W2-D746-B93E
- Native original post-transfer continuation 12 cases/replays,2 targeted groups PASS, next7926/5084. See docs/E4A_W2_POST_AB39.md.

## E4A-W2-DIAG-021
- Independent original fragment replay:18 SPI cases,4608 post-transfer cases,1248768 ordered writes; two identical reports. DIAG cached ID/header correspondence and exact CAE6 branches; native integration blocked by stopped ATL.

## E4A-W2-DIAG-STARTUP
- Native reset-origin DIAG corresponding cached SPI/header, exact 508x/CAE6/clear loops;16 cases/replays,6 reach797F,10 omitted traps. See docs/E4A_W2_DIAG_STARTUP.md.

## E4A-W2-REPEAT-INIT
- 8 native cases/replays,6 actual returns to7985,2 strict omitted repeat-readback traps. See docs/E4A_W2_REPEAT_INIT.md.

## E4A-W2-SECOND-BLOCK
- 16 native cases/replays through D3E2 and96FA, six actual798B returns, explicit independent1024-byte readback and status, strict AB08 and missing-observation/busy controls.

## E4A-W2-CONFIG-COPY
- Additive ABI15 mode5 exact AB00 dual DPTR. 8 native cases/replays,4 mid-copy replays,136 original copied bytes/config0, both config paths798B. Full140 Python/598884 C PASS; see docs/E4A_W2_CONFIG_COPY.md.

## E4A-W2-THIRD-CONFIG
- DE13/7160 third independent explicit image readback, 12 native cases/replays,4 reach7991, three targeted groups PASS, two exact reports. Conditional7033=0 feed-only path, 73 copied bytes and34F5=0D match DIAG. See docs/E4A_W2_THIRD_CONFIG.md.

## E4A-W2-FOURTH-CONFIG
- DE1C/6B44 fourth independent explicit image readback,12 native cases/replays,4 reach7997,three targeted groups PASS, two exact reports. Original flag1/timer6000; value matches conditional DIAG power fields, no propagation/timer proof. See docs/E4A_W2_FOURTH_CONFIG.md.

## E4A-W2-FIFTH-CONFIG
- Parent full146 Python/598884 C PASS. DBE9/9270 independent128-byte image observation;14 native cases/replays, two reports exact, three targeted groups PASS;4 valid returns with nine fields,4 rejected checksums without writes,2 missing-data traps,4 waits. See docs/E4A_W2_FIFTH_CONFIG.md.

Full latest build --test in restored assigned ATL: 149/149 Python tests and 598884 C step/trap checks across 18 groups PASS (exit0, 2026-12-03 10:28 UTC). No new sanitizer run; earlier mode5 C ASan/UBSan result remains separate.

## E4A-W2-CONTEXTS
- Original two DBD1/5EA0 contexts, separate fresh deliveries;12 native cases/replays,4 actual79B1,4 missing data,4 waits. Two targeted groups PASS. See docs/E4A_W2_CONTEXTS.md.

## E4A-W2-PUBLICATION
- Original config propagation and B575 entry,6 cases/replays,4 actual entries,2 omitted traps. Power config4C6D..71 matches DIAG via actual CPU writes. One targeted group PASS. See docs/E4A_W2_PUBLICATION.md.

## E4A-W2-B575-REFERENCE
- ATL stopped after exploratory DCEF, native source unpublished. Local independent Phase16 C matrix8264 cases/315512 steps,8192 synthetic-frame returns,8 missing status,64 TI waits. Two reports exact. See docs/E4A_W2_B575_REFERENCE.md.

## E4A-W2-B575-RETURN recovered source
- Additive exact DCEF ABI15 mode6 recovered from previously compiled scope; new explicit status and native matrix/tests staged NOT RUN. Independent reference evidence separate. See docs/E4A_W2_B575_RETURN.md.

## E4A-W2-CALLER-REFERENCE
- Owner-local independent synthetic 7C5C caller matrix:8248 cases/1235000 steps,7176 C6AC and1032 DB06 computed entries,32 missing input,8 TI waits. Two whole reports exact; actual first callback frame verified. No native return or whole-loop qualification. See docs/E4A_W2_CALLER_REFERENCE.md.

## E4A-W2-LOOP-REFERENCE
- Continuous independent Phase16 C reference synthetic B575 -> actual7C5C -> 64 turns of 7C6F. 742 cases,512 complete sessions,32768 turns,65536 callback entries and actual returns,222 missing-input traps,8 UART waits;3689404 translated steps. Two exact reports, both views, all four PSW banks. Explicit events separate from CPU writes, no automatic readiness. See docs/E4A_W2_LOOP_REFERENCE.md.

## E4A-W2-IRQ-LOOP-REFERENCE
- Original vector43 producer and foreground consumer composed on one synthetic B575-origin CPU, conditional IRQ admission with actual EA gate;1298 cases/20608 complete turns/40334 returns,98 actual exit from D53F via DE37,900 RETI completions,10 missing inputs. Two exact reports. No physical admission or native reset qualification. See docs/E4A_W2_IRQ_LOOP_REFERENCE.md.

## E4A-W2-EVENT-PRIORITY-REFERENCE
- Local synthetic callback 721D and vector43 producer with exact independent ordered oracle, 10776 cases,10752 callback returns,10634 RETI returns,384 EA denials,16 missing inputs,8 TI waits;4336 combined-pending priority witnesses;811450 steps, two exact reports. No physical loss or native reset proof. See docs/E4A_W2_EVENT_PRIORITY_REFERENCE.md.

## E4A-W2-UART-HISTORY
- Strict deterministic UART history validation, recovered exact helper and tests, 4 isolated groups PASS; native qualification pending. See docs/E4A_W2_UART_HISTORY.md.

## E4A-W2-UART-EPOCH
- Bind UART snapshots to observation start tick; six isolated groups twice PASS, native not run. See docs/E4A_W2_UART_EPOCH.md.

## E4A-W2-RETRY-REFERENCE
- Consume INFRA exact parent native regression161 Python/598884 C PASS without repeat. New synthetic foreground reference721D->AA01/9616->9644,3098 cases, two exact runs, timer event hypothesis, no physical/native original claim. See docs/E4A_W2_RETRY_REFERENCE.md.

## E4A-W2-UART-NATIVE-COMPOSITION
- Actual persistent-server native synthetic UART composition:176 fixtures,3 groups PASS, full and due-boundary replay, no original input. See docs/E4A_W2_UART_NATIVE_COMPOSITION.md.

## E2-DMA-COMPOSITE-REPLAY
- Composite DMA/scheduler/media replay with explicit ownership ledger and in-memory-only restore. 16 disconnect/replay cases,18 invalid snapshot controls,37 affected tests PASS. See docs/E2_DMA_COMPOSITE_REPLAY.md.

## E2-NATIVE-DEVICE-MACHINE
- Actual native CPU + synthetic mailbox/IRQ + dual-media DMA composed executor and snapshot. Six new groups,16 affected tests PASS; original boot and physical delivery not qualified. See docs/E2_NATIVE_DEVICE_MACHINE.md.

## E2-DUAL-NATIVE-MACHINE
- Two actual native contexts, explicit synthetic client request/ack channel and whole-machine replay. 7 new groups,23 affected groups PASS,220 per-boundary replays; original inter-window mapping not established. See docs/E2_DUAL_NATIVE_MACHINE.md.

## E2-SCSI-REFERENCE
- Restricted SCSI CDB reference over explicit virtual DMA and two LUN routes, idle snapshots and error isolation. 6 new groups,43 affected tests PASS. See docs/E2_SCSI_REFERENCE.md.

## E2-BOT-REFERENCE
- Two checkpoints: bounded offline transport framing, recovery/replay and actual temporary file-backed abrupt process exit. Seven new BOT groups,50 affected tests PASS. See docs/E2_BOT_REFERENCE.md.

- 2026-12-03 E2 host-task queue: bounded async semantic oracle and virtual two-file crash persistence; 56 affected groups PASS. No UAS wire/original/physical qualification. See docs/E2_HOST_QUEUE.md.

- 2026-12-03 E4A staged native W2 caller and pinned Phase16 differential: 7/7 targeted source-only tests; original matrix NOT RUN. See docs/E4A_W2_CALLER_NATIVE.md.

- 2026-12-03 E4A original native B575 mode6 30/30 twice; isolated caller184/184 twice; full8248/8248 differential exact Phase16 match. Owner-approved private server input; continuous integration and hardware remain unqualified.

- 2026-12-03 E4A continuous original native reset-to-callback14/14 twice, foreground12/12 twice (512 turns,1024 callback returns per matrix), prior boot observations preserved; no physical startup/ownership qualification. Targeted13 tests PASS.

- 2026-12-03 E4A original waiting audit8/8 twice and joint W1/W2 logical boot lab16/16 twice;48 virtual host requests and0 firmware requests per matrix,64 malformed snapshot controls,22 targeted tests PASS. No forced readiness or physical channel.

- 2026-12-04 E4A/B unfrozen W1/W2 original progress and read-only timer coverage12 cases twice; booted original W1 plus existing W2 fixture file persistence8 process exits twice,56 success/8 expected faults per matrix; targeted16 tests PASS. No operational readiness or physical channel.

- 2026-12-04 E4B 4TB-class original W1 booted service witness8/8 twice exact,272 successful commands,8 terminal bounds faults,96 reopen checks per matrix; model-only geometry/failed FLUSH controls;24 selected tests PASS. No physical qualification.

- 2026-12-04 E2 explicit virtual per-LUN power lifecycle oracle,6 new groups/36 parameter combinations,34/34 targeted tests PASS; no original firmware semantics or hardware qualification.

- 2026-12-04 E4A/B joint original logical boot plus virtual power oracle,4 cases twice exact; explicit wake and reset/peer persistence, actual CPU state matches idle control; no firmware-origin traffic or physical routing.

- 2026-12-04 E4A W2 reconnect/tail original native coverage: opt-in strict SFR8D DD2C/DDCB and E8 0031, 002E/0036/0038 branch;1024/1024 original cases twice exact,512 reconnect/timer prefix;216 Python groups and598884 C CPU checks PASS. No physical hardware semantics.

- 2026-12-04 E4A original W2 callback producer and nested reconnect dispatch: six original IRAM pointer writer suffixes, original 5AE6→D2DB→BB21→6A76 with optional DE40→DF58 nested RET. 768 cases twice exact, 223 Python groups/598884 CPU checks pass. Four unforced boot contexts×64 turns did not reach reconnect; physical event admission remains unknown.

- 2026-12-04 E4A original W2 7702/DADF/C746 software transition: produced XDATA7E20=5A and IRAM pointerC746, original status000F=1 path at714E clears bit72 then next real 5AE6 dispatch installs D2DB; status0 counterexample.1024 cases twice exact,230 Python tests/598884 C CPU checks PASS; no physical status/IRQ qualification.

2026-12-04 — E4A W2 original status bit4 shadow lifecycle: 64 native 7702/DADF/C746/70A1/7133→DD40/DCA2→B7F2/DB7B→4A48/D2DB/DA0E states, 7,808 actual instructions, 960 strict original XDATA accesses, two reports byte-identical, two wrong native oracles rejected. Full236 Python,598884 C PASS. All inputs/status and scheduler admission explicitly fixture-controlled; no device/firmware, source hardware producer unknown. See docs/E4A_W2_BIT4_SHADOW.md.

2026-12-04 — EMU original W2 XDATA000F register source inventory: 13 literal DPTR site anchors independently verified against original private Ghidra; original software writes 714D/916F/97AC=01, CEA1=20, DB7B via DB86=FF; 320 original-native cases under explicit RAM-mirror vs W1C hypothesis,320 exact replays/1536 native steps/448 writes, full243 Python and598884 C CPU checks PASS. No physical 000F status or actual event producer proven. See docs/E4A_W2_STATUS000F_SOURCES.md.

- 2026-12-04 EMU E4A same native CPU from original W2 reset through naturally enabled IE84 and explicit synthetic vector43 original ISR/RETI/7F5D/D903. 64 cases twice byte-identical, 2636416 boot instructions +3176 post-IRQ steps,16 D903,247 Python and598884 C CPU PASS; no physical IRQ claim.

- 2026-12-04 — E4A original W2 same CPU auxiliary 7CFC + double virtual IRQ (original 8784/878A, 120 RETI/96 original reset cases, 72 7CFC writes, 96 original D903, two native processes exact SHA256 3361f1f977d4d4cc6dbd1e2dee9f11a7c97e69feed71071d325b6ed38f6efeb7). Two independently selected virtual register ACK models only; no physical IRQ/W1C/silicon/firmware claim. See docs/E4A_W2_SINGLE_CPU_AUX_ACK.md.

- 2026-12-04 EMU E4A original W2 858E parents and 7686/7697 producer→computed C7DC via aligned PC7CD0: 44 parent,24 producer,4 full reset prefixes, four wrong native oracles rejected,267 Python/598884 C CPU PASS. Original7E20=05 causes callback bypass; hypothetical clear ONLY modeled. No silicon IRQ/USB/W1W2/firmware claim. See docs/E4A_W2_AUX_PRODUCER_INGRESS.md.
