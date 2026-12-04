# Regression matrix — planned, not executed

All scenarios require deterministic event order and explicit model provenance. Expected invariants below are test design, not claims about stock hardware. Record image SHA, bank/window, clock model, trace, expected/actual, confidence A/B/C, model revision and stop reason. None has an end-to-end firmware result at E0.

| ID | Scenario | Expected invariant / oracle | Evidence and model state |
|---|---|---|---|
| S01 | Cold boot | first unknown operation traps; record reset and mapped CODE | PR14; actual reset mapping unknown |
| S02 | Two drives | two independent identities and stable mapping | PR12 F01/F02; mapping not proven |
| S03 | HDD + SSD | RPM and TRIM are independent; remap LUN/port | PR12 synthetic 144/256 stock mismatch vs intended oracle, not real failure rate |
| S04 | Read/write | data and per-LUN ranges match | F02/F03/F04; no data path model |
| S05 | FLUSH/FUA/TRIM/SMART | no success before required persistence; failures visible | PR9 F04–F06; F03; physical FUA unresolved |
| S06 | Parallel load | no cross-disk data, tag or queue contamination | PR14 phase7/9; hardware queues unknown |
| S07 | Queue overflow | bounded queue and explicit backpressure/error | PR14 phase7/9; host queue count is not NCQ depth |
| S08 | SATA timeout | failed operation is never GOOD; log reset scope | PR11 F07/F08 |
| S09 | SATA hang | deterministic timeout without indefinite silent progress | PR11/14 |
| S10 | USB disconnect/reconnect | abort outstanding commands explicitly | PR11 F07 |
| S11 | Suspend/resume | no invented rail state; preserve explicit event ordering | PR13/14; power semantics unknown |
| S12 | Per-port reset | record both LUN outcomes; desired isolation vs actual stock | PR11 F08 |
| S13 | Global reset | abort commands; never fabricate successful completion | PR11/14 |
| S14 | Power loss | separate volatile cache and stable image | F04–F06 |
| S15 | Crash recovery | compare acknowledged durable data and exact errors | F05–F08 |
| S16 | Data integrity | sector-level hashes plus cross-LUN and range checks | F02–F08 |
| S17 | Always On | standby policy separate from required safety/reset | PR13/14; GPIO and rail control unknown |
| S18 | Known stock incident | injected LUN1 timeout → record LUN0 abort, USB removal/rearrival; compare order and divergence | PR11 observed host chronology; firmware root cause unknown |

### Pinned scenario references

- [PR9 W04](https://github.com/Delliaf/ORICO_3259C3/pull/9): DDA4 waits while bit 0x10 set; B8D0 inspects XRAM 7098/343A/7E2D; CC8E synthetic stub in prior test, not hardware completion. W2 CPU 94AE–94B6 recognizes a candidate FUA flag (bit19), not proven ATA FUA. No GOOD after error invariant applies regardless.
- [PR11 W05](https://github.com/Delliaf/ORICO_3259C3/pull/11): LUN1 READ(16), LBA 0x606608, 8 blocks; 15 s host timeout; LUN0 aborted, parent USB removed, NTFS delayed write failures, later re-enumeration. VMware proxy is a possible confounder, not proven cause. Host max queue 726 is not device NCQ depth. Use a relative sequence, not a causal hardware reconstruction.
- [PR12 W02](https://github.com/Delliaf/ORICO_3259C3/pull/12): IRAM40 logical index vs IRAM43 mapped index; capability table 3FA9 and RPM table 4C00. Exact model tests use injected values; RPM source not proven.
- [PR14 W01](https://github.com/Delliaf/ORICO_3259C3/pull/14): Window1 reset/phase6 vector evidence, phase7 queue context records, phase9 transport gates, phase10/11 SRST/FC02/FCD8 boundaries; no physical DMA/IRQ/rail proof.

Differential tests must classify differences as explicitly allowed by a versioned expectation, unexpected, or indeterminate because a model trapped. Equal synthetic traces do not establish device equivalence.

### E3c model-level checkpoint (2026-12-02)

See [E3c report](E3C_QUEUES_DMA.md). **All 18 full firmware-driven acceptance scenarios remain NOT RUN.** The following are synthetic partial checks only, not status upgrades for F01–F08:

| Scenario | Executed model-level checks | Remaining boundary |
|---|---|---|
| S02–S05 | Independent media/IDENTIFY, RPM/TRIM separation, ATA transfers, persistence and explicit failures | Firmware LUN mapping / transport |
| S06–S09 | 64 tags, parallel disjoint commands, overlapping order, overflow, deadlines and hang | Real SATA queues / timing |
| S10–S13 | Abstract disconnect/reconnect, suspend, port/global reset and abort | USB/link/rail and actual firmware IRQ |
| S14–S16 | Volatile/durable overlays, abrupt process reopen, sector oracle, DMA bounds and port isolation | Physical power interruption and end-to-end firmware |
| S18 | Same synthetic initial state: independent timeout versus explicitly injected global reset; distinct completion results and data outcome | Actual LUN routing, USB removal/rearrival, root cause |

S01 and S17 remain open for actual boot and standby policy. No real SPI or hardware run.

### E4A / E4C original-code checkpoint

S01 now has eight bounded original reset-entry diagnostic executions (strict and explicit alternative policies), but no full cold boot. W2 reached SFR A8 after 25081 instructions under candidate scratch mapping. Original W2 SPI A22A runs with a bounded experimental PIO model, including permanent busy without inferred timeout. See [E4A/E4C report](E4A_ORIGINAL_E4C_SPI.md). All 18 full firmware-driven acceptance scenarios remain NOT RUN to completion; original USB/SATA data path not yet linked.

### E4A-IE / IRQ checkpoint

Original W2 boot candidate advances to E8 SFR write at A968 (25083 instructions). Four original interrupt entry paths in both banks tested with explicit injected IRQ and synthetic IE source bindings, stop on first unmodeled read. These checks do not prove device IRQ routing, recovery or a complete ISR. Full S01–S18 acceptance remains incomplete. See [E4A-IE/IRQ](E4A_IE_IRQ.md).

E4A-ISR: original handlers now reach RETI in 3264 explicit synthetic status cases across both W2 banks, with deterministic replay. Other cases stop on unsupported MMIO. No complete device-triggered IRQ or full S01–S18 acceptance. See [matrix](E4A_ISR_MATRIX.md).

E4B: model-level ATA requests now generate explicitly routed original W2 IRQ execution; two disks, FUA/FLUSH, UNC and timeout, retained failure status, pending second-port notification, joint replay tested. Original W1 checksum loops process virtual IDENTIFY/SMART payloads. These are bounded original-code partial checks, not full firmware-driven S01–S18 completion. See [E4B](E4B_EVENTS_ATA.md).

E4B-TASKFILE: bounded original W1 packet-copy producer now drives virtual ATA via explicit candidate decoder, then original W2 handler in separate sessions. 176 cases cover mixed media, read/write, FUA/FLUSH, cache disable, SMART/TRIM, bounds/UNC/timeout, independent media sentinel and replay. No physical bank/port map, firmware DMA, USB host request or full S01–S18 acceptance. See [taskfile report](E4B_TASKFILE.md).

E4B-READBACK: original W1 prefixes now process injected response bytes and produce descriptors after virtual ATA / original W2 IRQ. 288 bounded payload cases, strict copy bounds and no transfer on failed results, separate harness joins sessions. No autonomous firmware DMA or full S01–S18 acceptance. See [readback report](E4B_READBACK.md).

E4B-QUEUE: original W1 command submission and circular-list helpers now execute; 192 successful local queue cleanups after explicit virtual ATA/original W2 return, 64 faulted queues retained, no fabricated success. Separate original W2 session and explicit response entry remain; no full host transmission or S01–S18 acceptance. See [queue report](E4B_QUEUE.md).

E4B-COMPLETION: original W1 marker writers and completion discriminator now execute before local cleanup and response prefix. 288 successful local paths, 64 hypothetical failure callbacks checked with actual W2 trap/queue retained. 8272 stops at unknown 8F integrity write; no full host packet or S01–S18 acceptance. See [completion report](E4B_COMPLETION.md).

E4B-INTEGRITY: bounded original response finalizer reaches RET and schedules 99A2 using explicit FB stream or host CRC hypothesis. Pre-loss matrix passed; restored source needs rerun. No full service-to-finalizer integration, physical integrity engine or host delivery. See [integrity report](E4B_INTEGRITY.md).

E4B-FINALIZER: 96 successful original service lifecycle paths through nested finalizer RET with explicit CRC hypothesis and 25 bounded 99A2 cases. No actual peripheral invocation, failed W2 recovery, or full USB transfer. See [finalizer report](E4B_FINALIZER.md).

E4B-REQUEST: original W1 gate and three management groups execute under explicit status/CRC fixtures. 1536 gate cases,96 management chains; no actual gate-to-ATA or USB completion, full S01–S18 acceptance not established. See [request report](E4B_REQUEST.md).

E4B-DEFERRED-ATA: original request to local ATA reply now exercised for 48 read-like chains; 16 W2 failure paths retain pending state with no response. Explicit callback and peripheral fixtures, no physical USB delivery, full S01–S18 not established. See [deferred ATA report](E4B_DEFERRED_ATA.md).

E4B-WRITE: bounded original service request paths for WRITE/FLUSH/FUA/cache policy with explicit virtual-media persistence and peer isolation. 304 successes,64 expected failures,80 target power cycles. First matrix PASS; repeat not confirmed due sandbox loss. No continuous firmware scheduler, physical DMA/USB or full S01–S18 acceptance. See [write report](E4B_WRITE.md).

E4B-PERSISTENT: 16 persistent sessions execute 240 successful original service-command paths and 16 retained faults, actual ABF1 computed jumps. Fixed route per instance, explicit readiness/IRQ/CRC and data transfer fixtures, no original cold boot or USB transport. See [persistent report](E4B_PERSISTENT.md).

E4B-MAIN-LOOP: original W1 93C3 scheduler, actual callback stack frames and registration/unregistration execute in 16 persistent service sessions; 2992 loop turns,240 successful commands,16 retained failures. Explicit receive/completion and readiness events, one route per instance, no original cold boot or USB transport. See [main-loop report](E4B_MAIN_LOOP.md).

E4A-STARTUP: bounded W1 logical reset-to-main-loop then104 original service commands/8 retained faults in continuous W1 sessions. Explicit config/UART/receive/completion/ready events; separate W2 prefix stops at C017. No physical reset, ordinary USB/SCSI, concurrent F7/FD or complete S01-S18 acceptance. See [startup](E4A_STARTUP.md) and [interventions](INTERVENTIONS.md).
