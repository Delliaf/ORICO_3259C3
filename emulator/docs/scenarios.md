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
