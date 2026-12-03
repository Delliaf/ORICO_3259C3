# Workstreams / roadmap

One issue and independent branch per stream or subtask. All start with baseline hash verification. Order is a dependency plan, not a promise of completion dates.

| ID | Owner scope | Deliverable / acceptance | Dependencies |
|---|---|---|---|
| W01 | research/boot/ | SPI layout, CRC, boot selector, recovery proof, Window 1/mask ROM map | hardware marking W06 |
| W02 | research/identity/ | trace RPM table, LUN mapping, VPD B0/B1/B2, mixed HDD/SSD regression | W01, W07 |
| W03 | research/trim/ | UNMAP descriptor validation, 48-bit bounds, capacity and physical port, error propagation, WD policy | W01, W07 |
| W04 | research/write/ | write-cache init/reset, WRITE/NCQ/FUA/FLUSH end-to-end including status and ordering | W01, W07 |
| W05 | research/recovery/ | USB reset/disconnect state transitions, abort and SATA timeout, per-LUN isolation | W04, W07 |
| W06 | hardware/ | identify components, independent complete flash dump, restore drill, sacrificial rig | owner physical access |
| W07 | tools/, tests/ | deterministic analyzer, tests, manifest checker, CI without device I/O | none |
| W08 | patches/, release/ | atomic patch manifests, independent review, test evidence, rollback, gated releases | all applicable streams |

Milestones: M0 reproducible baseline; M1 evidence closure for minimal identification change; M2 write-path and TRIM analysis; M3 isolated hardware validation; M4 owner-approved release candidate. No automatic production promotion.

## GitHub task queue

- [W01 — issue #1](https://github.com/Delliaf/ORICO_3259C3/issues/1)
- [W02 — issue #2](https://github.com/Delliaf/ORICO_3259C3/issues/2)
- [W03 — issue #3](https://github.com/Delliaf/ORICO_3259C3/issues/3)
- [W04 — issue #4](https://github.com/Delliaf/ORICO_3259C3/issues/4)
- [W05 — issue #5](https://github.com/Delliaf/ORICO_3259C3/issues/5)
- [W06 — issue #6](https://github.com/Delliaf/ORICO_3259C3/issues/6)
- [W07 — issue #7](https://github.com/Delliaf/ORICO_3259C3/issues/7)
- [W08 — issue #8](https://github.com/Delliaf/ORICO_3259C3/issues/8)

Historical initial state: all issues initially unclaimed. Independent branches should be created when a task is claimed; no placeholder or active background worker is implied.

## Amendment — 2026-12-02
W01 additionally develops native C/ASM reconstruction offline; W07/emulator has independent issue #15, path `emulator/` and PR #16. No change to existing W01–W08 ownership or release gates. Historical coordinator #17 owned synchronization and shared evidence indexes, and prepares isolated pinned integration snapshots. Native firmware target linking and emulator hardware behavior remain blocked; these are not M3/M4 approvals. See [WORKSTREAMS.md](WORKSTREAMS.md) for current checkpoints.

## Operational amendment — 2026-12-03 (ADR-0003)
LEAD owns operational status and dependencies; INT owns shared evidence, AUDIT independent reviews, INFRA tooling. Existing workstream leases continue. Prioritize P0 data-integrity evidence and scoped F05/F03 blocker resolution; parallel independent research proceeds. [TASK-17-004](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7380274827) and [TASK-17-005](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7380275683) are bounded documentation/environment follow-ups. No new strategic milestone or changed release gates. See [CURRENT_BRIEF](docs/architect/CURRENT_BRIEF.md).
