# E3a virtual medium — 2026-12-02

Issue #15, PR #16. Parent E2b reset docs checkpoint 02b49c81421a2c1f6adac3513d78da3d7ed57037; source checkpoint aa506ffd9dfb984731bf58e316fc73a9aaa421df. Base db5264c15f0b27717d10fb68461862c2f5b2a668; original 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Same main AGENTS and WORKSTREAMS pins and W01 handoff as E2B_RESET; no new physical evidence used.

## Contract
Independent sparse 512-byte logical sector media, capacity 1..2^48 sectors, bounded transfer of 1..65536 sectors. Optional immutable in-memory base image, sparse committed and volatile overlays. HDD/SSD/SMR labels are metadata only, not performance or physical simulation. No file or device opened by model. Read sees latest cached data; cache-enabled writes are volatile unless FUA, cache-disabled writes commit. FUA commits addressed sectors only and removes stale overlapping dirty entries. FLUSH commits all dirty sectors; disabling cache flushes first and fails without changing cache policy if flush fails. Model power loss discards dirty cache and takes medium offline; power on restores access to committed overlay. No host fsync or host-crash persistence. TRIM explicitly supported per instance, successful trim commits deterministic zero sectors and removes dirty overlapping data, an experimental policy not universal ATA behavior. No sector alignment or count coercion. Fault injection is one-shot per operation before mutation; errors carry code and operation; no fake successful response. Snapshot contains overlays, cache, online and pending faults; validates identity (name, kind, capacity, base hash, trim capability), sector bounds and state. No sharing mutable storage between two instances.

## Validation
ATL temporal-dev-server /workspace/orico-lab/e3-media (isolated copy of e2b-reset). GCC 14.2.0, Python 3.13.5, uCsim 0.8.15. 
- python3 -m unittest emulator.tests.test_media -v: 6/6 PASS, 0.019 s.
- python3 -m emulator.tools.build --test: 41/41 Python tests (14.543 s) and 567644 C checks in 9 groups PASS.
- python3 -m emulator.tools.differential: 264 uCsim cases PASS.
- 1000 seeded model operations compared to a separate 16-sector dense-array oracle after every operation. Includes cached writes, FUA, flush, power loss, trim, snapshot/restore; separate tests cover 48-bit LBA boundary, failed flush/cache disable, failed write/trim, unsupported trim, independent ports and invalid snapshots. All fixtures synthetic.
- C sanitizer suite passed at E2b-RESET; no C changes in E3a, not rerun here.
- Source blobs storage/media.py 74a48dbdce8ebdb4dbbd6f5b9ec9628b8c19ece4 and tests/test_media.py adc5ec218bd942cedf168514471788ccd0817abc verified against tested ATL bytes.
- No original SPI, physical disk or device accessed. No actual ATA/SATA, USB, DMA/NCQ, host persistent files, SMART, torn-sector/crash scheduling or firmware-driven command path tested. No hardware equivalence or completed end-to-end scenarios claimed.

## Next
E3b: file-backed isolated medium with explicit durable overlay format, IDENTIFY/SMART, timed commands/fault scheduling and independent two-port transport. E2 open items (physical mapping, timer/watchdog, ROM) remain blockers for E4 firmware-driven MMIO and E5 real boot. Do not equate media unit tests to proof of original firmware durability. Coordinator owns CI and root files. No changes to firmware, no merge or release. Rollback: revert E3a emulator-only commits.
