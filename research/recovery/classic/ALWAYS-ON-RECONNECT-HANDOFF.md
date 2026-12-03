# CLASSIC Always On — reconnect lifecycle and physical report reconciliation

2026-12-03. Existing legacy #5 / PR11, parent 6d6e192e7609645414c230b0c514aaff434a1fc5. No task or lease change. New original-only offline regression; previous reload, saved shadow, explicit STOP and timer suites retained without rerunning.

## New actual DIAG evidence

DIAG report REPORT_DIAG7P.md at 46e8b21b9895b5c5c67a77c140766b51306d1765 (blob 52a35bf73846473644faa80a148e091869845709) records completed owner trial050: 51 SCSI operations, 35 GOOD and 16 classified rejections, same logical LUN0. Power current/default/saved enable1; current/saved timer6000, default18000, changeable mask all ones. Twenty selected width comparisons agree. Standard nominal timer units imply 10/30 min; actual timing, physical bay, rail state, persistence and running-code identity are NOT established. No new device operation performed here. Actual DIAG050 is no longer missing; do not repeat it solely for this checkpoint.

## New reconnect regression

Owner-local exact original ZIP and both matching SPI copies verified by SHA256; Phase16 archive hash 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 rechecked, archived generated W2 lift SHA256 checked by test, rebuilt each invocation with GCC14.2.0 and Python3.13.5. Both logical W2 views and four register banks, independent seeded current-report-source, runtime enable, armed flag, latch, alternate continuation, mode and link observations. Start at the original reconnect continuation; explicitly execute the next original continuation that it selects. Strict fixture bus allowlist; explicit synthetic serial readiness. No physical link event, interrupt source, complete boot or transport model. Current-report-source field seeded, not a new MODE SENSE readback; previous reload/readback suite independently established that field's reporting behavior.

1024 sessions, 512 alternate continuations and 512 reconnect continuations. Of reconnect cases, 256 runtime-enabled cases rearm/reset counter, 256 runtime-disabled cases preserve the prior counter, armed and latch state. Runtime enable and report-source field preserved. 128 rearm cases have seeded report-source disabled with runtime enabled. This confirms that the reconnect continuation follows the internal policy state, not the current report-source value, within the explicit fixture. These 128 cases are NOT actual observed physical failures or proof of cold-boot-to-reconnect reachability. Alternate continuation is stopped at its selected boundary rather than executing an arbitrary target. No auto-standby expiry, physical power removal or successful ATA completion asserted.

Two positive runs exit0, exact result comparison; wrong oracle using report-source instead of runtime state rejected exit1. 32640 lift steps,1280 reads,896 writes,1536 serial events per run. Source Git blob 2000d8c8ac67ded9d5441a0d14a79a36fbdf3b2b, result blob 875e87af6dabb589e0d943426ae9609dd6d9d3b1, result SHA256 3e23e17e5ea7793d7f31ac9d1fa57576bc7a311deed648345ff38249ef125bc4.

    python3 research/recovery/classic/test_power_reconnect_local.py PRIVATE/binaries_only.zip PRIVATE/phase16
    python3 research/recovery/classic/test_power_reconnect_local.py PRIVATE/binaries_only.zip PRIVATE/phase16 --wrong-oracle

## Dependencies and disposition

Reviewed W01/DIAG46e8b21, EMU0d7f488, GHIDRA7974fa5, W088efdf5f live resume records. W01 new discovery/admission evidence and EMU dual CPU synthetic event composition do not yet establish physical ownership or boot/reconnect. W08.35 report-only packed comparisons preserve unknown all-path CODE-as-data and modified-image export hold. No sibling implementation imported. Prior explicit-command scope shows shared runtime flag is not exclusively for idle; do not globally clear it or suppress protections. Need independently reviewed effective policy across actual startup, reset, reconnect, explicit stop and recovery; verify physical rail wiring/polarity and isolation on owner-authorized spare rig, not production disks. Actual NVRAM commit, electrical protection and per-bay behavior unresolved. No new firmware image, manifests, hardware operations, private transfer, ATL or CI invocation. All four formal F03/F05 AUDIT blockers unchanged; G2 partial/G3–G6 open. Rollback by reverting new research files only.

## Amendment — linked original reload/reconnect regression

A separate same-CPU fixture connects the already qualified configuration reload and current-page builder with the actual reconnect-selected continuation, then the original idle gate prefix. The prior independent seed of inconsistent current/report flags is no longer needed: original reload itself produces the mismatch, and the original reconnect continuation rearms the timer. The entry and synthetic link observations remain explicitly controlled by the test. 1792 sessions, 896 disabled-report/runtime mismatches, all rearmed; 448 disabled-report fixtures reach the idle-body boundary under the connected observation. 500864 lift steps,59136 reads,52864 writes,3584 serial events per run. Two exact positive runs; wrong oracle rejected exit1. Source blob8cf173a2029fab72a148b799b75d69c5f13af4bf, result blob2b440aa71d5fdecc017f794cad84d03dddbdcc9a, result SHA256 5c61a4047c1e993967dd240dd235a89f8ab25106080de03ea4e828a396e06853.

    python3 research/recovery/classic/test_power_reload_reconnect_local.py PRIVATE/binaries_only.zip PRIVATE/phase16
    python3 research/recovery/classic/test_power_reload_reconnect_local.py PRIVATE/binaries_only.zip PRIVATE/phase16 --wrong-reconnect-oracle

Combined 2816 bounded sessions and 533504 lift steps across both new suites per pass; not additive physical failures or statistical probability. Exact four source/result blobs verified. No complete original boot, autonomous event admission, actual timer expiry or physical rail observation. Independent native, target qualification, hardware and nonvolatile commit not run. Existing audit/release/export gates unchanged.
