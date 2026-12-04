# W2 UART and inline byte selector, local C replay (2026-12-03)

W07 #20 / PR21, parent 7dab86687242671aa853feb67265f29022138806. Current main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e governance and board re-read. W01/DIAG 27354da50ff481bc0f733eaa15c9d0e247a46441: Phase23G unchanged, owner isolated C3 bench evidence does not establish installed image identity. W05 c5cf610d4086050a43842f5409d4f2a9e2b148cc recovery preflight, no new edits. W08 c3185b2348502ee0ae3dae1343b8658ede132795 unchanged. Emulator fcd1f541b8dca36e34b01653a0287e43b119eacd reset-origin SPI sequence reaches DCD9 but not further. ATL orico-infra-lab phase Stopped, ready=false; run_command status=starting stage=stopped, "The sandbox is stopped." Coordinator #17 comment 7362739114; no lifecycle actions. Local Python3.13.5/GCC14.2.0 fallback with exact owner-local archives, not new Ghidra or native emulator run.

## Original local scope and contract

W2 both identical decoded views SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; both raw SPI reads/header and ZIP/Phase16 hashes checked. Reused pinned Phase15 lifted C directly from verified archive, compiled with warnings as errors; Python independent table walk and pinned Phase16 switch CSV cross-check, not an independent machine-code execution engine.

Original local caller at 2439 follows PIO return, DDAE newline, D8B3 string with literal pointer, four 347A..347D XDATA reads and CE80 formatting using BDD2 nibble table, DDAE newline, reread 347A, call 246A->5A93. Also direct call 48EE->5A93. 5A93 pops high/low stacked return address into DPTR0 SFRs, uses R0 as selector, scans three-byte records (target high/low, byte key), zero target pair sentinel followed by default target. Actual 5AAD computed JMP reaches target with ACC=0, DPTR=target, SP restored to pre-LCALL value; no ordinary RET at helper. Table 246D has 13 keys plus default, 48F1 has 28 plus default. All 256 selector values for each caller, four PSW banks, two SP, DPS0. Startup fixture starts 2439, not reset, supplies four XDATA bytes and explicit SFR98.TI readiness (0/1/2 delayed polls per key, no timing claims). Stops immediately at computed branch target; no subsequent hardware or flash policy qualification. All ordered CODE addresses/values, XDATA read addresses/values and SFR99 output checked; XDATA writes denied. Peak observed SP+4, not a global stack bound.

DPS1 with supplied DPTR1=FFFF faults at 5A99 on out-of-view CODE read in model despite POP into DPTR0; DPS2 explicitly rejected by lifted model. Permanent TI=0 holds at DCDB after 32 polls, no writes. These are local fixtures, not proof of actual reset-state reachability or silicon fault semantics. No IRQ injected. Unknown all-path domains remain TOP.

## Results

Two identical successful runs, 4096 standalone selector cases +4096 startup cases,4 busy +4 DPS1 +4 DPS2 cases; 3078776 attempted C steps including 8 faulting steps,374160 CODE reads,106496 UART writes,20480 XDATA reads, peak SP+4. Trace SHA256 e756d7b76a62b7f101fe7343e9acbc3a9fb26677b143bfbab0528aa9d5e00e1b. JSON SHA256 ac498c2acbe18783149b0be6fe0463158592d459e9b49b526378998a8642c99d. Python compile PASS. Source SHA256 941b63d485971546754113d73edd5d62c25ea42dc74ff5c44644919a612705f6; Git blob d3e893cd6a265d006a3dccca40621007aec6e22e.

    python3 w2_selector_replay.py /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip /owner-local/binaries_only.zip

No images/listings/traces uploaded. New Ghidra/native-emulator comparison NOT RUN: stopped ATL; prior Ghidra local UART replay remains valid only for its own cases. Next independent selector/UART P-code and strict emulator cross-check, pointer producer provenance and W1 shared tails/ABI. No firmware, hardware, lifecycle, CI, merge or release changes.
