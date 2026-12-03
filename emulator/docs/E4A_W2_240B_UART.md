# E4A-W2-240B-UART — recovered tested source checkpoint

2026-12-03, #15 / PR16, parent fcd1f541b8dca36e34b01653a0287e43b119eacd. The coordinator's orico-infra-lab became Stopped/ready=false after the previous session. get_command_result(d4ab0228a1dd429eafa560a133bee24a) failed INVALID_ARGUMENT: Sandbox 'cgpt-60c0c68b1b35980aa83b18c1-orico-infra-lab' did not become ready before command dispatch. Reported #17 comment 7362740739. No lifecycle action. Current main six governance blobs unchanged. Reviewed W01/DIAG 27354da50ff481bc0f733eaa15c9d0e247a46441, W05 c5cf610d4086050a43842f5409d4f2a9e2b148cc, W08 c3185b2348502ee0ae3dae1343b8658ede132795, Ghidra 7dab86687242671aa853feb67265f29022138806 handoffs. DIAG owner isolated single expendable disk: 13/13 SCSI GOOD, SuperSpeed UASPStor, RC16 physical exponent0, LBPME/LBPRZ0 despite VPD B2 LBPU1, B1 rotation1; actual disk type/installed firmware hash not established. No hardware extrapolation. W05 static group selection/recovery, actual ownership open. Ghidra all43 MOVC inventory but all-path TOP remains. No sibling integration.

## Recovered source

Exact previous ATL-tested Git blob IDs verified from GitHub:
- core/cpu.c 2e889be8ac81c5e39ccd64c0419969c8df880c6d
- core/cpu.h 4bd4e7bcd6e033c8ea8e174bd6c8dc0fc1cea169
- core/session.c fe4521e3e842d8c715c4950fbaa57721dcb660ab
- runner.py c92fa5e75a0e91db040cd35758a0300f50c549cd
- tools/w2_boot_uart.py 170b500f8350d40cff425ebdc20858f4c744b386
- tests/test_w2_boot_uart.py 8fcc8b8c268c5728e43ab87a63e5ba1798abebce

Optional w2-uart profile=4 retains mode3 startup permissions; ABI15 with additive capability discovery, older ABI15 libraries reject new profile. DCD9 SFR98 read, DCDE original AND FD (observed resulting50), DCE1 SFR99 TX requires SFR98=50. No automatic TI. Original reset initializes SFR98=52 at entry; explicit per-TX instruction-tick completion sets TI only with pending transmission. No physical UART speed, transport, wiring or firmware patch. No direct PC/stack assignment. Existing w2 profile continues to trap at DCD9. Optional wrapper retains event sequence and pending TX in snapshot. No UART output content published.

## Previous session directly observed native results

Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Python3.13.5, GCC15.2, ABI15. Three targeted unit groups PASS (native site/op/value denial, TX and completion replay, profile identity). Full scenario command request 499d1a84303f4404b62fb5a5bc6582bf returned completed exit0 'W2 UART: 34 cases / 34 replays'. First run report SHA256 972bc9d893a9d19903409997a5ebdb096b570da1998a11a94996d41278515b99; matrix 5294bd06ba8d4cf6c411772aa71cd817df9fc3995ea64c66771e1d829c87c592; report Git blob hash d90d07dbbe4ba87e00f14044f6a2e292c281a693 (not uploaded; exact original JSON unavailable). Both banks agree, 17 scenarios per bank. 13 table entries plus two default selector bytes execute original 5AAD computed JMP; 11 named entries reach AB3C/4FF8, two named and two default values reach A23B/7140 rejected extra SPI. Missing TI completion retains loop with one TX/zero completions at26855. Delayed64 case reaches AB3C at28402 with31 TX/30 completions and pending28462, not forced ready. Regular ticks2 paths 26732..26937 instructions and26..38 TX/completions. Table per bank:
| first reply byte | jump CPU | retired | TX |
| --- | --- | ---: | ---: |
| 1C | 2498 | 26732 | 31 |
| 1F | 24A5 | 26780 | 33 |
| 20 | 24AF | 26745 | 30 |
| 37 | 24C2 | 26777 | 32 |
| 62 | 24CF | 26803 | 33 |
| 7F | 24E2 | 26735 | 26 |
| 8C | 2500 | 26810 | 32 |
| 9D | 250D | 26757 | 26 |
| A1 | 252B | 26904 | 38 |
| BF | 2538 | 26842 | 31 |
| C2 | 2548 | 26857 | 32 |
| C8 | 257B | 26937 | 38 |
| EF | 2588 | 26912 | 35 |
| 00 | 2595 | 26819 | 26 |
| FF | 2595 | 26819 | 26 |

Repeat request 7031afe527b0497e83808e0c5f6a24e1, full regression/sanitizer request d4ab0228a1dd429eafa560a133bee24a started in previous session, final result unavailable. Treat as NOT CONFIRMED, not PASS; no full repeat/new regression claim. Earlier first-run assertion failure on outstanding TX corrected and final exact source run passed. No independent Ghidra/uCsim replay here. Reproduction:
    python3 -m emulator.tools.build --test
    python3 -m emulator.tools.w2_boot_uart /owner-local/binaries_only.zip --out /owner-local/boot-uart1.json
    python3 -m emulator.tools.w2_boot_uart /owner-local/binaries_only.zip --out /owner-local/boot-uart2.json
    cmp /owner-local/boot-uart1.json /owner-local/boot-uart2.json

Next strict AB3C/4FF8 path, 240B additional SPI transactions and actual foreground dispatch. Native full replay pending restored lab. Source recovery is not new native execution, hardware validation, USB/ATA/dual-port success, or release approval.


## Restored ATL qualification — 2026-12-03
Coordinator restoration #17 comment7363106175; clean assigned worktree at 9610ebef7b4410d986a5e942f87f10ea8f09e67f. Reacquired owner-authorized pinned archive outside Git, SHA verified. Exact UART report recovered by new native execution:34 cases/34 replays, SHA256 972bc9d893a9d19903409997a5ebdb096b570da1998a11a94996d41278515b99, Git blob d90d07dbbe4ba87e00f14044f6a2e292c281a693, identical to previously observed original run. Full build --test exit0:130 Python tests,598884 C step/trap checks across18 groups. Prior repeat/full regression uncertainty resolved; sanitizer not rerun. No hardware or lifecycle actions. Current next AB39 continuous native transfer. W01/DIAG 41016b4 physical host-visible RAM capture is conditional, not reset default or DMA producer; W05 080d8ea scope; W08 f86adf2; W07 4dd9342 selector independent evidence.
