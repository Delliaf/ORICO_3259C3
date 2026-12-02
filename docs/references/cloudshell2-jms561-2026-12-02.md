# Hardkernel CloudShell2 JMS561 — firmware history and management reference (2026-12-02)

Refs #26, #17, #22/#23 and #24/#25. Documentation-only. Source: [ODROID Wiki](https://wiki.odroid.com/accessory/add-on_boards/xu4_cloudshell2/firmware_upgrade), user-supplied PDF, 11 pages, 513068 bytes, SHA256 `155a7346137d59da555712126afbddb5ec0c46039c4261678477e184aed0b691`. Wiki last update 2018-06-12 10:46; print timestamp 2026-12-02 23:43 is not a new firmware release. PDF text, visible screenshots and embedded link annotations inspected. Page references are PDF pages. Do not publish the source PDF or vendor executables; links below extracted from annotations, not guessed. Downloads and hashes of packages not verified.

## Prior coverage

Compared pinned W01 head `0e299360d07d9667e5566c5361698953157ebac7`: [initial codec report](https://github.com/Delliaf/ORICO_3259C3/blob/0e299360d07d9667e5566c5361698953157ebac7/research/boot/2026-12-01-mptool-deep.md), [Phase 2](https://github.com/Delliaf/ORICO_3259C3/blob/0e299360d07d9667e5566c5361698953157ebac7/research/boot/phase2/REPORT_PHASE2_RU.md), [Phase 4](https://github.com/Delliaf/ORICO_3259C3/blob/0e299360d07d9667e5566c5361698953157ebac7/research/boot/phase4/REPORT_PHASE4_RU.md). Linux JMS561FwUpdate already analyzed (SHA256 1c3acdb7f078b67a45cf57653aaa275df7749eed66058fa18807f281c9c758a5, ARM Thumb codec), MPTool v1.16.14.1 and FwUpdateTool v1.19.17.6 studied; generic NVRAM getter rejects 56x, dedicated 56x timer API recovered, generic offsets not established for target. Phase4 includes CE702 107.1.0.3/.4 and Radxa 8.1.3.6 donor families. Exact Hardkernel 158.x series, v1.16.14.34 executable analysis, raidmgr_static analysis and guide-specific SMART issue inventory not found in inspected reports. This is not exhaustive search of all owner-local archives or every branch. Check local inventory before acquiring duplicates.

## Findings

### HK-01 — P0; W01/W05/W07

Source: PDF pp. 1, 2.

- Report: Hardkernel revision history: standard JMS561b 8.0.3.7 (2016-09-19) SATA error/disconnect on SMART especially devstat on second disk; 158.1.0.1 (2017-06-16) BOT only, Linux RAID application; 158.1.0.2 (2017-07-28) WD My Book Duo-like SMART reporting, duplicated serial/SMART on two devices; 158.1.0.3 (2017-08-03) SATA Port 1 SMART log display fix, duplication remains; 158.1.0.4 (2017-09-06) UAS enabled, unresolved disconnect and duplicate identity. RAID manager display labels V9E.01.00.01 for first three releases and V9E.01.00.04 for last; do not use display label alone as exact donor version.
- Limit: Vendor report for CloudShell2 RAID hardware/firmware, not ORICO. Vendor attributes disconnect to UAS host drivers and identity duplication to hardware RAID limitations; causal explanation not independently validated. Document does not establish whether non-RAID paths can fix it.
- Follow-up: Acquire versioned donors owner-local; hash and compare image format, decoded W1/W2 function signatures, per-port SMART and transport changes between .001/.002/.003/.004. Verify exact version from binary, not filename.

### HK-02 — P0; W02/W04/W05/emulator

Source: PDF pp. 1, 9.

- Report: Some drives stop responding or detach during SMART queries and do not return until reboot. devstat especially on second disk (revision table); Hardkernel OMV workaround removes -l scttemp and -l scterc for 158.1.0.4.
- Limit: No CDB trace or root cause; not all SMART is unsafe. Our PR11 incident began with READ(16) timeout, no proof these queries caused it. No reproduction on ORICO.
- Follow-up: Offline static trace ATA pass-through(12/16), port selection, SMART/READ LOG EXT and SCT command/data phases; model second disk, unsupported log, slow/aborted response, pending writes, mixed commands, UAS/BOT and bounded recovery. No new hardware commands; unsupported/failing command must return honest status, preserve healthy port.

### HK-03 — P0; W01/W05/W08

Source: PDF pp. 6, 7, 8.

- Report: JMS561FwUpdate CLI documents -t in minutes: 0 disables auto spin-down, 1/2 do not work, minimum working/default stated 3. Supports timer-only update or update with firmware. -nNV takes precedence over -t; internal-code mode may use default NVRAM despite requested behavior. Guide requires safe power cycle for firmware activation.
- Limit: Documented behavior for CloudShell2 release; no proof same units, bounds or persistence on ORICO. -nNV wording update without NVRAM does not establish byte-for-byte preservation or bank mapping; timer not power rail control. No power cycle authorized.
- Follow-up: Compare host utility option parsing, W01 Phase2 56x-specific getter 100173F0/10016680 and setter 10006950, and Linux MODE SELECT power page path. Verify units and exact config write/readback boundaries offline; preserve all unrelated settings, distinguish temporary vs persistent timer.

### HK-04 — P1; W01/W08

Source: PDF pp. 3, 4, 5, 6.

- Report: Windows GUI screenshots show Type 3 EEPROM profile, separate EEPROM Update/Verify and Firmware Update/Check, clone option, Write Two Flash, string source options and Standby Timer. Guide downloads 1.16.14.34, step text references executable 1.16.14.1; p3/4 screenshots show 1.16.14.1, p5/6 show 1.16.14.34. Firmware example selection .004; success screenshot shows another filename (do not infer exact written image from success alone).
- Limit: Mixed versions/screenshots; no original INI/config bytes or execution trace. UI options do not prove physical flash count or actual rail behavior; preserve original identifiers and config.
- Follow-up: Extract archives locally; compare GUI gates, INI keys, Type 3, clone, two-flash and update/verify logic with existing static W01 analysis; don't execute or flash.

### HK-05 — P0; W01/W02/W05/W07/emulator

Source: PDF pp. 10.

- Report: JMS56X HW RAID Manager V8.0.0.1 console utility; described as supported after 8.0.3.7. Documented management surface includes enumeration/controller status (GC/DC), RAID and SATA info (SR/SS), per-disk SMART (SM), firmware version (SF), rebuilding progress (GR), identify disk (ID), standby timer (ST), alarm (SA), RAID create/delete (CR/DR), spare add/delete (AS/DS), exit (EX).
- Limit: Human CLI commands are not wire protocol; actual semantics and availability on ORICO unknown. Some operations destructive or modify persistent state. Even apparently informational calls can trigger known SMART failures.
- Follow-up: Static analysis of included user guide and executable: identify SCSI CDB or vendor request dispatch, response structure, controller/RAID/physical disk indexes, register access and error handling. Compare W01 service commands and emulator unknown traps. No live execution.

### HK-06 — P1; W01/W08

Source: PDF pp. 7.

- Report: Linux firmware update output says backup ROM code and programming/compare success; examples combine update with backup path.
- Limit: Marketing/UI term ROM code does not prove internal mask ROM extraction or standalone backup-only path. Successful compare does not imply safe firmware or physical behavior.
- Follow-up: Compare extracted updater exact hash with existing W01 reverse engineering; distinguish external SPI backup from immutable ROM, check readback length, coverage and metadata exclusions.

## Acquisition queue

| Archive | Source page | Priority | Purpose |
|---|---:|---|---|
| [jsm561_fws.zip](https://wiki.odroid.com/_media/accessory/add-on_boards/xu4_cloudshell2/jsm561_fws.zip) | 3 | P0 | Versioned Hardkernel donor firmware series; contents and archive hash not yet verified |
| [raidmgr_static_cloudshell2.zip](https://wiki.odroid.com/_media/accessory/add-on_boards/xu4_cloudshell2/raidmgr_static_cloudshell2.zip) | 10 | P0 | Static analysis of JMS56X management utility and included guide; protocol and actual effects unverified |
| [JMMassProd2_v1_16_14_34.zip](https://dn.odroid.com/cs2/JMMassProd2_v1_16_14_34.zip) | 3 | P1 | Already indexed IXBT-02; compare hashes and embedded configuration with earlier v1.16.14.1; do not assume same binary from mixed guide labels |
| [jms561_fw_updater_onxu4.tgz](https://wiki.odroid.com/_media/accessory/add-on_boards/xu4_cloudshell2/jms561_fw_updater_onxu4.tgz) | 6 | P1 | Compare extracted Linux executable SHA256 against already-analyzed 1c3acdb7f078b67a45cf57653aaa275df7749eed66058fa18807f281c9c758a5 |
| [chopsmartinfo.zip](https://wiki.odroid.com/_media/accessory/add-on_boards/xu4_cloudshell2/chopsmartinfo.zip) | 9 | P1 | Inspect workaround source and exact SMART command exclusions; do not execute or change host software |

Exact URLs are embedded in PDF. Availability, contents, compatibility, hashes and license of external archives NOT VERIFIED. Store owner-local, never commit original or decoded vendor binaries. Inspect offline and compare to prior hashes; no execution against connected devices. No cross-flash.

## Interpretation for our target

Higher-quality external vendor documentation, but target applicability remains C until independently validated. No new F IDs or changes to shared MMIO/ABI evidence. Project 0565, USB 152D:0561, version 105.1.0.7 remain our baseline; physical JMS561 vs JMS561U still unresolved. Separate SMART log reporting from successful disk completion, per-LUN/physical-port selection from RAID virtual identity, host UAS from device firmware error paths, logical spindle standby from actual power. No intentional HDD rail-off except owner-controlled manual shutdown; preserve real electrical/thermal protections. Existing workstreams continue on own branch, consult this at next normal checkpoint. No hardware operations, executable analysis or new image tests in this task. Rollback: revert documentation-only commit.
