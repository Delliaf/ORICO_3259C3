# Hardkernel archive intake and differential evidence — 2026-12-02

Refs #26, #27, #17; previous [guide review](cloudshell2-jms561-2026-12-02.md). Source archives supplied locally, URLs in prior guide review. Research-only, no hardware operations, vendor binary execution or deployment. All bytes remain owner-local. This note supersedes the earlier "archive not verified" acquisition status, not its historical text.

## A — archive inventory and byte identity

Nine archives extracted read-only; ZIP member CRC checks via Python zipfile.testzip() returned None, TGZ extraction completed, four RARs extracted with libarchive.so.13. No independent authenticity or publisher signature verification. Archive hashes:

| File | Bytes | SHA-256 |
|---|---:|---|
| JMMassProd2_v1_16_14_34.zip | 834906 | `604fdddbcadfdf2fb610586a4368f555be6fcce69da09237716b05714e9d945e` |
| jsm561_fws.zip | 790213 | `0094689d76f434ba9c447ec9916e8bcb2e8f8a0261cd2b9693ad1925cad8b9cf` |
| jms561_fw_updater_onxu4.tgz | 1074260 | `af7a495066cbf1cc0451717f4f992a5ac183fbcdd875463c8acfd488102a51da` |
| raidmgr_static_cloudshell2.zip | 2264664 | `65d055a96493c78169b898730e774c2891e9c4c562250cd58982ea83144afbc7` |
| chopsmartinfo.zip | 807 | `b4addcdf5bf3677a6294cf28033a89eb4315e2a806b2f0ad7378f57b880a5d03` |
| jms561_Hardkernel_v158.001.000.001.rar | 74903 | `872ae72c8b5c60beeaca2a8ae456734e69b7ba64fd7b48bd6071881b8fdd11a3` |
| jms561b_v8.1.3.6.rar | 78464 | `266b97cc3344db77300f6640104982dab99a633233c5fe6e6b9d95aec9c5d779` |
| JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar | 77018 | `9530a84ba7edc2d238eeaeb9c076c0c80d65a9ab407cf62608f5f01972bcea09` |
| JMS561-CE702-Release-v107.001.000.003-20180706.rar | 81837 | `777b94f8caf3437673f580f31a22cae1f03a49708927dd533ad51d6975e34f90` |

The ZIP and TGZ each contain the same five firmware versions by SHA-256. MPTool ZIP and standalone Hardkernel RAR duplicate 158.1.0.1. The three other RAR images exactly match SHA-256 rows in the previous local Phase4 archive research/docs/firmware_comparison.csv. No need to redo their original intake. The Linux updater exactly matches W01's previous analyzed executable. Five Hardkernel-series images are new relative to that checked donor table, not a claim about all other sessions' local inventory.

| Version label | Image SHA-256 | W1 decoded extent (bytes) | Reset LJMP operand (origin zero) | Previously cataloged |
|---|---|---:|---|---|
| 8.0.3.7 | `c1ff88d14b756b8b3458df53d18b9c5b79463dfd86501c541ecda0e33b3eb387` | 49152 | 0xB2E0 | no |
| 158.1.0.1 | `6734b9287492288edd045f91ec665cb7f67f4b1a66ae42fca60b54a7d3e7bbe8` | 49664 | 0xB3A5 | no |
| 158.1.0.2 | `97affd2ee62d2277ecab1202a1dc73a94648d70e5fd5b031624fc76d3e546bc5` | 50688 | 0xB821 | no |
| 158.1.0.3 | `4c12e2043a64ff13371b89c63699219937e84807694bb49f46521ff833e28879` | 50688 | 0xB837 | no |
| 158.1.0.4 | `0d57dc43fca86f74ed335a4279c3d6a34cb780a842fb6fc44dd8945d2c653faf` | 50688 | 0xB837 | no |
| 107.1.0.3 | `ce18ae66b995625a03e9f4da4e7a7d95dec3969930c913a7dc574ca73600446c` | 50688 | 0xB720 | yes |
| 107.1.0.4 | `680b7c3664b2542aa0b05a0fdd7b6298896707ac185874d71c5dbd6cab2ad3ba` | 45568 | 0xA414 | yes |
| 8.1.3.6 | `3a4dd8d038cfe8615df7c7bfddc8b4a3e706ddfe26ebc4db1ce717bba345bf74` | 47616 | 0xACBE | yes |

All eight unique images 262144 bytes; two identical 0x20000 banks per image (verified byte equality). Header ASCII project field at +0x2 is 0561 in these donors, unlike target project 0565. This is donor family evidence, not proof of silicon identity or compatibility. For each bank, decode candidate W1 extent from +0x1000 (zero-tail heuristic rounded to DWORD), using previously recovered codec. All 16 inner checksums match and 16 re-encoding roundtrips reproduce input bytes. No outer CRC validation performed here. W2 comparison payload defined as [bank+0x10000, bank+0x1FFF8), not proven entire executable region. Hashes in JSON.

## A — version differential

One bank, number of differing bytes at same offsets, not instruction counts. Header/config = [0,0x1000), W1 incl padding/footer = [0x1000,0x10000), W2 incl footer = [0x10000,0x20000).

| From | To | Header/config | W1 region | W2 region |
|---|---|---:|---:|---:|
| 8.0.3.7 | 158.1.0.1 | 19 | 40029 | 57083 |
| 158.1.0.1 | 158.1.0.2 | 12 | 49696 | 48522 |
| 158.1.0.2 | 158.1.0.3 | 11 | 9742 | 4 |
| 158.1.0.3 | 158.1.0.4 | 11 | 0 | 58237 |

158.1.0.2 to .3: exact W2 payload equality, only four W2 region bytes at bank+0x1FFFC..0x1FFFF change. 9738 decoded W1 bytes differ (including last checksum word), same extent. Guide pp1–2 describes SATA Port 1 SMART display correction. Strong localization lead to W1 and config, not proof which functions were fixed. 158.1.0.3 to .4: W1 region and decoded W1 identical; W2 region 58237 bytes differ and header/config 11 bytes differ. Guide reports UAS support added. Strong localization lead to W2/config, not proof all changed bytes implement UAS. Both banks repeat these findings. The version line in header at +0x1C changes 2→3→4; other config changes observed at +0x5F3, +0x5F6/+0x5F7, +0x5FC..+0x5FF, +0x7FC..+0x7FF (union of these two transitions); no field meaning assigned here. Do not equate donor footer with target layout without CRC proof. Next: relocation-aware function matching and diff, W1 SMART handling .2/.3 and W2 UAS .3/.4; compare with baseline 0565 and existing W01 findings.

## A — tool intake

| Member | Bytes | SHA-256 | Status |
|---|---:|---|---|
| JMS561FwUpdate | 548096 | `1c3acdb7f078b67a45cf57653aaa275df7749eed66058fa18807f281c9c758a5` | Exact match to previously analyzed Linux updater |
| JMMassProd2_v1_16_14_34.exe | 2848256 | `94854107e41e3565004274694fe4fc85ee6c85e3176885089d6c1ed514633774` | PE; not yet reverse engineered here |
| CloudShell2.ini | 3362 | `848b3b7be85293d509f43435bc4fc8bc65f4020153b6e9ff38eb674a5b81ce34` | Selected configuration keys reviewed |
| JMMassProd.ini | 3374 | `01ae3e2b990b04e3531df3d8ea8fa6c9d694eebdf60c5a91fa314d36ae253677` | Selected configuration keys reviewed |
| raidmgr_static | 4609948 | `118422704dec93d2c92ce96638b7d34866cb4cacd9be2908dd385e62e1fd71c9` | ARM ELF32 EABI5 hard-float static, unstripped symbols; .debug_info present, vendor source-level DWARF not established |
| USE-15001 JMS56x_raid_manager_console_user_guide (Rev.1.01).pdf | 430346 | `22717bc400d30b6c7889a0c50e106f454d7b364f6f14a5e05bb0d8e4a75a485e` | 10 pages, 2015-02-16 revision; original JMicron manual |
| chOpSmartinfo.sh | 1613 | `356f83c18521e9d52ebf887bfb2c99f0dd5d338051bfb1228aa5fbf38fc5a752` | Source read, never executed |

Selected keys in both INIs: TableType=3, MapToHDName=1, StrBFromHDSN=0, StandbyTimer=20, EnJMS561StandbyTime=1, EnEEPROMUpdate=1, EnFWUpdate=1, EnCloneProduct=0, EnManuProdStrSourceCtl=1, EnInquiryStrSourceCtl=1. CloudShell2.ini additionally contains EnWriteTwoFlashs=0. These are configuration inputs, not proof of current hardware state or exact offsets. Both update flags enabled is reason not to run a bundled INI on target. Other identity strings and private path/log content deliberately omitted.

## A — RAID manager static inspection

ARM Thumb normalized virtual addresses (symbol value & ~1); not 8051 firmware addresses. Source is raidmgr_static hash above. readelf -h/-Ws/-wi and LLVM disassembly; no execution. Unstripped symbol table includes raidapi.c and raidmgr.c entries. Debug info exists (observed libc DWARF); full application DWARF types not verified.

| Symbol | VA | Bytes |
|---|---|---:|
| _DoScsiCmd.constprop.14 | 0x12B98 | 180 |
| _PhyDiskReadSector.constprop.12 | 0x12C4C | 262 |
| _Scrambling.constprop.15 | 0x12E30 | 3120 |
| _PhyDiskWriteSector.constprop.10 | 0x13A60 | 268 |
| _InvokeCommand.part.3 | 0x13B6C | 748 |
| _GetAllSataInfo | 0x13E58 | 96 |
| _GetChipInfo | 0x13EB8 | 100 |
| _GetSataPortInfo | 0x13F1C | 104 |
| _GetRaidPortInfo | 0x13F84 | 102 |
| _ModifyRaidParam | 0x1407C | 102 |
| _SentFisCmd.constprop.7 | 0x14220 | 160 |
| _HandShakeCmd | 0x142C0 | 328 |
| GetControllerInfo | 0x14874 | 2096 |
| GetSataPortInfo | 0x15F3C | 1072 |
| GetDiskSmartInfo | 0x18028 | 480 |
| GetFirmwareInfo | 0x18458 | 624 |
| GetHwMonitorInfo | 0x18FB0 | 1040 |
| SetStandbyTimer | 0x1976C | 200 |

- `_DoScsiCmd.constprop.14` at 0x12B98: constructs SG_IO-like header, interface id 'S'; ioctl request 0x2285 at 0x12C10, call at 0x12C16, default timeout literal 60000 ms at 0x12BCC, nonzero input override multiplied by 1000 at 0x12BD8..0x12BDC. Direction selected by input. Successful ioctl alone not proof of successful media command.
- `GetDiskSmartInfo` at 0x18028: calls _SentFisCmd at 0x18100 and 0x1817A; nearby immediates D0/D1 are candidates for SMART read data/threshold features, require full FIS structure reconstruction; not yet decoded protocol.
- `_SentFisCmd` calls _InvokeCommand at 0x1429C. Named symbol is a useful anchor for recovering vendor management framing; no wire protocol verified.
- `SetStandbyTimer` at 0x1976C sets parameter type 8 at 0x197F8, writes lower 16 bits of input register r8 to stack+0x5E at 0x197FE and calls _ModifyRaidParam at 0x19808; field offsets relative to temporary buffer, not MMIO or SPI. Full API semantics not yet recovered.
- JMicron manual USE-15001 Rev1.01 pp5,9: RAID manager's timer is in 10-second units, per RAID group; updater guide p6/8 uses minutes. Do not mix units or apply the RAID-specific timer to target individual disks without proof. Manual shows additional RA pause/resume rebuilding command, absent from the CloudShell2 help excerpt; actual binary support must be checked independently.
- chOpSmartinfo.sh replaces OMV's broad -x/--xall query options in three PHP files with an explicit subset, retains -l devstat and -l sataphy, omits SCT temperature/error-recovery log requests. Does not fix firmware, does not remove all risky SMART requests; documented historical workaround only. No shell execution.

## Reproduction and limits

Local Python 3.13.5, zipfile/tarfile, libarchive.so.13, readelf 2.44, llvm-objdump 17.0.0, pdftotext and rendering of RAID manual p5. Actual local Phase4 archive SHA256 0131314df477db8d229c9352638c27db328b10051cff693516adf19cc69afb41; existing research/tools/window1_codec.py extracted from it. Compare using Python: for each unique local donor image, assert len=0x40000, banks equal; for each bank take raw=bank[0x1000:0xfffc], n=(len(raw.rstrip(b'\\0'))+3)//4*4, decoded=transform(raw[:n]); assert verify_inner(decoded) and transform(decoded)==raw[:n]. SHA256 of decoded and bank[0x10000:0x1fff8] gives JSON fields. Pairwise zip of bank slices and count differing bytes gives above table. Expected 8 unique images/16 inner matches/16 roundtrips, actual PASS, exit 0. No new firmware image produced. Further function diff, full MPTool/RAID manager protocol reverse engineering, physical test, target SDCC build, outer CRC and release gates NOT RUN. No source binary, vendor guide, original INI, logs or private identifiers in Git.

Owner-local inputs are now available in this session, not automatically in other chats. W01 should consume at next checkpoint (avoid repeating existing donor analyses), #15 emulator should use confirmed scenarios after reconstruction; W05/W08 review timer/failure distinctions. Rollback: revert documentation-only commit.
