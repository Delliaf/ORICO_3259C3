# Owner-uploaded reference intake — 2026-12-02

Archive-only branch; do not merge into development. Repository public. Existing owner-uploaded files moved without byte changes. Redistribution rights and publisher authenticity not verified. Do not mirror, run vendor tools against hardware, or cross-flash. No new private inputs may be uploaded by agents. Existing owner backup retained only on explicit owner request; may contain device-specific identifiers. No history rewrite performed.

27 files, 27733889 bytes, distinct archive SHA-256 values.

| File | Bytes | Purpose |
|---|---:|---|
| [JMS561_107.01.00.04(station-drivers.com).zip](<firmware_donors/JMS561_107.01.00.04(station-drivers.com).zip>) | 3161085 | 53 files; CE702 .3/.4 images and MPTool 1.16.16.5 binaries match known copies; includes OEM hibernation XLS and distinct INI |
| [jms561_Hardkernel_v158.001.000.001.rar](<firmware_donors/jms561_Hardkernel_v158.001.000.001.rar>) | 74903 | Duplicate image in series ZIP; original packaging retained |
| [JMS561-CE702-Release-v107.001.000.003-20180706.rar](<firmware_donors/JMS561-CE702-Release-v107.001.000.003-20180706.rar>) | 81837 | CE702 donor; previously cataloged image |
| [jms561b_v8.1.3.6.rar](<firmware_donors/jms561b_v8.1.3.6.rar>) | 78464 | Radxa donor; previously cataloged image |
| [JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar](<firmware_donors/JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar>) | 77018 | CE702 donor; previously cataloged image |
| [JMS56x-main.zip](<firmware_donors/JMS56x-main.zip>) | 5568515 | Mixed xRetia JMS56x research archive, includes tools and firmware; provenance and member inventory to verify |
| [jsm561_fws.zip](<firmware_donors/jsm561_fws.zip>) | 790213 | Five Hardkernel-series images; priority |
| [cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf](<manuals/cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf>) | 513068 | ODROID guide |
| [JMS561_Product+Brief.pdf](<manuals/JMS561_Product+Brief.pdf>) | 159202 | JMS561 brief 2014-02-11, QFN64 and 8051/VIA ROM diagram |
| [jms561u.pdf](<manuals/jms561u.pdf>) | 118226 | JMS561U rev0.1.0, QFN76 and pinout; confidential/copying prohibited marking, already owner-uploaded; no further mirroring |
| [binaries_only.zip](<owner_backups/binaries_only.zip>) | 232659 | Existing owner-uploaded backup retained by explicit owner request; original read-only, not for redistribution or CI |
| [chopsmartinfo.zip](<vendor_tools/chopsmartinfo.zip>) | 807 | Historical OMV workaround; do not execute |
| [FwUpdater561U_v1_0_2_0.rar](<vendor_tools/FwUpdater561U_v1_0_2_0.rar>) | 457288 | Same updater EXE as ZIP; extra readme; retained original packaging |
| [FwUpdater561U_v1_0_2_0.zip](<vendor_tools/FwUpdater561U_v1_0_2_0.zip>) | 754745 | JMS561U updater; embedded firmware resource not extracted in this intake |
| [FwUpdateTool_v1_19_17_6.rar](<vendor_tools/FwUpdateTool_v1_19_17_6.rar>) | 766712 | Original RAR packaging; extraction not checked in this intake |
| [FwUpdateTool_v1_19_17_6.zip](<vendor_tools/FwUpdateTool_v1_19_17_6.zip>) | 1085837 | ZIP packaging of same named tool version; member equality not yet verified |
| [JMMassProd_v1_16_15_12.zip](<vendor_tools/JMMassProd_v1_16_15_12.zip>) | 1076590 | Intermediate MPTool release; test.bin matches 1.16.16.5 |
| [JMMassProd_v1_16_16_5.zip](<vendor_tools/JMMassProd_v1_16_16_5.zip>) | 1780563 | 4PDA package; same EXE/DLL as Station-Drivers package; different INI, JMS583 images and logs |
| [JMMassProd_v1_16_16_7.rar](<vendor_tools/JMMassProd_v1_16_16_7.rar>) | 1099080 | Additional MPTool version |
| [JMMassProd2_v1_16_14_1.exe](<vendor_tools/JMMassProd2_v1_16_14_1.exe>) | 2621440 | Earlier MPTool; static inspection only |
| [JMMassProd2_v1_16_14_34.zip](<vendor_tools/JMMassProd2_v1_16_14_34.zip>) | 834906 | MPTool; static analysis only |
| [jms_fw_reader.rar](<vendor_tools/jms_fw_reader.rar>) | 20687 | Reader executable and readme/history; actual 56x compatibility not verified |
| [jms561_fw_updater_onxu4.tgz](<vendor_tools/jms561_fw_updater_onxu4.tgz>) | 1074260 | Linux updater and donor series; updater previously analyzed |
| [Jms561-fw-update.zip](<vendor_tools/Jms561-fw-update.zip>) | 434393 | Radxa updater package; may overlap prior Linux updater |
| [Jms561-mptool.zip](<vendor_tools/Jms561-mptool.zip>) | 1235352 | Radxa MPTool package; compare archive members before reanalysis |
| [raidmgr_static_cloudshell2.zip](<vendor_tools/raidmgr_static_cloudshell2.zip>) | 2264664 | ARM ELF and JMicron manual; priority |

| [JMicron_MPTool_1.16.16.3.zip](vendor_tools/JMicron_MPTool_1.16.16.3.zip) | 1371375 | 4PDA Stasiz 2026-06-18; ZIP CRC previously checked; distinct EXE/DLL from 1.16.16.5; test.bin matches known test.bin; original packaging contains third-party logs, do not mirror. |

Verify from repository root with `sha256sum -c resources/SHA256SUMS.txt`. [MANIFEST.json](MANIFEST.json) includes original blob IDs and selected member matches. Different original packages are retained even when EXEs or firmware members coincide. Station-Drivers CE702 .3/.4 images match known donors; MPTool 1.16.16.5 EXE and DLL match the 4PDA package, INIs differ. FwUpdater561U RAR and ZIP contain identical EXE, RAR additionally has readme. Two original 512 KiB SPI reads match baseline raw SHA-256, not ZIP SHA-256. No execution, target build, hardware verification, malware scan or license verification performed.

`ORICO_MPTool_Research_Handoff.zip` removed from current tree at owner's request, not purged from Git history. [Outstanding acquisition leads](MISSING.md). [Donor intake](../docs/references/cloudshell2-donor-intake-2026-12-02.md).


### Final MPTool intake
MPTool 1.16.16.3 received and indexed. Prior Box and Station-Drivers leads are already covered; older Mail.ru lead unavailable (owner report). See [MISSING.md](MISSING.md). No new download is required to continue current research.
