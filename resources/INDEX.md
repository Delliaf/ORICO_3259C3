# Owner-uploaded third-party reference intake — 2026-12-02

Archive-only branch. Do not merge this branch into main or development/integration branches. Reorganization reuses existing Git blobs, without binary modification. Distribution rights and publisher authenticity are not verified; no further mirroring by agents. Private target dumps, generated decoded firmware, personal logs and prompts must remain outside public Git. This is not a firmware release. Inspect tools offline; do not run against a device or cross-flash.

| File | Bytes | Purpose |
|---|---:|---|
| [jms561_Hardkernel_v158.001.000.001.rar](firmware_donors/jms561_Hardkernel_v158.001.000.001.rar) | 74903 | Duplicate image in series ZIP; original packaging retained |
| [JMS561-CE702-Release-v107.001.000.003-20180706.rar](firmware_donors/JMS561-CE702-Release-v107.001.000.003-20180706.rar) | 81837 | CE702 donor; previously cataloged image |
| [jms561b_v8.1.3.6.rar](firmware_donors/jms561b_v8.1.3.6.rar) | 78464 | Radxa donor; previously cataloged image |
| [JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar](firmware_donors/JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar) | 77018 | CE702 donor; previously cataloged image |
| [JMS56x-main.zip](firmware_donors/JMS56x-main.zip) | 5568515 | Mixed xRetia JMS56x research archive, includes tools and firmware; provenance and member inventory to verify |
| [jsm561_fws.zip](firmware_donors/jsm561_fws.zip) | 790213 | Five Hardkernel-series images; priority |
| [cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf](manuals/cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf) | 513068 | ODROID guide |
| [chopsmartinfo.zip](vendor_tools/chopsmartinfo.zip) | 807 | Historical OMV workaround; do not execute |
| [FwUpdateTool_v1_19_17_6.rar](vendor_tools/FwUpdateTool_v1_19_17_6.rar) | 766712 | Original RAR packaging; extraction not checked in this intake |
| [FwUpdateTool_v1_19_17_6.zip](vendor_tools/FwUpdateTool_v1_19_17_6.zip) | 1085837 | ZIP packaging of same named tool version; member equality not yet verified |
| [JMMassProd_v1_16_16_7.rar](vendor_tools/JMMassProd_v1_16_16_7.rar) | 1099080 | Additional MPTool version |
| [JMMassProd2_v1_16_14_1.exe](vendor_tools/JMMassProd2_v1_16_14_1.exe) | 2621440 | Earlier MPTool; static inspection only |
| [JMMassProd2_v1_16_14_34.zip](vendor_tools/JMMassProd2_v1_16_14_34.zip) | 834906 | MPTool; static analysis only |
| [jms561_fw_updater_onxu4.tgz](vendor_tools/jms561_fw_updater_onxu4.tgz) | 1074260 | Linux updater and donor series; updater previously analyzed |
| [Jms561-fw-update.zip](vendor_tools/Jms561-fw-update.zip) | 434393 | Radxa updater package; may overlap prior Linux updater |
| [Jms561-mptool.zip](vendor_tools/Jms561-mptool.zip) | 1235352 | Radxa MPTool package; compare archive members before reanalysis |
| [raidmgr_static_cloudshell2.zip](vendor_tools/raidmgr_static_cloudshell2.zip) | 2264664 | ARM ELF and JMicron manual; priority |

Verify from repository root with `sha256sum -c resources/SHA256SUMS.txt`. [MANIFEST.json](MANIFEST.json) records source blob IDs. Initial ten files matched local originals; seven additional files read from GitHub in base64, decoded sizes and SHA-256 calculated (SHA-256 implementation self-tested using abc). New archive member integrity and origin authenticity not verified. No identical archive blobs among these 17 files; overlapping archive members remain to be checked. Full forum exports not included. Other owner-local inputs are intentionally excluded from this public catalog. [Outstanding acquisition leads](MISSING.md). [Donor intake](../docs/references/cloudshell2-donor-intake-2026-12-02.md).
