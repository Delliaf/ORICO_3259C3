# Owner-uploaded third-party reference intake — 2026-12-02

Archive-only branch. Do not merge this branch into main or development/integration branches. Existing public upload by the owner at 069a507628572f3f0d2e7631b961b4c0ac10b73d; reorganization reuses original Git objects, no extraction or binary modification. Distribution rights and publisher authenticity are not verified; no further mirroring by agents. Private target dumps, generated decoded firmware, personal logs and prompts remain prohibited. This is not a firmware release. Inspect tools offline; do not run against a device, do not cross-flash.

| File | Bytes | Purpose |
|---|---:|---|
| [JMMassProd2_v1_16_14_34.zip](vendor_tools/JMMassProd2_v1_16_14_34.zip) | 834906 | MPTool; static analysis only |
| [JMS561-CE702-Release-v107.001.000.003-20180706.rar](firmware_donors/JMS561-CE702-Release-v107.001.000.003-20180706.rar) | 81837 | CE702 donor; previously cataloged image |
| [JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar](firmware_donors/JMS561B-Coltech_CE702_v107.01.00.04_20240830.rar) | 77018 | CE702 donor; previously cataloged image |
| [chopsmartinfo.zip](vendor_tools/chopsmartinfo.zip) | 807 | Historical OMV workaround; do not execute |
| [cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf](manuals/cloudshell2_jsm561_usb_to_sata_bridge_firmware_upgrade_guide.pdf) | 513068 | ODROID guide |
| [jms561_Hardkernel_v158.001.000.001.rar](firmware_donors/jms561_Hardkernel_v158.001.000.001.rar) | 74903 | Duplicate image in series ZIP; original packaging retained |
| [jms561_fw_updater_onxu4.tgz](vendor_tools/jms561_fw_updater_onxu4.tgz) | 1074260 | Linux updater and donor series; updater previously analyzed |
| [jms561b_v8.1.3.6.rar](firmware_donors/jms561b_v8.1.3.6.rar) | 78464 | Radxa donor; previously cataloged image |
| [jsm561_fws.zip](firmware_donors/jsm561_fws.zip) | 790213 | Five Hardkernel-series images; priority |
| [raidmgr_static_cloudshell2.zip](vendor_tools/raidmgr_static_cloudshell2.zip) | 2264664 | ARM ELF and JMicron manual; priority |

Verify from repository root with `sha256sum -c resources/SHA256SUMS.txt`. [MANIFEST.json](MANIFEST.json) records original blob IDs. All ten original uploaded Git blob IDs and sizes were matched to the local original files before moving. No exact duplicate archive bytes; overlapping firmware contents retained in original packaging for provenance. No forum exports uploaded by owner in this commit. Source analysis: [donor intake](../docs/references/cloudshell2-donor-intake-2026-12-02.md) and [guide](../docs/references/cloudshell2-jms561-2026-12-02.md). No source/firmware/test changes.
